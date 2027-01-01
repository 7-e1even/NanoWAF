//! Offline GeoIP (City/Country/Continent, IPv4 & IPv6) and ASN Lookup Engine.
//!
//! Uses `maxminddb` for zero-copy binary MMDB lookups (`GeoLite2-City.mmdb` + `GeoLite2-ASN.mmdb`
//! or compatible DB-IP databases). Gracefully degrades when database files are not installed,
//! and supports hot reloading via API or file upload without restarting NanoWAF.

use anyhow::{anyhow, Result};
use maxminddb::geoip2;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoInfo {
    pub continent_code: Option<String>,
    pub continent_name: Option<String>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub province: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoDbStatus {
    pub city_db_loaded: bool,
    pub city_db_path: Option<String>,
    pub asn_db_loaded: bool,
    pub asn_db_path: Option<String>,
}

#[derive(Default)]
pub struct GeoStore {
    city_reader: RwLock<Option<(String, maxminddb::Reader<Vec<u8>>)>>,
    asn_reader: RwLock<Option<(String, maxminddb::Reader<Vec<u8>>)>>,
    /// Optional in-memory precompiled CIDR overrides (useful for private networks, custom ASN mappings & tests)
    overrides: RwLock<Vec<(crate::normalize::IpCidrSet, GeoInfo)>>,
}

impl GeoStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn load_from_paths(&self, city_path: Option<&str>, asn_path: Option<&str>) {
        if let Some(p) = city_path.map(str::trim).filter(|s| !s.is_empty()) {
            if Path::new(p).exists() {
                if let Err(e) = self.load_city_db(p) {
                    warn!("Failed to load GeoIP City DB `{p}`: {e}");
                }
            }
        }
        if let Some(p) = asn_path.map(str::trim).filter(|s| !s.is_empty()) {
            if Path::new(p).exists() {
                if let Err(e) = self.load_asn_db(p) {
                    warn!("Failed to load GeoIP ASN DB `{p}`: {e}");
                }
            }
        }
    }

    pub fn load_city_db(&self, path: &str) -> Result<()> {
        let bytes = std::fs::read(path)?;
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| anyhow!("invalid MMDB city database `{path}`: {e}"))?;
        *self.city_reader.write() = Some((path.to_string(), reader));
        info!("Loaded GeoIP City database from `{path}`");
        Ok(())
    }

    pub fn load_asn_db(&self, path: &str) -> Result<()> {
        let bytes = std::fs::read(path)?;
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| anyhow!("invalid MMDB ASN database `{path}`: {e}"))?;
        *self.asn_reader.write() = Some((path.to_string(), reader));
        info!("Loaded GeoIP ASN database from `{path}`");
        Ok(())
    }

    pub fn load_city_bytes(&self, label: &str, bytes: Vec<u8>) -> Result<()> {
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| anyhow!("invalid MMDB city database: {e}"))?;
        *self.city_reader.write() = Some((label.to_string(), reader));
        Ok(())
    }

    pub fn load_asn_bytes(&self, label: &str, bytes: Vec<u8>) -> Result<()> {
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| anyhow!("invalid MMDB ASN database: {e}"))?;
        *self.asn_reader.write() = Some((label.to_string(), reader));
        Ok(())
    }

    pub fn add_override(&self, cidr: String, info: GeoInfo) {
        let mut set = crate::normalize::IpCidrSet::new();
        if set.insert_str(&cidr) {
            self.overrides.write().push((set, info));
        }
    }

    pub fn status(&self) -> GeoDbStatus {
        let c = self.city_reader.read();
        let a = self.asn_reader.read();
        GeoDbStatus {
            city_db_loaded: c.is_some(),
            city_db_path: c.as_ref().map(|(p, _)| p.clone()),
            asn_db_loaded: a.is_some(),
            asn_db_path: a.as_ref().map(|(p, _)| p.clone()),
        }
    }

    pub fn lookup(&self, raw_ip: &str) -> GeoInfo {
        let clean = raw_ip.trim().trim_matches(|c| c == '[' || c == ']');
        let Ok(ip) = clean.parse::<IpAddr>() else {
            return GeoInfo::default();
        };
        // Check precompiled CIDR overrides first
        {
            let ovs = self.overrides.read();
            for (cidr_set, info) in ovs.iter() {
                if cidr_set.contains_ip(ip) {
                    return info.clone();
                }
            }
        }

        let mut info = GeoInfo::default();
        if let Some((_, ref reader)) = *self.city_reader.read() {
            if let Ok(city_rec) = reader.lookup::<geoip2::City<'_>>(ip) {
                if let Some(cont) = city_rec.continent {
                    info.continent_code = cont.code.map(|s| s.to_string());
                    info.continent_name = cont
                        .names
                        .as_ref()
                        .and_then(|m| m.get("en").copied())
                        .map(|s| s.to_string());
                }
                if let Some(country) = city_rec.country {
                    info.country_code = country.iso_code.map(|s| s.to_string());
                    info.country_name = country
                        .names
                        .as_ref()
                        .and_then(|m| m.get("en").copied())
                        .map(|s| s.to_string());
                }
                if let Some(subs) = city_rec.subdivisions {
                    if let Some(sub) = subs.first() {
                        info.province = sub
                            .names
                            .as_ref()
                            .and_then(|m| m.get("en").copied())
                            .or(sub.iso_code)
                            .map(|s| s.to_string());
                    }
                }
                if let Some(city) = city_rec.city {
                    info.city = city
                        .names
                        .as_ref()
                        .and_then(|m| m.get("en").copied())
                        .map(|s| s.to_string());
                }
            }
        }

        if let Some((_, ref reader)) = *self.asn_reader.read() {
            if let Ok(asn_rec) = reader.lookup::<geoip2::Asn<'_>>(ip) {
                info.asn = asn_rec.autonomous_system_number;
                info.asn_org = asn_rec
                    .autonomous_system_organization
                    .map(|s| s.to_string());
            }
        }

        info
    }
}

/// Match a `GeoInfo` against comma-separated continent codes, ISO country codes, country/province/city names.
pub fn geo_matches(info: &GeoInfo, expr: &str) -> bool {
    let candidates: Vec<&str> = [
        info.continent_code.as_deref(),
        info.continent_name.as_deref(),
        info.country_code.as_deref(),
        info.country_name.as_deref(),
        info.province.as_deref(),
        info.city.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if candidates.is_empty() {
        return false;
    }
    for token in expr.split([',', ';', '|']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if candidates
            .iter()
            .any(|c| c.eq_ignore_ascii_case(t) || c.to_ascii_lowercase().contains(&t.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}

/// Match an ASN (`13335`, `AS13335`, or comma-separated list `AS13335, AS15169`).
pub fn asn_matches(info: &GeoInfo, expr: &str) -> bool {
    let Some(actual) = info.asn else {
        return false;
    };
    for token in expr.split([',', ';', '|', ' ']) {
        let cleaned = token
            .trim()
            .trim_start_matches("AS")
            .trim_start_matches("as");
        if cleaned.is_empty() {
            continue;
        }
        if let Ok(want) = cleaned.parse::<u32>() {
            if want == actual {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_geo_and_asn_matching() {
        let store = GeoStore::new();
        store.add_override(
            "203.0.113.0/24".into(),
            GeoInfo {
                continent_code: Some("AS".into()),
                continent_name: Some("Asia".into()),
                country_code: Some("CN".into()),
                country_name: Some("China".into()),
                province: Some("Beijing".into()),
                city: Some("Beijing".into()),
                asn: Some(4134),
                asn_org: Some("Chinanet".into()),
            },
        );

        let info = store.lookup("203.0.113.42");
        assert!(geo_matches(&info, "CN"));
        assert!(geo_matches(&info, "US, China"));
        assert!(geo_matches(&info, "Beijing"));
        assert!(!geo_matches(&info, "RU, DE"));
        assert!(asn_matches(&info, "AS4134"));
        assert!(asn_matches(&info, "13335, 4134"));
        assert!(!asn_matches(&info, "AS15169"));
    }
}
