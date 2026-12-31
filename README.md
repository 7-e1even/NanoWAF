<p align="center">
  <img src="assets/logo.svg" alt="NanoWAF" width="84" height="84" />
</p>

# NanoWAF

NanoWAF is a reverse-proxy WAF written in Rust. It compiles to a single ~11 MB binary with an embedded React admin console, and runs without an external database or sidecar containers.

Instead of relying solely on regex rule sets, requests pass through a normalization and anti-smuggling stage, lexical/AST analyzers for SQL, HTML5/JS, and shell payloads, optional OpenAPI 3.x schema validation, a small in-process GBDT scorer (`NanoScore`), and a hot-reloadable honeypot/tarpit layer.

License: [AGPL-3.0](LICENSE) · English | [简体中文](README_CN.md)

## Quick Start

### Docker

```bash
docker run -d --name nanowaf --restart unless-stopped \
  -p 8080:8080 -p 9090:9090 \
  -e NANOWAF_UPSTREAM=http://host.docker.internal:3000 \
  --add-host host.docker.internal:host-gateway \
  -v nanowaf-data:/data \
  ghcr.io/7-e1even/nanowaf:latest
```

Or with Docker Compose:

```bash
docker compose up -d
```

Port `8080` serves the reverse proxy and `9090` serves the admin console. Configuration and rule files are stored under `/data`.

### Prebuilt Binaries or Source

Archives for Linux (x86_64, ARM64), macOS (Apple Silicon), and Windows (x86_64) are published on [GitHub Releases](https://github.com/7-e1even/NanoWAF/releases).

To build from source:

```bash
cargo build --release
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules
```

### Admin Console Login

NanoWAF has **no fixed default password**. The default username is `admin` (listens on `http://127.0.0.1:9090` by default, or `0.0.0.0:9090` in Docker):

- **Auto-generated initial password**: If no password is configured, NanoWAF generates a random password (`nw-xxxxxxxxxx`) on startup and prints it to stdout (check terminal output or run `docker logs nanowaf`). Changing the password in the UI persists `server.admin_password_hash` to the config file (when started with `--config`, enabled by default in Docker).
- **Custom password**: Set the `NANOWAF_ADMIN_PASSWORD` environment variable (e.g. `-e NANOWAF_ADMIN_PASSWORD=your_password` or `NANOWAF_ADMIN_PASSWORD=your_password ./target/release/nanowaf serve ...`), which takes precedence over the config file.
- **Local debugging without auth**: Pass `--no-auth` to `serve` to disable console authentication in trusted local environments.

## What It Includes

- **Protocol handling and decoding (L0)**: Rejects CL.TE / TE.CL desyncs and non-canonical path traversal (`strict_path_forwarding`), resolves client IPs only through configured `trusted_proxies`, decompresses layered `gzip`/`deflate`/`br`/`zstd` bodies fail-closed with size caps, and runs a bounded decode DAG across URL encoding, overlong UTF-8, HTML entities, UTF-7, Base64, and nested JSON.
- **Semantic inspection & open Plugin Market (L1 / Ecosystem)**: Pratt-parser SQL AST with constant folding, WHATWG-style HTML5 tokenizer and JS AST deobfuscator, shell lexer, plus detectors for SSTI, SSI, NoSQLi, LDAP, XXE, SSRF, and deserialization gadgets. Component-specific CVE rules, honeypot traps, semantic lures, and AI scanner packs live in the standalone open-source [NanoWAF-Plugins](https://github.com/7-e1even/NanoWAF-Plugins) repository (zero hardcoded bloat in the core binary; recommended essential packs auto-install on first boot and hot-reload via the embedded Plugin Market UI).
- **Positive security and scoring (M1 / M2)**: Validates API traffic against OpenAPI 3.x specs (`shadow` or `enforce`), or infers parameter type lattices automatically when no spec exists. Requests with suspicious signals are additionally scored by a 36-feature pure-Rust GBDT (`NanoScore`, `< 1 μs` inference) with per-feature attribution.
- **Deception and response guard (L2 / L3)**: Fail-open TLS ClientHello JA4 fingerprinting, mutation-loop and slow-IDOR tracking, stateless tracking tokens that link attackers across proxy IP rotation, Yarx-style reverse POC traps, async tarpit/sinkhole responses, and upstream response scanning for sensitive leaks (`/etc/passwd`, private keys) and SQL/template error oracles.
- **Proxy and console**: Multi-site SNI TLS, HTTP/HTTPS upstream keep-alive pooling, IP/JA4 ACLs, rate limiting (CC) and waiting room queueing, local PoW human verification, per-site auth and SSO, page anti-tamper baselines, webhook/syslog alerts, and HTML/Markdown reports.

## Benchmarks

All local NanoWAF and SafeLine v9.4.7 numbers below were collected on the same machine, against the same upstream server, using the same load/replay client. Per-IP rate limiting and CC bans were disabled on both so the runs measure WAF inspection and proxying rather than IP blocking.

### Footprint and Proxy Throughput

| Metric | NanoWAF (native) | NanoWAF (Docker `host`) | SafeLine v9.4.7 (CE) | ModSecurity (CRS) | Coraza (Go + CRS) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Deployment | Single binary (~11 MB) + embedded UI | Single container + embedded UI | 7-container stack (Tengine, detector, Postgres, etc.) | Nginx/Apache module, no built-in UI | Go library / Caddy / Envoy plugin, no built-in UI |
| Memory (RSS) | ~35–60 MB under load | ~21 MB post-load | ~768 MB idle, ~1.37 GB post-load | Low–medium (grows with rules/concurrency) | Low–medium (varies with Go GC) |
| Inspection stack | L0 DAG + L1 AST + OpenAPI + GBDT | Same | Out-of-process semantic detector + rules | SecLang regex rules | SecLang regex rules |
| `GET` (C=1 / C=64) | 11,731 / 54,145 QPS | 5,738 / 30,086 QPS | 3,812 / 16,007 QPS | — | — |
| `POST JSON 80B` (C=32) | 42,709 QPS (0.75 ms) | 24,839 QPS (1.29 ms) | 13,463 QPS (2.38 ms) | — | — |
| `POST JSON 4KB` (C=16) | 26,113 QPS (0.61 ms) | 12,369 QPS (1.29 ms) | 3,255 QPS (4.91 ms) | — | — |
| `403` block path (C=64) | 87,564 QPS (0.73 ms) | 44,981 QPS (1.42 ms) | 13,261 QPS (4.82 ms) | — | — |

### Detection Accuracy Across Three Datasets

**BlazeHTTP** (33,877 HTTP proxy replay cases, C=16). ModSecurity and Cloudflare figures are taken from the published [BlazeHTTP](https://github.com/chaitin/blazehttp) benchmark rather than run locally.

| WAF / Profile | TPR (403 / non-200) | FPR (403 / non-200) | Accuracy | Elapsed / Throughput | Avg / P99 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: |
| NanoWAF (default) | 96.50% / 97.57% | 0.084% / 0.096% | 99.85% | 1.45s / 23,328 RPS | 0.61 ms / 3.27 ms |
| SafeLine v9.4.7 (balanced, local) | 81.59% / 81.75% | 0.021% / 0.021% | 99.63% | 7.25s / 4,668 RPS | 3.29 ms / 15.62 ms |
| SafeLine v9.4.7 (strict, local) | 89.34% / 89.50% | 0.093% / 0.096% | 99.71% | 6.11s / 5,539 RPS | 2.76 ms / 14.37 ms |
| ModSecurity (CRS PL1 / PL4, published) | 69.74% / 94.61% | 17.58% / 52.46% | 82.20% / 48.34% | — | — |
| Cloudflare Free (published) | 10.70% | 0.07% | 98.40% | — | — |

On a Host-grouped 20% out-of-distribution holdout split, NanoWAF scores 99.39% TPR and 0.115% FPR. Disabling `NanoScore` and running only deterministic L0+L1 rules gives the same detection rate on this corpus.

**GoTestWAF & waf-bypass** (822 requests in [GoTestWAF](https://github.com/wallarm/gotestwaf) and 2,997 requests in [waf-bypass](https://github.com/nemesida-waf/waf-bypass), all run locally):

| WAF / Profile | GoTestWAF Score | GoTestWAF TP | GoTestWAF FP | waf-bypass TPR | waf-bypass FP |
| :--- | ---: | ---: | ---: | ---: | ---: |
| NanoWAF (default) | 87.46% | 93.81% (637/679) | 0.00% (0/141) | 82.48% (2,472/2,997) | 0.00% (0/9) |
| SafeLine v9.4.7 (balanced) | 55.26% | 53.81% (360/669) | 0.00% (0/141) | 59.73% (1,790/2,997) | 0.00% (0/9) |
| SafeLine v9.4.7 (strict) | 69.09% | 67.02% (445/664) | 2.13% (3/141) | 72.41% (2,170/2,997) | 0.00% (0/9) |

In GoTestWAF, NanoWAF blocked 100% of the 8 KB–128 KB body-padding bypasses as well as SQLi, RCE, SSTI, SSI, NoSQLi, LDAP, LFI, and CRLF suites (0 failed requests). In `waf-bypass`, detection reached 100% on SSI/API/RFI, 87.8% on XSS bypasses, 81.3% on SSRF, and 78.6% on LDAP.

### Native Proxy Breakdown

Measured with a release build against a direct upstream baseline of `0.034 ms`:

| Case | Throughput | Avg Latency | P50 / P99 |
| :--- | ---: | ---: | ---: |
| Engine only (single core, clean JSON) | ~30,000 req/s | ~0.03 ms | 35 μs / 48 μs |
| `NanoScore` GBDT inference (48 trees) | — | 0.19 μs | — |
| HTTP proxy `GET` (C=1 / C=64) | 11,731 / 54,145 QPS | 0.085 / 1.179 ms | 0.083 / 2.864 ms |
| HTTP proxy `POST JSON 80B` (C=1 / C=32) | 9,951 / 42,709 QPS | 0.100 / 0.747 ms | 0.097 / 2.325 ms |
| HTTP proxy `POST JSON 4KB` (C=1 / C=16) | 5,888 / 26,113 QPS | 0.169 / 0.610 ms | 0.166 / 1.759 ms |
| HTTP proxy `POST 32KB` / `32KB gzip` (C=1) | 1,180 / 1,400 QPS | 0.846 / 0.713 ms | 0.778 / 0.853 ms |
| HTTP `403` block path (C=64) | 87,564 QPS | 0.729 ms | 0.685 / 1.843 ms |

## CLI and Development

```bash
cargo test                                                        # unit and E2E tests
./target/release/nanowaf bench --iterations 10000                 # built-in detection & latency bench
./target/release/nanowaf bench --blazehttp ./path/to/testcases    # replay BlazeHTTP testcases
./target/release/nanowaf test-payload --query "id=' OR (7^3)=4--" # inspect one payload with traces
./target/release/nanowaf export-rules ./my-rules                  # write default rule packs to disk
./target/release/nanowaf train-model --blazehttp ./testcases      # retrain models/nanoscore.json
```

To modify the admin console UI, build the frontend before compiling Rust (`web/dist` is embedded via `rust-embed`):

```bash
cd web && pnpm install && pnpm build
cd .. && cargo build --release
```

Pushing a `v*` tag triggers the release workflow, which builds binaries for all four targets and publishes a `linux/amd64` + `linux/arm64` image to GHCR.

## Further Reading

- [Architecture and request pipeline](docs/DESIGN.md)
- [Honeypot and deception plugin (`rules/honeypots.toml`)](docs/ANTI_AI_HONEYPOT_PLUGIN.md)
- [Example configuration](nanowaf.example.toml)

Licensed under [AGPL-3.0](LICENSE). The admin console layout started from `shadcn-admin` (MIT; see [web/LICENSE-shadcn-admin](web/LICENSE-shadcn-admin)).
