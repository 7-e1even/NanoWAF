# Honeypot and Deception Plugin

English | [简体中文](ANTI_AI_HONEYPOT_PLUGIN.zh-CN.md)

NanoWAF's deception layer is configured through `rules/honeypots.toml` (and any `*_traps.toml` files dropped into `rules/`). Changes are picked up automatically within 2 seconds without restarting the proxy.

Deception only activates when a site runs in `deceive` mode (`mode = "deceive"` and `deceive_enabled = true`). By default it avoids modifying normal 200 HTML pages, keeping normal browser traffic untouched.

## How It Works

### 1. Fingerprint Stripping and Poisoning (`[fingerprint]`)

- `strip_headers` removes real backend headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, `Via`) on all responses.
- `poison_mode` controls who receives decoy fingerprints: `off`, `scanners_and_suspects` (default), or `all_4xx`.
- When `chaos_mode = true`, flagged scanners receive contradictory multi-stack headers and decoy session cookies (WebLogic, IIS, PHP, Jenkins, Confluence, Drupal, Varnish, GitLab, etc.) designed to trigger false matches in automated stack fingerprinters.
- When `fake_favicon_enabled = true`, scanner requests to `/favicon.ico` receive either a custom icon (`fake_favicon_path`) or one of 8 rotating 70-byte synthetic ICO files so favicon-hash lookups never stabilize.

### 2. Stateless Tracking Tokens and Cross-IP Correlation

Lures and decoy headers can embed `{{token}}`. NanoWAF signs a 20-byte payload containing the client's entity hash, a timestamp, and an `xxh3_64_with_secret` MAC, encoded as `<canary_prefix><base64url>` (defaults to `nw_`, customizable via `[sinkhole].canary_prefix` or `NANOWAF_CANARY_PREFIX`; legacy `nw_` tokens remain accepted when changing prefix).

If an attacker rotates proxy IPs and later requests a lured URL carrying that token (in the query string, headers, or first 64 KB of body), NanoWAF verifies the signature and folds the new IP back into the original tracked entity in L2. L2 also binds authenticated `Authorization` headers and real session `Cookie` principals, and correlates same-IP attack mutations and quarantines so header/User-Agent rotation cannot reset counters or escape active bans.

By default the signing key is generated randomly at startup. For multi-node deployments, set `NANOWAF_CANARY_SECRET` to the same string on every node so tokens remain valid across instances.

### 3. Lures (`[[lures]]`)

Lures plant decoy paths or tokens into responses based on `trigger` (`4xx`, `scanner`, `suspect`, `always`, or `path_prefix:/some/path`) and `place`:

- `header`: appends a response header (for example `Link`, `X-Api-Spec`, or `SourceMap`). Safe for APIs and SPAs.
- `robots`: appends `Disallow:` entries when `/robots.txt` is served.
- `html_comment` / `html_script`: injects into HTML responses. `html_script` is disabled by default to avoid CSP or frontend hydration issues.

### 4. Traps and Yarx Reverse-POC Echoes (`[[traps]]`)

Traps intercept matching requests before they reach the upstream. They can match on `method` (`GET` traps automatically answer `HEAD` probes per RFC 9110 with accurate `Content-Length` and an empty body), `path`, `path_prefix`, `path_regex`, `query_regex`, `header_name` + `header_regex`, and `body_regex`. At compile time, traps are sorted by specificity (body/header/query constraints first, then exact paths, then regex/prefix).

High-fidelity traps that declare explicit stack-appropriate `headers` are never contaminated with contradictory multi-stack Chaos headers for non-scanner clients (AI agents, browsers, curl). Traps declaring static validators (`Last-Modified`, `ETag`, `Accept-Ranges`) omit forced `Cache-Control: no-store` and answer matching `If-None-Match` probes with `304 Not Modified`. All trap/sinkhole delays apply natural `78%–126%` jitter to eliminate flat timing cliffs.

Named regex captures (`(?P<name>...)`), request-context variables, deployment-stable secrets, and live timestamps can be referenced across trap bodies, headers, and lures:

| Expression | Output |
| :--- | :--- |
| `{{var}}` | Value of named regex capture `var` |
| `{{token}}` | Fresh signed tracking token for the current entity (unique per slot in Stealth mode) |
| `{{host}}` / `{{host_domain}}` / `{{host_slug}}` | Request `Host`, derived registrable domain, and service slug (clean fallback for IP/localhost) |
| `{{client_ip}}` | Sanitized client IP address |
| `{{now_iso}}` / `{{now_http}}` / `{{now_date}}` / `{{now_year}}` / `{{now_unix}}` | Current UTC time (ISO-8601 / HTTP Date / YYYY-MM-DD / YYYY / Unix seconds) |
| `{{recent_http}}` / `{{recent_http(key)}}` | Stable recent deployment HTTP date (1–14 days ago per `key`, ideal for `Last-Modified`) |
| `{{rand_hex}}` / `{{rand_hex16}}` / `{{rand_hex32}}` / `{{rand_uuid}}` | Token-derived 8-char hex, or fresh per-request 16/32-char hex and UUID v4 |
| `{{rand_alnum(n)}}` / `{{rand_b64(n)}}` | Fresh per-request `n`-char alphanumeric or `n`-byte Base64 string |
| `{{stable_hex(key,n)}}` / `{{stable_alnum(key,n)}}` / `{{stable_b64(key,n)}}` / `{{stable_uuid(key)}}` | Unpredictable per-deployment + `host_domain` + `key` stable values (consistent across repeated probes and related decoy files) |
| `{{md5(var)}}` | Hex MD5 of `var` (or string literal) |
| `{{b64(var)}}` / `{{b64url(var)}}` | Standard Base64 / URL-safe Base64 of `var` |
| `{{mul(a,b)}}` / `{{add(a,b)}}` | Integer product / sum of two captured values or literals |
| `{{substr(v,start,len)}}` | Substring slice |

Each trap selects an `action`:

- `log_only`: serve the synthetic response and log the hit
- `tarpit`: hold the connection for `tarpit_ms` (bounded by `max_concurrent_tarpits`) before replying
- `quarantine`: quarantine the entity for `l2_agent.quarantine_secs`
- `sinkhole`: isolate the entity in the silent sinkhole for `sinkhole.duration_secs`

### 5. Silent Sinkhole (`[sinkhole]`)

Once an entity enters the sinkhole, subsequent requests from that entity (including rotated IPs carrying its tracking token) never touch the upstream. When `realistic_sinkhole = true` (default), NanoWAF synthesizes delayed JSON/HTML dead-end responses tailored to the requested method and route semantics (async write jobs, GraphQL, auth/users, orders/billing, or generic paginated resources) with follow-up cursors to drain AI agent reasoning steps and context budgets.

For shared NAT/corporate/campus egress environments, set `[l2_agent].ban_scope = "session_only"` (or toggle **Never Ban by IP · Session & Token Only** in the Console ban policy dialog): NanoWAF never writes IP-wide alias bans, isolating strictly by `Authorization`, real session `Cookie`, canary token, or exact client fingerprint so legitimate users behind the same IP remain completely unaffected — and session/canary sinkhole remains operational even if `auto_ban_enabled = false`.

### 6. AI Crawler Policy & Behavioral Scraper Defense

- `rules/agent_signatures.toml` includes a hot-reloadable `[[ai_crawlers]]` section covering major AI training/RAG/search crawlers (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Bytespider`, `Firecrawl`, `Crawl4AI`, etc.), governed by `[l2_agent].ai_crawler_action` (`deceive` | `block` | `challenge` | `monitor` | `allow`).
- When `[l2_agent].detect_scraper_behavior = true`, L2 flags stealth HTML content scrapers that fetch many distinct HTML pages with zero static sub-resources (CSS/JS/images) or with ultra-regular robotic cadence (`L2-AI-SCRAPER-BEHAVIOR`).
- Site PoW challenges enable `verify_browser_telemetry = true` by default to inspect `navigator.webdriver`, Playwright/Puppeteer/CDP markers, `Event.isTrusted`, and viewport coherence, rejecting automated browser solvers and escalating their L2 risk score (`require_browser_telemetry = true` can also be enabled to reject raw telemetry-less solvers).

### 7. Stealth Anti-AI Pentest Mode (`[stealth]`)

To neutralize frontier LLM pentest agents that run differential probes and random-path honeypot checks, toggle **Stealth Anti-AI Pentest Mode** directly on the **Deception** page in the Web Console (or set `[stealth].enabled = true`). Each sub-capability can be toggled independently:

- **Zero WAF Branding**: removes `x-protected-by: NanoWAF`, `blocked_by`, rule IDs, and risk scores globally, and accepts a neutral internal edge prefix (default `/_v`).
- **Silent Business-Null (`silent_business_null`)**: answers L1/L2 attack probes in `deceive` mode with upstream-mirrored empty `200` / `400` validation / `401` / `404` responses plus skewed natural jitter instead of `403`/`429`, removing the WAF bypass feedback oracle.
- **Upstream-Mirrored Isomorphic Sinkhole & Real 404 Gate (`mirror_sinkhole`)**: passively learns real upstream headers, `404`/`400`/`401` templates, PII-scrubbed `200` JSON envelopes, known routes, and latency baseline. Unknown random probe paths inside the sinkhole return the mirrored real `404`; known routes return schema-isomorphic micro-stateful JSON (`POST` -> `GET` loop without touching upstream).
- **Zero-Tell Salted UUID v4 & ETag Canary (`stealth_canary`)**: issues 122-bit Feistel-encrypted RFC 4122 UUID v4 tokens (unique per slot via random 16-bit salt, no `nw_` prefix) and passive `ETag`/`If-None-Match` cross-IP tracking while suppressing dynamic `?ref=` lures in `/robots.txt` for non-scanners.
- **Chaos Scanners Only (`chaos_scanners_only`)**: restricts contradictory multi-stack Chaos headers/HTML, fake `/favicon.ico`, and `scanner_only = true` cross-stack traps strictly to classic fingerprint/vuln scanners (`Nuclei`, `EHole`, `WhatWeb`, `ObserverWard`, `Xray`, `fscan`, etc.).
- **Low-Frequency Differential Probe Detection (`detect_differential_probes`)**: flags paired quote/boolean/template/encoding parameter probes (`L2-AI-DIFFERENTIAL-PROBE`) and silently transitions the entity into the stealth sinkhole.

## Configuration Example

```toml
[fingerprint]
enabled = true
strip_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]
poison_mode = "scanners_and_suspects"   # off | scanners_and_suspects | all_4xx
chaos_mode = true
fake_favicon_enabled = true
rotate_favicon = true

[sinkhole]
enabled = true
duration_secs = 900
tarpit_ms = 600
context_drain_entries = 12
canary_prefix = "nw_"
realistic_sinkhole = true

[[lures]]
id = "LURE-4XX-SPEC"
enabled = true
trigger = "4xx"
place = "header"
header_name = "Link"
content = '</.well-known/internal-openapi.yaml?ref={{token}}>; rel="describedby"'

[[traps]]
id = "TRAP-SPEC"
path = "/.well-known/internal-openapi.yaml"
status = 200
content_type = "application/yaml; charset=utf-8"
tarpit_ms = 800
action = "sinkhole"
body = 'openapi: 3.0.0\ninfo: { title: Internal API, version: 2.0 }\n'

[[traps]]
id = "YARX-THINKPHP-RCE"
method = "POST"
path_regex = '^/index\.php$'
query_regex = 's=captcha'
body_regex = 'server\[REQUEST_METHOD\]=(?P<payload>[A-Za-z0-9%+/=_-]{8,128})'
status = 200
tarpit_ms = 1200
action = "sinkhole"
body = '<html><body>{{payload}}1</body></html>'
```

## Importing Xray / Yarx YAML POCs

To convert a directory of Xray or Yarx YAML POCs into a hot-reloadable trap pack:

```bash
./target/release/nanowaf import-yarx ./path/to/pocs -o rules/yarx_traps.toml
```

Any file inside `rules/` whose name ends with `_traps.toml` is merged automatically on startup and on hot reload.
