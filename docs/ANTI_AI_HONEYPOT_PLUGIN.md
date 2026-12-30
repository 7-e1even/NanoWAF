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

Traps intercept matching requests before they reach the upstream. They can match on `method`, `path`, `path_prefix`, `path_regex`, `query_regex`, `header_name` + `header_regex`, and `body_regex`. At compile time, traps are sorted by specificity (body/header/query constraints first, then exact paths, then regex/prefix).

Named regex captures (`(?P<name>...)`) can be referenced in the response body and headers using template helpers:

| Expression | Output |
| :--- | :--- |
| `{{var}}` | Value of named regex capture `var` |
| `{{token}}` | Fresh signed tracking token for the current entity |
| `{{rand_hex}}` | 8-char deterministic hex string derived from the token |
| `{{md5(var)}}` | Hex MD5 of `var` (or string literal) |
| `{{b64(var)}}` | Standard Base64 of `var` |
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
