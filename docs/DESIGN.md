# NanoWAF Architecture

English | [简体中文](DESIGN.zh-CN.md)

NanoWAF is an HTTP/HTTPS reverse proxy with in-process request/response inspection and an embedded admin console. Everything runs inside a single binary with no external database or separate detector daemon.

## Request Lifecycle

```mermaid
flowchart LR
    C[Client] --> JA4[TLS JA4 Peek]
    JA4 --> Gates[Edge Gates: ACL / Queue / Auth / CAPTCHA / CC]
    Gates --> L0[L0 Normalization & Decode DAG]
    L0 --> Trap[Tracking Token / Traps / Sinkhole / Rule Packs]
    Trap --> L1[L1 Semantic AST Engines]
    L1 --> M1[M1 OpenAPI / Type Lattice]
    M1 --> L2[L2 Behavioral Engine]
    L2 --> M2[M2 NanoScore GBDT]
    M2 -->|Allow| Proxy[Keep-Alive Upstream Pool]
    M2 -->|Block or Deceive| Reject[403 / 429 / Tarpit / Decoy]
    Proxy --> Up[Upstream] --> L3[L3 Response Guard & Anti-Tamper] --> C
```

## Components

### Proxy, TLS, and Edge Gates

Files: [src/proxy/mod.rs](../src/proxy/mod.rs), [src/proxy/ja4.rs](../src/proxy/ja4.rs), [src/proxy/sni.rs](../src/proxy/sni.rs), [src/proxy/gates.rs](../src/proxy/gates.rs), [src/proxy/vip.rs](../src/proxy/vip.rs)

- **Fail-open JA4 fingerprinting**: Before handing a TLS socket to `tokio-rustls`, the proxy peeks the raw `ClientHello` record (`TcpStream::peek`) and computes a FoxIO JA4 fingerprint (`t<ver><sni><cc><ec><alpn>_<cipher_hash>_<ext_hash>`), stripping RFC 8701 GREASE values. Malformed, fragmented, or non-TLS packets simply return `None` without disrupting the handshake.
- **SNI routing and pooling**: Multi-site TLS certificates are resolved dynamically by SNI (`DynamicCertResolver`). Outbound HTTP/1.1 connections to upstreams are reused through an in-memory keep-alive pool with a single transparent retry if an idle socket was closed by the origin.
- **Edge gates**: Before deep inspection runs, the proxy enforces IP/JA4 allowlists and denylists, maintenance mode (`503`), waiting-room concurrency queueing, per-site authentication or unified SSO cookies, proof-of-work human verification (`SHA-256` leading-zero challenge), and sliding-window CC rate limits.

### L0: Protocol Hygiene and Decode DAG

File: [src/normalize/mod.rs](../src/normalize/mod.rs)

L0 runs before any rule or AST engine sees request data:

- **Client IP resolution**: `X-Forwarded-For` is trusted only when the peer socket IP matches `trusted_proxies`.
- **Desync checks**: Rejects conflicting `Content-Length` / `Transfer-Encoding` headers, duplicate `Content-Type` smuggling, and non-canonical traversal/CRLF URIs (`..;`, `\r`, `\n`) when `strict_path_forwarding` is enabled.
- **Decompression**: Reverses RFC 9110 `Content-Encoding` chains (`gzip`, `deflate`, `br`, `zstd`) up to 4 layers and 4 MB decompressed output (`MAX_DECOMPRESS_BYTES`). Corrupt streams, unsupported encodings, or zip bombs fail closed.
- **Bounded decode DAG**: Recursively unwraps URL encoding, overlong UTF-8, HTML5 numeric/named entities, UTF-7, Base64 segments, null bytes, zero-width characters, homoglyphs, and nested JSON strings. Extraction is bounded (`MAX_DAG_DEPTH = 4`, `MAX_DAG_NEW_FIELDS = 1024`, `MAX_DAG_DECODE_BYTES = 1 MB`) so pathological inputs cannot exhaust CPU or memory.
- **Parser differentials**: Records duplicate query parameters (HTTP parameter pollution), duplicate JSON keys (shadowing), and path normalization mismatches for downstream engines and `NanoScore`.

### Deception and Hot-Reloadable Rule Packs

Files: [src/deception.rs](../src/deception.rs), [src/rules/mod.rs](../src/rules/mod.rs)

In `deceive` mode, incoming requests are checked for signed tracking tokens (`nw_...`) embedded in decoy responses so NanoWAF can link attackers even if they rotate source IPs. Requests matching a honeypot or Yarx-style trap in `rules/honeypots.toml` (or coming from an entity already placed in the silent sinkhole) receive a synthetic response without ever hitting the upstream.

Declarative virtual patches in `rules/web_patches.toml` and custom `*.toml` packs are evaluated next. A background watcher polls `rules_dir` every 2 seconds and atomically swaps compiled snapshots on file changes.

### L1: Semantic Engines

Files: [src/engine/](../src/engine/)

L1 inspects extracted fields according to their surface type (path, query, header, cookie, JSON leaf, form field, multipart, binary printable runs):

- **SQLi** ([sqli.rs](../src/engine/sqli.rs), [sql_ast.rs](../src/engine/sql_ast.rs)): Anchor-sliced lexer and Pratt expression parser with constant folding (catching expressions like `(3-2)=(5-4)` or `(7^3)=4`), paired with heuristics that skip natural-language prose, Markdown, URLs, and quoted SQL examples in CJK/non-ASCII text.
- **XSS** ([xss.rs](../src/engine/xss.rs), [js_ast.rs](../src/engine/js_ast.rs)): Quote-aware HTML5 state machine coupled with a fixed-point JavaScript AST deobfuscator that folds string concatenation, array joins, `String.fromCharCode`, `atob`, octal/hex escapes, and regex `.source` tricks.
- **RCE** ([rce.rs](../src/engine/rce.rs)): Shell lexer that strips empty expansions (`""`, `''`, `$@`), handles `$IFS`, ANSI-C quoting, parameter slicing, brace expansion, subshells/backticks, and CLI argument injection.
- **Path / SSTI / SSRF / XXE / Deserialization** ([path_ssti_ssrf.rs](../src/engine/path_ssti_ssrf.rs)): Covers traversal, EL/OGNL/Groovy/FreeMarker/Smarty/Twig/Handlebars/Velocity/ERB templates, external DTDs, private/metadata-IP SSRF (including hex/octal/IPv6 forms), and Java/PHP/Fastjson gadget signatures. Dictionaries are externalized in `rules/dictionaries.toml`.

Each finding carries a rule ID, score, field location, matched snippet, and token/AST trace. Per-category policy tiers (`strict`, `default`, `monitor`, `disable`) adjust scoring or demote categories to log-only.

### M1: Positive Security (OpenAPI & Type-Lattice Discovery)

File: [src/schema/mod.rs](../src/schema/mod.rs)

When OpenAPI 3.0/3.1 JSON specs are placed in `schemas_dir` (or uploaded via the console), requests are checked against path segments, query/header parameters, and JSON body schemas (`off`, `shadow`, or `enforce`).

When no spec exists for a route and `auto_discovery` is enabled, NanoWAF infers parameter types (integer, number, boolean, UUID, email, datetime, bounded string) only after observing enough clean samples across multiple distinct clients (`profiler_quorum_clients` and `profiler_min_samples`) to prevent single-attacker baseline poisoning. Learned routes can be exported as OpenAPI JSON.

### L2: Behavioral State Machine

File: [src/agent/mod.rs](../src/agent/mod.rs)

Tracks per-client sliding windows (`window_secs`, capped by `max_tracked_clients`) keyed by credential/session or IP/tracking-token entity:

- Repeated mutated payloads targeting the same route/parameter (`mutation_loop_threshold`) or sprayed across parameters
- Slow IDOR enumeration (distinct resource IDs hit on one route template)
- High 4xx/5xx probing rates and known scanner/agent signatures (`rules/agent_signatures.toml`)
- Quarantine and sinkhole timers, plus concurrency-bounded async tarpit delays (`max_concurrent_tarpits`) so holding attacker connections cannot starve the proxy

### M2: NanoScore GBDT

File: [src/ml/mod.rs](../src/ml/mod.rs)

`NanoScore` is a pure-Rust gradient-boosted decision tree loaded from `models/nanoscore.json`. To avoid inflating latency on ordinary traffic, inference runs only when L0/L1/M1/L2 already raised a signal (such as multi-round decoding, parser differentials, schema violations, or a low-score finding below the hard block threshold).

The feature vector has 36 domain-agnostic numeric ratios (evasion rounds, DAG depth, AST scores, quote/operator densities, Shannon entropy, schema match state, L2 prior risk) and deliberately excludes hostnames, paths, and raw tokens. Inference takes `< 1 μs` with no heap allocation and outputs the top three contributing features. Models can be retrained offline with `nanowaf train-model`, which splits datasets by `Host` header for out-of-distribution validation.

### L3: Response Guard and Anti-Tamper

Files: [src/engine/response.rs](../src/engine/response.rs), [src/proxy/vip.rs](../src/proxy/vip.rs)

On upstream responses:

- Runs precompiled Aho-Corasick automata against textual bodies to catch sensitive leaks (`/etc/passwd`, PEM private keys, `win.ini`) and database/template error oracles (MySQL, Postgres, Oracle, MSSQL, SQLite, Jinja2, FreeMarker). Oracle matches are fed back into L2 so error-guided probing escalates the client's risk score.
- Optionally strips upstream 5xx bodies and adds jitter for clients already flagged as scanners or suspects.
- If anti-tamper baselines are configured for a route, compares the SHA-256 of HTTP 200 responses against the stored snapshot and either alerts, serves the clean snapshot, or returns `503`.

## Storage and Deployment Trade-Offs

Configuration, site definitions, ACLs, and baselines persist to the TOML config file on disk; rule packs live in `rules/*.toml`; audit logs append to an optional JSONL file (`audit_log_path`). Telemetry counters, recent events, rate-limit windows, waiting rooms, and L2 session tables are kept in memory using bounded `DashMap` / ring-buffer structures.

This keeps deployment to one binary and roughly 20–60 MB of RAM, at the cost of per-node runtime state. In multi-node setups, sync `nanowaf.toml` and `rules/` across nodes and set a shared `NANOWAF_CANARY_SECRET` so tracking tokens verify across instances.
