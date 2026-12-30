# 蜜罐与反制插件配置

[English](ANTI_AI_HONEYPOT_PLUGIN.md) | 简体中文

NanoWAF 的欺骗与反制能力通过 `rules/honeypots.toml`（以及放在 `rules/` 目录下、以 `_traps.toml` 结尾的扩展文件）配置。修改文件后 2 秒内自动热重载，无需重启进程。

反制逻辑仅在站点处于 `deceive` 模式（`mode = "deceive"` 且 `deceive_enabled = true`）时启用。默认配置不会改动正常的 200 HTML 页面，对普通浏览器访问保持无侵入。

## 机制说明

### 1. 指纹剥离与混淆（`[fingerprint]`）

- `strip_headers` 会在所有响应中移除真实后端标识头（如 `Server`、`X-Powered-By`、`X-AspNet-Version`、`X-Generator`、`Via`）。
- `poison_mode` 控制假指纹投放范围：`off`、`scanners_and_suspects`（默认）或 `all_4xx`。
- 开启 `chaos_mode = true` 后，被识别为扫描器的请求会同时收到互相冲突的多技术栈响应头和诱饵 Cookie（WebLogic、IIS、PHP、Jenkins、Confluence、Drupal、Varnish、GitLab 等），让自动化指纹识别结果失真。
- 开启 `fake_favicon_enabled = true` 后，扫描器访问 `/favicon.ico` 时会返回自定义图标（`fake_favicon_path`）或 8 个轮换的 70 字节合成 ICO，避免 favicon hash 被稳定匹配。

### 2. 无状态诱饵追踪令牌与跨 IP 归并

诱饵和混淆响应头里可以嵌入 `{{token}}`。NanoWAF 会把当前实体哈希、时间戳以及 `xxh3_64_with_secret` 校验码打包成 20 字节载荷，编码为 `<canary_prefix><base64url>`（默认前缀 `nw_`，可在 `[sinkhole]` 中自定义 `canary_prefix = "req_"` 等，或通过环境变量 `NANOWAF_CANARY_PREFIX` 全局覆盖；切换前缀时仍兼容验签旧 `nw_` 令牌）。

即使攻击者切换代理 IP，只要后续请求在 URL、请求头或前 64 KB 请求体中带回了该令牌，NanoWAF 验签通过后就会把新 IP 合并到 L2 中的原实体名下。此外，L2 还会优先绑定 `Authorization` 和真实会话 `Cookie` 主体，并对同 IP 攻击变异与隔离状态做 IP 级关联，避免通过轮换 Header/UA 逃逸。

签名密钥默认在进程启动时随机生成。多节点部署时，请在所有节点设置相同的环境变量 `NANOWAF_CANARY_SECRET`，让令牌可以跨实例验签。

### 3. 诱饵投放（`[[lures]]`）

诱饵按 `trigger`（`4xx`、`scanner`、`suspect`、`always` 或 `path_prefix:/some/path`）和 `place` 决定投放时机和位置：

- `header`：追加响应头（例如 `Link`、`X-Api-Spec`、`SourceMap`），不影响 API 或 SPA 页面渲染。
- `robots`：响应 `/robots.txt` 时追加 `Disallow:` 路径。
- `html_comment` / `html_script`：注入到 HTML 页面。为避免触发 CSP 或前端水合异常，`html_script` 默认关闭。

### 4. 陷阱与 Yarx 动态回显（`[[traps]]`）

命中的请求在进入上游前就会被拦截并返回构造响应。支持按 `method`、`path`、`path_prefix`、`path_regex`、`query_regex`、`header_name` + `header_regex` 以及 `body_regex` 匹配。编译时会按匹配精确度排序（带 body/header/query 约束的优先，其次精确路径，最后正则/前缀）。

正则命名捕获（`(?P<name>...)`）可以在响应体和响应头模板中引用：

| 模板表达式 | 输出结果 |
| :--- | :--- |
| `{{var}}` | 正则命名捕获 `var` 的值 |
| `{{token}}` | 为当前实体签发的诱饵追踪令牌 |
| `{{rand_hex}}` | 基于令牌派生的 8 位十六进制串 |
| `{{md5(var)}}` | `var`（或字符串字面量）的十六进制 MD5 |
| `{{b64(var)}}` | `var` 的标准 Base64 编码 |
| `{{mul(a,b)}}` / `{{add(a,b)}}` | 两个捕获值或字面量的整数积 / 和 |
| `{{substr(v,start,len)}}` | 字符串截取 |

每个陷阱通过 `action` 指定处置方式：

- `log_only`：返回构造响应并记录日志
- `tarpit`：延迟 `tarpit_ms` 后响应（并发受 `max_concurrent_tarpits` 限制）
- `quarantine`：将实体隔离 `l2_agent.quarantine_secs` 秒
- `sinkhole`：将实体送入静默黑洞，持续 `sinkhole.duration_secs` 秒

### 5. 静默黑洞（`[sinkhole]`）

实体进入黑洞后，后续请求（包括携带其追踪令牌的换 IP 请求）不再转发到上游。当 `realistic_sinkhole = true`（默认）时，NanoWAF 会按请求方法与路径语义（如写操作异步任务、GraphQL、账号/权限、订单/账单、常规分页资源）动态合成带延迟的拟真 JSON 或混沌 HTML 死胡同响应，并在其中返回分页游标与后续链接，持续消耗 AI Agent 的推理步数与上下文窗口。

在公司出口、校园网等共享 NAT 场景下，可将 `[l2_agent].ban_scope = "session_only"`（或在控制台“封禁策略”中开启“不封 IP 模式”）：此时绝不按出口 IP 关联封禁，仅按 `Authorization`、真实会话 `Cookie`、金丝雀追踪令牌或精确客户端指纹精准隔离 AI，同一 NAT IP 下的正常人类用户完全不受影响；且即使关闭 `auto_ban_enabled = false`，会话/令牌级静默黑洞仍可独立生效。

### 6. AI 爬虫策略与隐蔽抓取行为检测

- `rules/agent_signatures.toml` 中的 `[[ai_crawlers]]` 内置了主流 AI 训练/RAG/搜索爬虫特征（`GPTBot`、`ClaudeBot`、`PerplexityBot`、`Bytespider`、`Firecrawl`、`Crawl4AI` 等），由 `[l2_agent].ai_crawler_action` 控制动作（`deceive` | `block` | `challenge` | `monitor` | `allow`）。
- 开启 `[l2_agent].detect_scraper_behavior = true` 后，L2 会识别“在时间窗内连续拉取大量独立 HTML 页面却完全不加载静态子资源（CSS/JS/图片）”或“请求间隔方差极低的机械节奏抓取”的隐蔽抓取器（`L2-AI-SCRAPER-BEHAVIOR`）。
- 站点开启 PoW 人机验证时，默认启用 `verify_browser_telemetry = true`，会在验证页采集 `navigator.webdriver`、Playwright/Puppeteer/CDP 痕迹、`Event.isTrusted` 与视口等无感遥测信号，拦截无头/自动化点击并回写 L2 风险分（高敏站点可额外开启 `require_browser_telemetry = true`）。

## 配置示例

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

## 导入 Xray / Yarx YAML POC

将目录里的 Xray / Yarx YAML POC 批量转换成可热重载的陷阱规则包：

```bash
./target/release/nanowaf import-yarx ./path/to/pocs -o rules/yarx_traps.toml
```

放在 `rules/` 下且文件名以 `_traps.toml` 结尾的文件会在启动和热重载时自动合并加载。
