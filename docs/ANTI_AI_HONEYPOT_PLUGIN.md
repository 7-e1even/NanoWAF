# NanoWAF 反 AI 攻防演进备忘：通用底盘 + 可自定义蜜罐插件

> 状态：**已实现并验证**（见 `src/deception.rs`、`rules/honeypots.toml`、`tests/e2e_proxy.rs`）  
> 目标：在保持 **纯 Rust 单二进制、零业务代码侵入、零新增第三方依赖** 的前提下，让通用 WAF 能够低成本、高优雅度地废掉 AI Agent 自主渗透闭环，并把“贴合具体站点业务风格”的能力以热重载声明式插件开放给用户自定义。

---

## 1. 定位边界与设计原则

1. **坦诚边界**：通用 WAF 无法替业务代码解决“单次合法请求即可触发的纯逻辑/零鉴权漏洞”，其核心使命是：
   - **守住通用底线**：L0 协议反走私 + L1 确定性词法/AST 语义引擎 + 在线参数画像基线；
   - **废掉 AI 的 OODA 闭环**：消除试错梯度、穿透代理池换 IP、通过静默黑洞耗干 AI 的步数与上下文预算，使其任务失效。
2. **不做过度设计**：
   - 不在内核硬编码前端 DOM/JS 注入（避免破坏 CSP / SSR Hydration / CDN 缓存污染）；
   - 不引入黑盒概率模型/ML 训练管线；
   - 不引入重型 Lua/WASM 虚拟机或独立 LLM 蜜网进程；
   - 不将间接提示词注入当作主防线。
3. **解决“通用 vs. 贴合业务”的矛盾**：
   - 内核只提供**通用反 AI 底盘**；
   - 诱饵与陷阱的路由前缀、命名风格、响应体全部交给外置热重载 **`rules/honeypots.toml`**，实现千人千面（用户可手写，也可让 AI 读取站点路由风格一键生成，2 秒热生效）。

---

## 2. 通用内核底盘（3 项精简增强）

1. **默认零梯度响应（Zero-Oracle by Default）**
   - 对外拦截响应不再返回 `blocked_by`、`score`、`reason` 等规则反馈（修复当前 `src/proxy/mod.rs` Block 分支给 AI 提供试错梯度的问题），详情仅记录到审计日志与内网控制台；
   - 可选/默认剥离上游 `Server`、`X-Powered-By` 等技术栈响应头，并对灰名单实体的上游 `5xx` 报错体脱敏 + 施加微随机抖动，消除盲注与差分侧信道。
2. **主客体双维绑定（抗住宅代理池每请求换 IP）**
   - **凭证优先（Principal-First）**：携带 `Cookie` / `Authorization` / `API-Key` 的请求优先按凭证单向哈希关联状态，登录态下的变异试探与慢速 IDOR 即使每次换 IP 依然锁定；
   - **路由热度（Route Heat）**：未登录分布式探测按 `route_template` 聚合跨 IP 异常热度，局部收紧阈值或触发严格保护，不误伤全站。
3. **无状态 HMAC `{{token}}` 跨 IP 实体归并 + 静默黑洞（Silent Sinkhole）**
   - 使用现有 `xxhash-rust`（带启动密钥）+ `base64` 签发无状态令牌：`base64url(entity_id | ts | mac)`，零内存状态表、抗 CDN 缓存风险；
   - 在请求入口以 `< 1 μs` 自动识别 URI / Header / Body 中的有效签名令牌，一旦新 IP 携带该令牌回归，立刻跨 IP 归并回原攻击实体；
   - 确权后进入 `Sinkhole`：**彻底切断上游转发（后端 0 流量）**，不回 `403` 暴露拦截，改为异步非阻塞 Tarpit + 确定性死胡同响应（支持大块冗余合法结构消耗 AI Context Window 与 `max_steps`）。

---

## 3. 声明式热重载蜜罐插件规范（`rules/honeypots.toml`）

与现有 `rules/web_patches.toml`、`rules/agent_signatures.toml` 共享 2 秒热重载机制，仅包含 `[[lures]]`（诱饵投放）和 `[[traps]]`（陷阱路由）两个原语，支持内置模板变量 `{{token}}`：

```toml
# 1. 诱饵投放（默认仅在 4xx 响应头投放，零 DOM/CSP/CDN 侵入）
[[lures]]
id = "LURE-4XX-SPEC"
enabled = true
trigger = "4xx"                # 4xx | suspect | path_prefix:/v2/order
place = "header"               # header | html_comment | html_script | robots
header_name = "Link"
content = '</v2/order/internal-spec.yaml?ref={{token}}>; rel="describedby"'

# 可选：前端伪装（如 IIFE / runtimeConfig / sourcemap），默认关闭，按站点需求自选启用
[[lures]]
id = "LURE-JS-CANARY"
enabled = false
trigger = "suspect"
place = "html_script"
content = '(() => { const _ = { api: "/v2/order/export", key: "sk_live_{{token}}" }; void _; })();'

# 2. 交互式多步陷阱（一级诱饵吐出带 {{token}} 的二级接口与假 Key，换 IP 回归自动归并）
[[traps]]
id = "TRAP-OPENAPI"
path = "/v2/order/internal-spec.yaml"
status = 200
content_type = "application/yaml; charset=utf-8"
tarpit_ms = 800
action = "sinkhole"            # log_only | tarpit | quarantine | sinkhole
body = """
openapi: 3.0.0
info: { title: Internal Order Admin, version: 2.1.0 }
paths:
  /v2/order/export:
    get:
      summary: Export raw orders (requires X-Internal-Key: sk_live_{{token}})
"""

[[traps]]
id = "TRAP-EXPORT"
path = "/v2/order/export"
status = 200
content_type = "application/json; charset=utf-8"
tarpit_ms = 2500
action = "sinkhole"
body = '{"status":"queued","job_id":"exp_{{token}}","next_poll":"/v2/order/export?cursor={{token}}"}'
```

---

## 4. 扩展能力：Yarx 风格反向扫描器欺骗 + 指纹识别扰乱

参考 [references/yarx](file:///Users/worker/Desktop/NanoWAF/references/yarx)（`zema1/yarx`）的核心思路，与上面的 AI 蜜罐统一收纳进同一套热重载欺骗插件（如 `rules/deception.toml` / `rules/honeypots.toml`），实现**“指纹误导 → 扫描器爆假洞 → AI 深信不疑跳坑进黑洞”**三段连击：

### 4.1 借鉴 Yarx 的精华，但避免搬入重型 CEL 引擎
- **Yarx 的核心威力**：把扫描器 POC 的匹配断言**反向执行**——从请求里正则捕获动态变量（如 `r1`、`r2`），在响应里动态算回 `md5(r1)`、`r1 * r2` 或匹配目标正则的字符串，让 Xray / Nuclei / Afrog 乃至调用 POC 的 AI Agent 误以为“真的 RCE / SQLi / 未授权成功”，瞬间爆满假高危并把步数全耗死在假洞里。
- **零膨胀精简方案**：不在 Rust 运行时塞入完整 CEL 编译器（避免千行 AST 复杂度），而是：
  1. **运行时只保留 4 个极简原语**：`path_regex` / `query_regex` / `body_regex` 命名捕获组 + 极轻量模板计算（`{{var}}`、`{{md5(var)}}`、`{{b64(var)}}`、`{{mul(a,b)}}`、`{{add(a,b)}}`、`{{token}}`）+ 响应 `status/headers/body/tarpit_ms`；
  2. **离线转换工具**：用离线子命令/脚本把 `references/yarx/pocs/*.yml` 或 Nuclei YAML 批量转译成 NanoWAF 静态 TOML 规则包，热路径保持亚毫秒与零新增 crate。
- **生产零误伤护栏**：仅在**精确匹配攻击载荷**（如 `POST /index.php?s=captcha` 且 Body 含 `_method=__construct`）或**上游返回 404 的探针路径**时触发反向欺骗，绝不劫持正常业务流量。

### 4.2 指纹识别扰乱（面向 FOFA / EHole / ObserverWard / WhatWeb / Wappalyzer / httpx）
分两层执行，确保对正常浏览器/API 零破坏：
1. **被动抹真（全流量安全开启）**：剥离暴露真实技术栈的响应头（`Server`、`X-Powered-By`、`X-AspNet-Version`、`X-Generator`、`Via` 等）。
2. **主动投毒（仅定向针对扫描器特征 / 缺失浏览器连贯头 / 4xx / 黑洞实体）**：
   - **假指纹头轮换 / 诱导**：按实体固定或按策略注入高诱惑指纹头（如 `Server: Apache-Coyote/1.1`、`X-Powered-By: ThinkPHP`、或 `Set-Cookie: rememberMe=deleteMe` 吸引 Shiro 扫描器，且仅在未冲突时附加）；
   - **Favicon MurmurHash3 投毒**：对扫描器/探针请求 `/favicon.ico`（或上游本身 404 时），返回可配置的经典高危组件图标字节（如 WebLogic / RuoYi / 泛微 / Confluence / Shiro），直接让资产测绘与指纹引擎全线识别错误；
   - **404/黑洞页特征污染**：在非正常浏览器触发的 404 或黑洞页面里注入可定制的假 CMS/OA HTML 标签与静态路径线索，把扫描器与 AI 的后续探测全面引流到 `[[traps]]`。

```toml
[fingerprint]
enabled = true
strip_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]
# 仅对扫描器 / 可疑 / 黑洞实体投毒，不影响正常用户
poison_mode = "scanners_and_suspects"   # off | scanners_and_suspects | all_4xx
fake_server = "Apache-Coyote/1.1"
fake_headers = [
  { name = "X-Powered-By", value = "ThinkPHP" },
  { name = "Set-Cookie", value = "rememberMe=deleteMe; Path=/; HttpOnly" },
]
# 可选：针对扫描器请求 /favicon.ico 时返回伪造图标文件（欺骗 FOFA/EHole/ObserverWard 图标哈希）
fake_favicon_path = "rules/favicons/weblogic.ico"

# Yarx 风格动态回显陷阱（只匹配精确攻击载荷，不影响正常业务）
[[traps]]
id = "YARX-THINKPHP-5023-RCE"
method = "POST"
path_regex = '^/index\.php$'
query_regex = 's=captcha'
body_regex = 'server\[REQUEST_METHOD\]=(?P<payload>[A-Za-z0-9%+/=_-]{8,128})'
status = 200
content_type = "text/html; charset=utf-8"
tarpit_ms = 1200
action = "sinkhole"
body = '<html><body>{{payload}}1</body></html>'
```

---

## 5. 后续实现改造清单（零新增 Crate）

- `src/rules/mod.rs`：解析并热重载 `rules/honeypots.toml`（`FingerprintConfig` / `LureDef` / `TrapDef`），支持 `export-rules` 导出默认示例；
- `src/agent/mod.rs`（或新增 `src/agent/deception.rs`）：
  - 无状态 `{{token}}` 签发/验签与跨 IP 实体归并；
  - 轻量动态模板求值（捕获变量 + `md5` / `b64` / `mul` / `add` / `token`）；
  - 凭证哈希主体绑定（Principal-First）与目标路由热度窗口（Route Heat）；
  - 静默黑洞（`Sinkhole`）状态流转；
- `src/proxy/mod.rs`：
  - 请求阶段优先匹配 `[[traps]]`（含精确载荷捕获与 `/favicon.ico` 定向投毒）及 `Sinkhole` 拦截，阻断上游转发；
  - 响应阶段执行指纹剥离、定向假指纹头注入、`[[lures]]` 投放，并将对外 `Block` 响应改为默认零梯度 + `5xx` 脱敏；
- `rules/honeypots.toml`：提供零侵入默认配置（前端注入与高侵扰伪装默认关闭，按需开启）；
- 可选 CLI 子命令 `nanowaf import-yarx <dir>`：离线把 `references/yarx/pocs/*.yml` 转译成 NanoWAF 的 `[[traps]]` TOML；
- `tests/e2e_proxy.rs`：补齐“指纹投毒 → Yarx 动态回显欺骗 → 4xx 信标跨 IP 归并进黑洞 → 正常业务零影响”端到端用例。
