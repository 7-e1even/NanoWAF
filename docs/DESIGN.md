# NanoWAF V3 架构与安全设计文档（第三代顶尖 WAF）

> **定位**：100% 开源、纯 Rust 单二进制、亚毫秒级 **第三代语义编译 + 微秒白盒 GBDT (`NanoScore`) + 正向 OpenAPI 安全 + TLS JA4 + 反 AI 自主渗透黑洞 WAF**。
>
> **工程原则**：零外部重依赖、零黑盒漂移、严控零误报；将形式语言编译器、正向 API 契约校验、可解释微秒级决策树与主动欺骗黑洞融为一体。

---

## 1. 五大核心支柱（第三代架构）

1. **L0 协议反走私、可信代理链与递归规范化 DAG**（[src/normalize/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/normalize/mod.rs)、[src/proxy/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/proxy/mod.rs)）
   - `trusted_proxies` CIDR 右向左解析 `X-Forwarded-For` 防 IP 伪造；`strict_path_forwarding` 消除 Proxy-Origin Desync；
   - CL.TE / TE.CL / Dup-CL / TE.TE 请求走私阻断、gzip/deflate 解压与解压炸弹防护（`L0-DECOMPRESS-BOMB`）、JSON 嵌套深度限制；
   - 全表面解析与解析器差分（Parser-Differential）：全量 Header / Query Key / Form Key、HPP 逗号/空格双视图合并、JSON 重复键影子值提取、无头 Multipart 边界推断、RFC 2231 `filename*=`、64KB Polyglot 扫描；
   - 有界 BFS 递归解码-解析闭环 DAG：自动展开 `URL / %uXXXX / HTML5 无分号数值实体 / UTF-7 / 128KB & 双层 Base64 / 嵌套 JSON / Null-as-Space / Unicode Tag` 任意复合封装。
2. **L1 锚点切片 + 编译器级 AST 引擎 + 外置热重载规则/词典**
   - **SQL**：锚点切片抗 >16KB 填充 + 多起点子串 Pratt AST 常量折叠（算术/位运算/`IN`/`BETWEEN`/`IS`/`UNHEX`/`SUBSTR`/`REVERSE`/`CONCAT`/`IF`）+ 自然语言尾校验与 Markdown/CSS/搜索 URL 消歧（[src/engine/sqli.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/sqli.rs)、[src/engine/sql_ast.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/sql_ast.rs)）；
   - **HTML5 & JS AST**：WHATWG 引号感知状态机（支持 `<x:script>` 命名空间、属性内 `>`、JSX 零误报）+ 定点 JS 表达式折叠器（`/re/.source`、八进制字符串、任意拼接、`.join()`、`fromCharCode` 算术、`atob`、`unescape`、`.call()`/`constructor.prototype`、JSFuck）（[src/engine/xss.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/xss.rs)、[src/engine/js_ast.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/js_ast.rs)）；
   - **Shell / EL / XXE / SSRF**：空替换剥离（`` `` ``/`$()`/`$@`）、花括号展开、CLI 参数注入、高熵遥测零误报；统一 OGNL/SpEL/Groovy/Lua/PHP/ASP/CMS/Log4Shell；外部 DTD XXE 与 XInclude；URL `@` 双侧差分 + `.nip.io`/`.sslip.io` + AWS IPv6 IMDS SSRF（[src/engine/rce.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/rce.rs)、[src/engine/path_ssti_ssrf.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/path_ssti_ssrf.rs)）；
   - **热重载规则与外置词典**：`rules/web_patches.toml`、`rules/agent_signatures.toml`、`rules/dictionaries.toml`、`rules/honeypots.toml` 2 秒自动原子热切换。
3. **正向安全引擎：OpenAPI 3.x 强校验 + Quorum 类型格自动推导**（[src/schema/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/schema/mod.rs)）
   - 支持导入/热重载标准 OpenAPI 3.0/3.1 JSON（`schemas/*.json` 或 `POST /api/schemas/openapi`），强校验路径参数、HTTP Method、Query、JSON Body 类型/范围/枚举/正则/必填字段及 Shadow API；
   - 无文档时通过多客户端 Quorum **类型格（Type-Lattice）**自动学习每个参数的精确语义类型，支持正常文本演进无误报放宽，并可通过 `GET /api/schemas/export` 一键导出标准 OpenAPI 3.0.3 JSON。
4. **微秒级白盒 GBDT 上下文评分器 —— `NanoScore`**（[src/ml/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/ml/mod.rs)）
   - 仅提取 36 维**严格域名无关**的编译器/协议/混淆/Schema 归一化特征（绝不使用 Host/Path 等易过拟合业务特征）；
   - 内置纯 Rust 2 阶牛顿梯度提升树训练器（`nanowaf train-model`）与 `< 2 μs` 无堆分配白盒推理引擎，采用 **Host/路由分组 80/20 OOD 留出验证** 与非对称误报惩罚，输出 `0~100` 连续风险分（`global/sqli/xss/rce/evasion`）及 Top-3 特征归因，并支持 `models/nanoscore.json` 热重载。
5. **TLS JA4 指纹 + 反 AI 自主渗透黑洞 + L3 流式响应侧守卫**（[src/proxy/ja4.rs](file:///Users/worker/Desktop/NanoWAF/src/proxy/ja4.rs)、[src/deception/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/deception/mod.rs)、[src/agent/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/agent/mod.rs)、[src/engine/response.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/response.rs)）
   - 非破坏性 Fail-Open `TcpStream::peek` 提取标准 FoxIO **TLS JA4 指纹**，结合 HTTP 头部顺序识别伪造浏览器的自动化工具；
   - 凭证优先（Principal-First）+ 路由热度（Route Heat）+ 无状态签名金丝雀跨 IP 归并 + 指纹混沌投毒 + Yarx 反向 POC 陷阱 + 静默黑洞（Silent Sinkhole）；
   - L3 流式响应守卫实时拦截 `/etc/passwd` 与私钥外泄，并将 SQL/模板报错 Oracle 回写至 L2 状态机。

---

## 2. 流水线拓扑

```mermaid
flowchart TD
    Client["Client / Browser / Autonomous AI Agent"] --> JA4["Fail-Open TLS ClientHello Peek -> JA4 指纹"]
    JA4 --> L0["L0 trusted_proxies + 协议反走私 + 解压守卫 + 递归规范化 DAG"]
    L0 -->|"走私/解压炸弹/黑名单"| HardBlock["400 / 403 / 413 零梯度阻断"]
    L0 --> Decept["Canary 跨 IP 归并 + Honeypot/Yarx 陷阱 + 静默黑洞"]
    Decept -->|"命中陷阱/黑洞"| Sinkhole["异步 Tarpit + 拟真死胡同 (后端 0 流量)"]
    Decept --> Rules["外置热重载规则/词典 (rules/*.toml)"]
    Rules --> L1["L1 锚点切片 + SQL/HTML5/JS/Shell/EL/XXE/SSRF 编译器引擎"]
    L1 --> Schema["M1 正向安全 (OpenAPI 3.x 契约校验 + Quorum 类型格)"]
    Schema --> L2["L2 反 AI 状态机 (JA4/凭证绑定/跨参变异/慢速IDOR)"]
    L2 --> ML["M2 NanoScore 微秒白盒 GBDT (36维编译IR + Dual-Gate)"]
    ML --> Decide{"双门控决策"}
    Decide -->|"Allow / Monitor"| Proxy["Hyper 异步流式反代 + Desync 校验"]
    Decide -->|"Block / Deceive"| Reject["零梯度阻断 / Tarpit 欺骗"]
    Proxy --> Upstream["Upstream Web / API 服务"]
    Upstream --> L3["L3 流式响应守卫 (DLP 外泄阻断 + Oracle 回写 + 4xx 诱饵投放)"]
    L3 --> Client
```
