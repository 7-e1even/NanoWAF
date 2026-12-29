# NanoWAF V2 架构与安全设计文档

> **定位**：100% 开源、纯 Rust 单二进制、极致轻量的下一代 **递归解码 DAG + 编译器级 AST 语义 + 解析器差分 + 反 AI 自主渗透 + L3 响应侧兜底 WAF**。
>
> **工程原则**：零黑盒、零业务侵入、严控零误报；以**形式语言词法/AST + 解析器差分 + 抗投毒服务端状态机 + 响应侧流式守卫**构建通用、抗绕过、高准确率的全栈防护。

---

## 1. 四层纵深架构

1. **L0 协议反走私、可信代理链与递归规范化 DAG**（[src/normalize/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/normalize/mod.rs)、[src/proxy/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/proxy/mod.rs)）
   - **可信代理防伪造**：`trusted_proxies` CIDR 右向左解析 `X-Forwarded-For`，外部不可信客户端无法通过伪造 IP 绕过黑名单、限频或 L2 隔离；
   - **协议安全与反走私**：CL.TE / TE.CL / Dup-CL / TE.TE 走私拦截、gzip/deflate 请求体安全解压与解压炸弹防护（`L0-DECOMPRESS-BOMB`）、JSON 深度限制、Proxy-Origin 路径一致性守卫（`strict_path_forwarding`）；
   - **全表面提取与解析器差分（Parser-Differential）**：覆盖全量 Header、Query Key/Value、Form Key/Value、HPP 合并视图（逗号/空格双视图）、JSON 重复键影子值提取（`scan_json_duplicate_keys`）、XML、Multipart 全流 64KB Polyglot 扫描及 RFC 2231 `filename*=`；
   - **递归解码-解析闭环 DAG**：有界 BFS（深度/节点/字节预算）自动展开 `URL / IIS %uXXXX / HTML5 无分号数值实体 / ES6 \u{} / UTF-7 / 128KB Base64 & 双层 Base64 / 嵌套 JSON / Null-as-Space / Unicode Tag` 任意复合封装，并保留血缘链与真实嵌套逃逸计数。
2. **L1 锚点切片 + 编译器级 AST 语义引擎 + 热重载规则包**
   - **SQL 注入（[src/engine/sqli.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/sqli.rs)、[src/engine/sql_ast.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/sql_ast.rs)）**：锚点切片抗 >16KB 大包填充 + 多起点子串 Pratt AST 常量折叠求值（算术/位运算/`IN`/`BETWEEN`/`IS`/`UNHEX`/`SUBSTR`/`REVERSE`/`CONCAT`/`IF`）+ SQL 语法尾校验与英文缩写/Markdown/CSS 颜色/外部搜索 URL 消歧；
   - **XSS & JS AST（[src/engine/xss.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/xss.rs)、[src/engine/js_ast.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/js_ast.rs)）**：WHATWG 引号感知 HTML5 状态机（支持 XML 命名空间 `<x:script>`、属性内 `>`、JSX 回调零误报）+ 定点循环 JS AST 反混淆器（`/re/.source`、八进制字符串、任意空白拼接、数组 `.join()`、`fromCharCode` 算术、`atob`、`unescape`、`.call()`/`constructor.prototype`、JSFuck）；
   - **Shell / 表达式 / XXE / 反序列化 / SSRF（[src/engine/rce.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/rce.rs)、[src/engine/path_ssti_ssrf.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/path_ssti_ssrf.rs)）**：空替换剥离（`` `` ``/`$()`/`$@`）、花括号展开、CLI 参数注入、遥测高熵零误报过滤；统一 OGNL/SpEL/Groovy/Lua/ASP/PHP/CMS/Log4Shell 表达式引擎；外部 DTD XXE 与 XInclude；URL `@` 双侧权威差分 + `.nip.io`/`.sslip.io` + AWS IPv6 IMDS 全格式 SSRF；
   - **上下文风险融合与路由策略（[src/engine/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/mod.rs)）**：支持按路由配置 `RoutePolicy`（自定义阈值、`allow_html_fields`、`allow_code_fields`、`disabled_rules`）与外置 `rules/*.toml` 零重启原子热重载。
3. **L2 抗伪造反 AI Agent 状态机与法定人数 0-Day 画像**（[src/agent/mod.rs](file:///Users/worker/Desktop/NanoWAF/src/agent/mod.rs)）
   - 融合 **IP + UA + Accept-Language + HTTP 头部顺序指纹** 的会话标识；
   - 单参数 + 跨参数喷洒自适应变异闭环检测 + 非阻塞异步 Tarpit 与统一模糊响应切断 AI 梯度；
   - **抗投毒法定人数（Quorum）正向参数画像**：需满足多客户端法定人数与最小干净样本数后才固化基线，防单点投毒并独立拦截未知 0-Day 元字符注入。
4. **L3 流式响应侧守卫（Response Guard & Oracle Killer）**（[src/engine/response.rs](file:///Users/worker/Desktop/NanoWAF/src/engine/response.rs)）
   - 对上游文本响应首块执行 $O(N)$ Aho-Corasick 扫描，实时阻断敏感文件/私钥外泄（`/etc/passwd`、PEM 私钥等）并捕获 SQL/模板报错 Oracle 回写至 L2 风险状态机。

---

## 2. 流水线拓扑

```mermaid
flowchart TD
    Client["Client / Browser / Autonomous AI Agent"] --> L0["L0 trusted_proxies + 协议反走私 + 解压守卫 + 递归规范化 DAG"]
    L0 -->|"走私/解压炸弹/黑名单"| HardBlock["400 / 403 / 413 阻断"]
    L0 --> Rules["外置热重载规则包 (rules/*.toml)"]
    Rules --> L1["L1 锚点切片 + SQL/HTML5/JS/Shell/EL/XXE/SSRF 语义引擎"]
    L1 --> L2["L2 反 AI Agent 状态机 (头部顺序指纹/跨参变异/Quorum 0-Day)"]
    L2 --> Decide{"上下文风险融合决策"}
    Decide -->|"Allow / Monitor"| Proxy["Hyper 异步流式反代 + Proxy-Origin Desync 校验"]
    Decide -->|"Block"| Block403["403 结构化拦截"]
    Decide -->|"Deceive / Tarpit"| Deceive["异步退避延迟 + 统一模糊响应切断 AI 梯度"]
    Proxy --> Upstream["Upstream Web / API 服务"]
    Upstream --> L3["L3 流式响应守卫 (DLP 阻断外泄 / 捕获报错 Oracle 回写 L2)"]
    L3 --> Client
```
