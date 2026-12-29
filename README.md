<p align="center">
  <img src="assets/logo.svg" alt="NanoWAF Logo" width="108" height="108" />
</p>

<h1 align="center">NanoWAF</h1>

**100% 开源、纯 Rust 单二进制、亚毫秒级第三代 WAF（语义编译 AST + 微秒白盒 GBDT `NanoScore` + 正向 OpenAPI 安全 + TLS JA4 + 反 AI 黑洞）。**

采用 **「L0 递归解码 DAG + L1 锚点切片编译器 AST + 正向 OpenAPI/类型格契约 + M2 微秒白盒 GBDT (`NanoScore`) + L2 抗代理池反 AI 黑洞 + L3 响应侧守卫」** 架构——零外部重依赖、无黑盒漂移、无 GC 抖动、零业务侵入。

## 核心能力
- **L0 协议安全、可信代理链与递归规范化 DAG**：`trusted_proxies` 防 `X-Forwarded-For` 伪造、CL.TE/TE.TE 走私拦截、gzip/deflate 解压与解压炸弹防护、HPP 双视图合并、JSON 重复键影子值扫描、URL/HTML5 无分号实体/UTF-7/128KB 双层 Base64/嵌套 JSON/Null-as-Space 闭环解包。
- **L1 锚点切片 + 确定性 AST 语义引擎 + 外置热重载词典**：
  - **SQL 注入**：锚点切片抗 >16KB 填充 + 多起点子串 Pratt AST 常量折叠（位运算/`IN`/`BETWEEN`/`UNHEX`/`SUBSTR`/`REVERSE`/`CONCAT`）+ 自然语言/Markdown/CSS 消歧；
  - **XSS & JS AST**：WHATWG 引号感知 HTML5 状态机（`<x:script>`、属性内 `>`、JSX 零误报）+ 定点 JS 表达式反混淆器（`/re/.source`、八进制字符串、数组 `.join()`、`fromCharCode` 算术、`atob`、`constructor.prototype`、JSFuck）；
  - **全栈 Web 攻防**：Shell 空替换/花括号/CLI 参数注入、OGNL/SpEL/Groovy/Lua/PHP/ASP/Log4Shell、外部 DTD XXE、反序列化、URL `@` 差分与 `.nip.io`/IPv6 IMDS SSRF、GraphQL 护栏。
- **正向安全（OpenAPI 3.x + Quorum 类型格自动学习）**：导入 `schemas/*.json` 或经 Admin API 强校验路径/Method/参数类型与 Shadow API；无文档时自动按多客户端法定人数推导参数类型格并一键导出标准 OpenAPI 3.0.3 JSON。
- **微秒白盒 GBDT 评分器（`NanoScore`）**：基于 36 维严格域名无关的编译器/协议/Schema IR 特征，内置纯 Rust 牛顿 GBDT 训练器（`nanowaf train-model`，Host 分组 80/20 OOD 留出验证）与 `< 2 μs` 无堆分配白盒推理，输出 `0~100` 细分风险分与 Top-3 特征归因。
- **TLS JA4 + 反 AI 自主渗透黑洞 + L3 响应侧守卫**：Fail-Open `ClientHello` Peek 提取标准 FoxIO JA4 指纹、凭证优先与跨 IP 无状态金丝雀归并、指纹混沌投毒、Yarx 反向 POC 陷阱、静默黑洞（`rules/honeypots.toml`），以及 L3 响应侧 `/etc/passwd`/私钥外泄拦截与报错 Oracle 捕获。

## 快速开始

```bash
# 1. 编译单二进制
cargo build --release

# 2. 启动反代 (:8080) + 嵌入式 Web 安全控制台 (http://127.0.0.1:9090)
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules

# 3. 运行全栈攻防、对抗变异 Fuzzer 与 BlazeHTTP 33,877 (含严格 20% OOD 留出) 评测
./target/release/nanowaf bench --iterations 10000 --blazehttp ./references/SafeLine/blazehttp/testcases

# 4. 纯 Rust 训练并 OOD 校准白盒 NanoScore GBDT 模型
./target/release/nanowaf train-model --blazehttp ./references/SafeLine/blazehttp/testcases --output models/nanoscore.json

# 5. 单载荷可解释 AST & NanoScore 调试
./target/release/nanowaf test-payload --path /api/users --query "id=' OR (7^3)=4--"

# 6. 导出默认规则/词典/蜜罐包到自定义目录
./target/release/nanowaf export-rules ./my-rules
```

详见 [docs/DESIGN.md](docs/DESIGN.md)、[docs/ANTI_AI_HONEYPOT_PLUGIN.md](docs/ANTI_AI_HONEYPOT_PLUGIN.md) 与 [nanowaf.example.toml](nanowaf.example.toml)。

## 开源协议

本项目采用 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) 协议开源。
