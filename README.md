<p align="center">
  <img src="assets/logo.svg" alt="NanoWAF Logo" width="108" height="108" />
</p>

<h1 align="center">NanoWAF</h1>

<p align="center">
  <strong>100% 开源、纯 Rust 单二进制、亚毫秒级第三代 WAF 与反 AI 安全网关</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/rust-2024-orange.svg" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/console-embedded%20React%20UI-0ea5e9.svg" alt="Embedded Console" />
</p>

采用 **「L0 协议反走私与递归解码 DAG + L1 锚点切片编译器 AST + 正向 OpenAPI/类型格契约 + M2 微秒白盒 GBDT (`NanoScore`) + L2 抗代理池反 AI 蜜罐黑洞 + L3 响应侧守卫」** 架构——单二进制内嵌完整现代 Web 控制台，零外部重依赖、无黑盒漂移、无 GC 抖动、零业务侵入。

---

## 核心能力

- **L0 协议安全、Fail-Closed 解析与多编码解压 DAG**：
  - `trusted_proxies` 防 `X-Forwarded-For` 伪造、`strict_path_forwarding` 消除代理-源站解析差分、CL.TE/TE.CL/重复 `Content-Type` 走私阻断；
  - 纯 Rust 支持 RFC 9110 多层 `gzip` / `deflate` / `br` (Brotli) / `zstd` 逐层解压与解压炸弹防护，对不支持或损坏编码严格 Fail-Closed 拒绝；
  - 统一可配置解析预算（Query / Cookie / Form / JSON 深度与节点 / Multipart / 全流二进制可打印串抽取），拒绝静默截断绕过；全量检测 Cookie 名、JSON 键、Multipart 字段名、CRLF 响应头注入与递归复合编码（URL / `%uXXXX` / HTML5 实体 / UTF-7 / 双层 Base64 / 嵌套 JSON）。
- **L1 锚点切片 + 编译器级 AST 语义引擎 + 热重载虚拟补丁**：
  - **SQL 注入**：首/尾锚点切片抗超大填充 + 多起点子串 Pratt AST 常量折叠（位运算 / `IN` / `BETWEEN` / `UNHEX` / `SUBSTR` / `REVERSE` / `CONCAT`）+ 自然语言与 Markdown/CSS 消歧；
  - **XSS & JS AST**：WHATWG 引号感知 HTML5 状态机 + 定点 JS 表达式反混淆器（`/re/.source`、八进制字符串、`.join()`、`fromCharCode`、`atob`、`constructor.prototype`、JSFuck）；
  - **RCE / SSTI / XXE / SSRF / 反序列化**：Bash `$'...'` ANSI-C 转义与 `${PATH:0:1}` 子串展开归一化、通用 `$()` / 反引号与全分隔符 RCE 检测；覆盖 FreeMarker / Smarty / Handlebars / Twig / Velocity / ERB / OGNL / SpEL / Log4Shell；外部 DTD XXE、URL `@` 差分与 IPv6 IMDS SSRF、GraphQL 护栏；
  - **独立热重载虚拟补丁（CVE Patches）**：通过 TOML 或 Web 控制台「漏洞补丁」一键增删改与原子热重载。
- **正向安全（OpenAPI 3.x + Quorum 类型格自动学习）**：
  - 导入 `schemas/*.json` 或经控制台强校验路径、Method、参数类型与 Shadow API；无文档时自动按多客户端法定人数推导参数类型格并一键导出标准 OpenAPI 3.0.3 JSON。
- **微秒白盒 GBDT 评分器（`NanoScore`）**：
  - 基于 36 维严格域名无关的编译器/协议/Schema IR 特征，内置纯 Rust 牛顿 GBDT 训练器（`nanowaf train-model`）与 `< 2 μs` 无堆分配推理，输出 `0~100` 细分风险分与 Top-3 特征归因。
- **TLS JA4 + 反 AI 自主渗透蜜罐黑洞 + L3 响应侧守卫**：
  - Fail-Open `ClientHello` Peek 提取标准 FoxIO JA4 指纹、跨 IP 无状态金丝雀归并、指纹混沌投毒、Yarx 反向 POC 陷阱、Tarpit 静默黑洞（`rules/honeypots.toml`），以及 L3 响应侧敏感文件/私钥外泄拦截与报错 Oracle 捕获。
- **单二进制内嵌现代 Web 安全控制台（零额外部署）**：
  - 通过 `rust-embed` 内嵌 React + TypeScript 控制台，支持多站点 SNI HTTPS 托管、实时统计报表与防护大屏、攻击记录与 12 项语义模块调优、独立漏洞补丁管理、IP 黑白名单与多条件自定义规则、CC 限频与无上限并发等候室、本地 PoW 人机验证、应用登录门禁与统一认证（SSO）、网页防篡改、多渠道告警与 SIEM 审计。

---

## 快速开始

### 1. 编译与启动

```bash
# 编译单二进制（已内置编译好的 Web 控制台静态资源）
cargo build --release

# 启动反向代理 (:8080) + Web 安全控制台 (http://127.0.0.1:9090)
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules
```

首次启动时控制台会自动初始化管理员凭证（也可在本地开发体验时追加 `--no-auth` 跳过登录）。

### 2. 测试与基准评测

```bash
# 运行单元与端到端代理回归测试
cargo test

# 运行内置攻防覆盖、对抗变异与吞吐基准测试
./target/release/nanowaf bench --iterations 10000

# 单载荷可解释 AST & NanoScore 调试
./target/release/nanowaf test-payload --path /api/users --query "id=' OR (7^3)=4--"

# 导出默认规则/词典/蜜罐包到自定义目录
./target/release/nanowaf export-rules ./my-rules
```

### 3. 前端控制台二次开发（可选）

```bash
cd web
pnpm install
pnpm dev      # 本地开发服务器 (代理 /api 至 127.0.0.1:9090)
pnpm build    # 构建产物至 web/dist，随后 cargo build --release 即可嵌入单二进制
```

---

## 架构与文档

- [架构与安全设计文档](docs/DESIGN.md)
- [反 AI 蜜罐与反向欺骗插件说明](docs/ANTI_AI_HONEYPOT_PLUGIN.md)
- [完整配置示例](nanowaf.example.toml)

---

## 开源协议

- 本项目采用 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) 协议开源。
- 嵌入式 Web 控制台部分基础界面框架基于 MIT 协议的 `shadcn-admin`（保留声明见 [web/LICENSE-shadcn-admin](web/LICENSE-shadcn-admin)）。
