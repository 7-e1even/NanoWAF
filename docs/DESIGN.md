# NanoWAF 架构说明

纯 Rust 单二进制反向代理 WAF，零外部重依赖，内置热重载规则、白盒评分与管理控制台。

## 请求处理流水线

```mermaid
flowchart LR
    C[Client] --> JA4[TLS JA4 Peek]
    JA4 --> L0[L0 协议反走私与递归解码]
    L0 --> Trap[蜜罐 / 静默黑洞 / 虚拟补丁]
    Trap --> L1[L1 SQL/HTML5/JS/Shell AST]
    L1 --> Schema[M1 OpenAPI / 类型格]
    Schema --> L2[L2 反 AI 行为状态机]
    L2 --> ML[M2 NanoScore GBDT]
    ML -->|Allow| Proxy[Keep-Alive 连接池反代]
    ML -->|Block/Deceive| Reject[403 / Tarpit 欺骗]
    Proxy --> Up[Upstream] --> L3[L3 响应 DLP / 报错脱敏] --> C
```

## 核心模块

| 层级 | 代码位置 | 职责 |
| :--- | :--- | :--- |
| **Proxy & TLS** | [src/proxy/mod.rs](../src/proxy/mod.rs), [src/proxy/ja4.rs](../src/proxy/ja4.rs), [src/proxy/sni.rs](../src/proxy/sni.rs) | 多站点 SNI HTTPS、HTTP/HTTPS 上游 Keep-Alive 连接池、JA4 指纹提取、CC/PoW/鉴权/防篡改门禁 |
| **L0 协议与解码** | [src/normalize/mod.rs](../src/normalize/mod.rs) | `trusted_proxies` XFF 解析、CL.TE/TE.CL 反走私、多层解压（gzip/deflate/br/zstd）、有界递归解码 DAG |
| **L1 语义引擎** | [src/engine/](../src/engine/) | SQL Pratt AST、HTML5 状态机 + JS AST 反混淆、Bash/RCE、SSTI/XXE/SSRF/反序列化与 `rules/*.toml` 热重载补丁 |
| **M1 正向安全** | [src/schema/mod.rs](../src/schema/mod.rs) | OpenAPI 3.x 强校验，无文档时通过多客户端 Quorum 自动推导参数类型格并导出 OpenAPI JSON |
| **M2 NanoScore** | [src/ml/mod.rs](../src/ml/mod.rs) | 36 维域名无关编译特征的纯 Rust 白盒 GBDT（`< 1 μs` 推理，Top-3 归因），支持 `nanowaf train-model` 重训 |
| **L2 反 AI 欺骗** | [src/agent/mod.rs](../src/agent/mod.rs), [src/deception.rs](../src/deception.rs) | 凭证优先跟踪、慢速 IDOR / 变异重试识别、跨 IP 金丝雀归并、指纹投毒与 Yarx 反向陷阱 |
| **L3 响应守卫** | [src/engine/response.rs](../src/engine/response.rs) | 拦截 `/etc/passwd` / 私钥等敏感外泄，捕获报错 Oracle 并回写 L2 状态机 |
