# NanoWAF 架构说明

[English](DESIGN.md) | 简体中文

NanoWAF 是一个带进程内请求/响应检测与嵌入式管理控制台的 HTTP/HTTPS 反向代理。所有模块都编译在单个二进制里，不依赖外置数据库或独立检测进程。

## 请求处理链路

```mermaid
flowchart LR
    C[Client] --> JA4[TLS JA4 Peek]
    JA4 --> Gates[边缘门禁：ACL / 等候室 / 鉴权 / 人机验证 / CC]
    Gates --> L0[L0 归一化与解码 DAG]
    L0 --> Trap[追踪令牌 / 蜜罐陷阱 / 黑洞 / 外部规则包]
    Trap --> L1[L1 语义 AST 引擎]
    L1 --> M1[M1 OpenAPI / 类型格]
    M1 --> L2[L2 行为状态机]
    L2 --> M2[M2 NanoScore GBDT]
    M2 -->|Allow| Proxy[上游 Keep-Alive 连接池]
    M2 -->|Block / Deceive| Reject[403 / 429 / Tarpit / 诱饵响应]
    Proxy --> Up[Upstream] --> L3[L3 响应守卫与防篡改] --> C
```

## 模块说明

### 反代、TLS 与边缘门禁

代码位置：[src/proxy/mod.rs](../src/proxy/mod.rs)、[src/proxy/ja4.rs](../src/proxy/ja4.rs)、[src/proxy/sni.rs](../src/proxy/sni.rs)、[src/proxy/gates.rs](../src/proxy/gates.rs)、[src/proxy/vip.rs](../src/proxy/vip.rs)

- **Fail-Open JA4 指纹提取**：在把 TCP 连接交给 `tokio-rustls` 握手之前，通过 `TcpStream::peek` 读取原始 `ClientHello` 记录，去除 RFC 8701 GREASE 值后计算 FoxIO JA4（`t<ver><sni><cc><ec><alpn>_<cipher_hash>_<ext_hash>`）。遇到分片、畸形或非 TLS 报文直接返回 `None`，不会影响正常握手。
- **SNI 证书与连接池**：`DynamicCertResolver` 按 SNI 动态匹配站点证书；访问上游时通过内存 HTTP/1.1 Keep-Alive 连接池复用长连接，空闲连接若已被上游关闭会自动无感重试一次。
- **边缘门禁**：在进入深层检测前，按顺序处理 IP/JA4 黑白名单、维护模式（`503`）、等候室并发排队、站点独立登录或统一 SSO Cookie、本地 `SHA-256` PoW 人机验证以及滑动窗口 CC 限频。

### L0：协议清理与解码 DAG

代码位置：[src/normalize/mod.rs](../src/normalize/mod.rs)

L0 负责把原始请求整理成统一字段视图，避免解析差异绕过：

- **真实 IP 识别**：只有对端地址落在 `trusted_proxies` 内时才采信 `X-Forwarded-For`。
- **走私与路径规范检查**：拦截冲突的 `Content-Length` / `Transfer-Encoding`、重复 `Content-Type` 走私，以及开启 `strict_path_forwarding` 时的非规范穿越和 CRLF 路径（`..;`、`\r`、`\n`）。
- **多层解压**：按 RFC 9110 逆序解压 `gzip`、`deflate`、`br`、`zstd`，最多 4 层、解压上限 4 MB（`MAX_DECOMPRESS_BYTES`）。损坏压缩流、不支持的编码或解压炸弹按 fail-closed 拦截。
- **有界解码 DAG**：递归展开 URL 编码、过长 UTF-8、HTML5 实体、UTF-7、Base64 片段、空字节、零宽字符、同形字和嵌套 JSON 字符串。设置了递归深度与预算上限（`MAX_DAG_DEPTH = 4`、`MAX_DAG_NEW_FIELDS = 1024`、`MAX_DAG_DECODE_BYTES = 1 MB`），防止恶意嵌套耗尽资源。
- **解析差异标记**：记录重复 Query 参数（HPP）、重复 JSON 键（遮蔽覆盖）和路径差异，传递给后续引擎与 `NanoScore`。

### 欺骗层与热重载规则包

代码位置：[src/deception.rs](../src/deception.rs)、[src/rules/mod.rs](../src/rules/mod.rs)

在 `deceive` 模式下，会先从请求中提取带签名的诱饵追踪令牌（`nw_...`），用于把换 IP 的后续探测归并回同一个实体。命中 `rules/honeypots.toml` 陷阱或已处于静默黑洞中的实体，会直接收到构造响应，请求不会到达上游。

接着执行 `rules/web_patches.toml` 以及自定义 `*.toml` 虚拟补丁规则。后台线程每 2 秒检查一次 `rules_dir` 变动，编译完成后原子替换规则快照。

### L1：语义检测引擎

代码位置：[src/engine/](../src/engine/)

L1 按提取字段所在的上下文类型（路径、查询参数、请求头、Cookie、JSON 叶子值、表单、Multipart、二进制可见串）分别检测：

- **SQL 注入**（[sqli.rs](../src/engine/sqli.rs)、[sql_ast.rs](../src/engine/sql_ast.rs)）：基于锚点切片的词法分析与 Pratt 表达式解析器，支持常量折叠（例如 `(3-2)=(5-4)`、`(7^3)=4`），并过滤普通自然语言、Markdown、URL 以及中文/非 ASCII 文本中引用 SQL 示例的误报。
- **XSS**（[xss.rs](../src/engine/xss.rs)、[js_ast.rs](../src/engine/js_ast.rs)）：带引号感知的 HTML5 状态机配合不动点 JS AST 反混淆器，可还原字符串拼接、数组 join、`String.fromCharCode`、`atob`、八进制/十六进制转义与正则 `.source` 变形。
- **命令注入（RCE）**（[rce.rs](../src/engine/rce.rs)）：Shell 词法器会剥离空展开（`""`、`''`、`$@`），处理 `$IFS`、ANSI-C 引用、变量切片、花括号展开、子 Shell/反引号及命令行参数注入。
- **路径穿越 / SSTI / SSRF / XXE / 反序列化**（[path_ssti_ssrf.rs](../src/engine/path_ssti_ssrf.rs)）：覆盖目录穿越、EL/OGNL/Groovy/FreeMarker/Smarty/Twig/Handlebars/Velocity/ERB 模板注入、外部 DTD、内网/元数据地址 SSRF（含十六进制/八进制/IPv6 变形）与 Java/PHP/Fastjson 常见利用链。词典外置在 `rules/dictionaries.toml`。

每条命中结果都会记录规则 ID、分值、字段位置、样本片段和词法/AST 追踪信息。各类别支持在控制台单独设为 `strict`、`default`、`monitor` 或 `disable`。

### M1：正向安全（OpenAPI 校验与自动类型格推导）

代码位置：[src/schema/mod.rs](../src/schema/mod.rs)

将 OpenAPI 3.0/3.1 JSON 放入 `schemas_dir`（或在控制台上传）后，请求会按路径段、Query/Header 参数及 JSON Body 契约进行校验（支持 `off`、`shadow`、`enforce`）。

未提供文档且开启 `auto_discovery` 时，只有在多个不同客户端贡献了足够多的正常样本（`profiler_quorum_clients` 与 `profiler_min_samples`）后，才会固化参数类型格（整数、数值、布尔、UUID、邮箱、时间、受限字符串），避免单一攻击者投毒基线。推导结果可导出为 OpenAPI JSON。

### L2：行为状态机

代码位置：[src/agent/mod.rs](../src/agent/mod.rs)

以凭据/会话或 IP/追踪令牌实体为键，在滑动时间窗（`window_secs`，受 `max_tracked_clients` 限制）内跟踪：

- 同一路由/参数上的高频变异重试（`mutation_loop_threshold`）与跨参数喷洒
- 慢速 IDOR 遍历（单个路由模板下访问的去重资源 ID 数）
- 异常 4xx/5xx 探测速率及已知扫描器/代理特征（`rules/agent_signatures.toml`）
- 隔离与黑洞计时，以及带并发上限的异步 Tarpit（`max_concurrent_tarpits`），防止拖延连接反向拖垮代理

### M2：NanoScore GBDT

代码位置：[src/ml/mod.rs](../src/ml/mod.rs)

`NanoScore` 是纯 Rust 实现的梯度提升决策树，模型文件位于 `models/nanoscore.json`。为了不影响正常流量延迟，只有当 L0/L1/M1/L2 已经产生了信号（例如多层解码、解析差异、契约违背或低于阻断阈值的低分命中）时才会触发推理。

特征向量由 36 维域名无关的数值比例组成（编码轮数、DAG 深度、AST 得分、引号与运算符密度、香农熵、Schema 匹配状态、L2 历史风险等），刻意不包含主机名、路径或原始词元。推理耗时低于 `1 μs`、热路径零堆分配，并输出贡献度最高的前三个特征。可通过 `nanowaf train-model` 离线重训（按 `Host` 分组切分 OOD 验证集）。

### L3：响应守卫与网页防篡改

代码位置：[src/engine/response.rs](../src/engine/response.rs)、[src/proxy/vip.rs](../src/proxy/vip.rs)

上游响应返回客户端前会经过：

- 预编译 Aho-Corasick 自动机扫描文本响应，拦截 `/etc/passwd`、PEM 私钥、`win.ini` 等敏感泄露，并识别 MySQL/PostgreSQL/Oracle/MSSQL/SQLite/Jinja2/FreeMarker 报错 Oracle；命中报错 Oracle 会回写给 L2，提高该客户端的风险分。
- 对已标记为扫描器或可疑实体的 5xx 响应做报错脱敏与轻微抖动。
- 若站点配置了防篡改基线，比对 HTTP 200 响应的 SHA-256 与基线快照，不一致时按策略执行仅告警、自动回滚安全快照或返回 `503`。

## 存储方式与取舍

配置、站点、ACL 与防篡改基线直接保存在磁盘上的 TOML 配置文件中；规则包位于 `rules/*.toml`；审计日志按行追加到可选的 JSONL 文件（`audit_log_path`）。统计指标、近期事件、限频窗口、等候室队列和 L2 会话状态全部保存在进程内有界 `DashMap` 和环形缓冲里。

这样做的代价是运行态数据默认属于单节点内存；换来的是单文件部署和约 20–60 MB 的内存占用。多节点部署时，同步 `nanowaf.toml` 与 `rules/`，并给所有节点配置相同的 `NANOWAF_CANARY_SECRET`，即可让追踪令牌在节点间互通。
