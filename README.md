# NanoWAF

**100% 开源、纯 Rust 单二进制、极致轻量的下一代 AST 语义 + 反 AI 自主渗透 WAF。**

采用 **「Rust 编译期词法/AST 语义内核 + 外置热重载规则包 (`rules/*.toml`) + 纯服务端反 AI 渗透状态机」** 架构——无闭源容器、无黑盒逻辑、无 GC 抖动、零业务侵入。

## 核心能力
- **L0 协议安全与深度解码**：IP/CIDR 黑白名单、CL.TE/TE.TE 走私拦截、JSON 嵌套 DoS 防护、URL/HTML/ES6 `\u{}`/双层 Base64/嵌套 JSON 多轮解包、西里尔/希腊同形异义字折叠、Unicode 隐形 Tag 拦截、Polyglot 上传检测。
- **L1 确定性词法 + AST 语义引擎**（全部输出可解释 AST/Token 轨迹）：
  - **SQL 注入**：多方言词法状态机 + **递归下降子串 SQL AST 常量折叠求值器**（直接证明 `(3-2)=(5-4)`、`CONCAT('a','b')=REVERSE('ba')`、`ASCII('A')=65`、`NOT(0)` 等混淆恒真表达式）；
  - **XSS**：HTML/事件/URI 状态机 + **JS 表达式 AST 反混淆器**（自动折叠 `String.fromCharCode(...)`、`atob(...)`、字符串拼接、注释剥离、JSFuck 与构造器逃逸）；
  - **全栈 Web 攻防**：RCE Shell 语义链、Path Traversal / `..;/` / LFI、SSTI / Log4Shell 嵌套折叠、XXE、Fastjson/Java/XStream/PHP/YAML 反序列化、NoSQL/LDAP、全格式混淆 IP SSRF、GraphQL 护栏。
- **L2 纯服务端反 AI Agent、指纹扰乱与可自定义蜜罐插件**：
  - 跨请求**自适应变异闭环检测** + 异步非阻塞 Tarpit 与统一模糊响应**切断 AI 试错梯度** + 慢速 IDOR 遍历检测 + 在线 **0-Day 参数画像异常检测**；
  - **外置热重载欺骗与蜜罐插件 ([rules/honeypots.toml](rules/honeypots.toml))**：全流量抹除真实技术栈头 + 面向扫描器/指纹工具的**超级混杂指纹爆破**（多技术栈响应头/假 Cookie/轮换 `/favicon.ico`/404 混杂 HTML）+ 无状态签名 `{{token}}` 跨 IP 实体归并与**静默黑洞（Sinkhole）** + **Yarx 风格动态回显陷阱**（支持 `{{md5()}}`/`{{mul()}}`/`{{b64()}}` 与 `nanowaf import-yarx` 离线批量导入 Xray YAML POC）。
- **外置热重载规则包 (`rules/*.toml`)**：[rules/web_patches.toml](rules/web_patches.toml)（支持 `all`/`any`/`negate` 多条件组合及自由新增 `.toml` 文件）、[rules/agent_signatures.toml](rules/agent_signatures.toml) 与 [rules/honeypots.toml](rules/honeypots.toml) 修改后自动预编译原子热切换，零重启生效。
- **生产级单二进制运维**：Hyper 1.x 零拷贝流式反代（支持 HTTP/HTTPS 上游与可选原生 `rustls` HTTPS 终止）、SIEM JSONL 持久化审计日志、单二进制内嵌深色安全控制台与红蓝演练台、Prometheus `/metrics`。

## 快速开始

```bash
# 1. 编译单二进制
cargo build --release

# 2. 启动反代 (:8080) + 嵌入式 Web 安全控制台 (http://127.0.0.1:9090)
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules

# 3. 运行红蓝基准与 BlazeHTTP 33,877 真实样本评测
./target/release/nanowaf bench --iterations 20000 --blazehttp ./references/SafeLine/blazehttp/testcases

# 4. 单载荷可解释 AST 调试
./target/release/nanowaf test-payload --path /api/users --query "id=' OR (3-2)=(5-4)--"

# 5. 导出默认规则包（含 honeypots.toml）到自定义目录
./target/release/nanowaf export-rules ./my-rules

# 6. 离线批量转换 Xray/Yarx YAML POC 为 NanoWAF 热重载陷阱规则包
./target/release/nanowaf import-yarx ./references/yarx/pocs --output ./rules/yarx_traps.toml
```

详见 [docs/DESIGN.md](docs/DESIGN.md) 与 [nanowaf.example.toml](nanowaf.example.toml)。
