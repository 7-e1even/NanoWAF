<p align="center">
  <img src="assets/logo.svg" alt="NanoWAF" width="84" height="84" />
</p>

# NanoWAF

NanoWAF 是一个用 Rust 编写的反向代理 WAF。编译后是约 11 MB 的单个二进制文件，内置 React 管理控制台，不需要额外起数据库或外置检测容器。

请求经过协议归一化与反走私检查后，会由 SQL、HTML5/JS、Shell 词法/AST 引擎检测，并可选结合 OpenAPI 3.x 契约校验、进程内白盒 GBDT 评分（`NanoScore`）以及可热重载的蜜罐与拖延层。

开源协议：[AGPL-3.0](LICENSE) · [English](README.md) | 简体中文

## 快速开始

### Docker

```bash
docker run -d --name nanowaf --restart unless-stopped \
  -p 8080:8080 -p 9090:9090 \
  -e NANOWAF_UPSTREAM=http://host.docker.internal:3000 \
  --add-host host.docker.internal:host-gateway \
  -v nanowaf-data:/data \
  ghcr.io/7-e1even/nanowaf:latest
```

或者用 Docker Compose：

```bash
docker compose up -d
```

`8080` 为反代端口，`9090` 为管理控制台（支持顶栏一键切换英文 / 中文），配置与规则持久化在 `/data`。

### 预编译二进制或源码编译

Linux（x86_64、ARM64）、macOS（Apple Silicon）和 Windows（x86_64）的预编译包发布在 [GitHub Releases](https://github.com/7-e1even/NanoWAF/releases)。

本地从源码编译：

```bash
cargo build --release
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules
```

### 管理控制台登录

NanoWAF **没有固定默认密码**，默认用户名为 `admin`（默认监听 `http://127.0.0.1:9090`，Docker 容器中监听 `0.0.0.0:9090`）：

- **自动生成初始密码**：未设置密码时，启动会自动生成形如 `nw-xxxxxxxxxx` 的随机密码并打印到日志（二进制运行直接查看终端输出，Docker 执行 `docker logs nanowaf`）。在控制台修改密码后会自动写入配置文件的 `server.admin_password_hash` 持久化（需通过 `--config` 启动，Docker 默认已启用）。
- **自定义初始密码**：通过环境变量 `NANOWAF_ADMIN_PASSWORD` 指定（如 `-e NANOWAF_ADMIN_PASSWORD=your_password` 或 `NANOWAF_ADMIN_PASSWORD=your_password ./target/release/nanowaf serve ...`），优先级高于配置文件。
- **免登录调试**：仅限受信任的本地环境，启动 `serve` 时可加 `--no-auth` 关闭控制台鉴权。

## 功能概览

- **协议处理与解码（L0）**：拦截 CL.TE / TE.CL 走私和非规范路径穿越（`strict_path_forwarding`）；仅信任 `trusted_proxies` 中的代理传来的 `X-Forwarded-For`；按 RFC 9110 顺序做多层 `gzip`/`deflate`/`br`/`zstd` 解压并设体积上限（失败时 fail-closed）；对 URL 编码、过长 UTF-8、HTML 实体、UTF-7、Base64 和嵌套 JSON 执行有界递归解码 DAG。
- **语义检测与开放插件市场（L1 / 生态）**：带常量折叠的 SQL Pratt AST 解析器、WHATWG 风格 HTML5 状态机与 JS AST 反混淆器、Shell 词法分析器，以及 SSTI、SSI、NoSQLi、LDAP、XXE、SSRF、反序列化检测。组件专项防护规则、蜜罐陷阱、语义诱饵与 AI 识别扩展包统一托管在独立开源仓库 [NanoWAF-Plugins](https://github.com/7-e1even/NanoWAF-Plugins)（主引擎零硬编码内置，首次启动自动拉取安装推荐必装插件，控制台「插件市场」一键装卸与热生效）。
- **正向校验与评分（M1 / M2）**：支持按 OpenAPI 3.x 规范校验 API 请求（`shadow` 或 `enforce`），没有文档时可通过多客户端样本自动推导参数类型格。仅当请求已出现可疑信号时，才会进入 36 维纯 Rust GBDT（`NanoScore`，`< 1 μs` 推理）做补充打分并给出特征归因。
- **蜜罐反制与响应检查（L2 / L3）**：Fail-Open TLS ClientHello JA4 指纹提取、变异重试与慢速 IDOR 跟踪、跨 IP 诱饵追踪令牌、Yarx 风格反向 POC 陷阱、异步 Tarpit 与静默黑洞，以及响应体敏感外泄（`/etc/passwd`、私钥等）和数据库/模板报错 Oracle 检测。
- **反代与控制台**：多站点 SNI HTTPS、HTTP/HTTPS 上游 Keep-Alive 连接池、IP/JA4 黑白名单、CC 限频与等候室排队、本地 PoW 人机验证、站点前置鉴权与统一 SSO、网页防篡改基线、Webhook/Syslog 告警及 HTML/Markdown 报表导出。

## 基准评测

下面 NanoWAF 与 SafeLine v9.4.7 的本地数据都在同一台机器、同一个上游服务和同一个压测/回放客户端下测得。两者的单 IP 频控和 CC 封禁均已关闭，以便单独对比 WAF 检测与反代开销。

### 资源占用与反代吞吐

| 指标 | NanoWAF（原生单进程） | NanoWAF（Docker `host`） | SafeLine v9.4.7（社区版） | ModSecurity (CRS) | Coraza (Go + CRS) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 部署方式 | 单二进制（~11 MB）+ 内置 UI | 单容器 + 内置 UI | 7 容器编排（Tengine、detector、PG 等） | Nginx/Apache 模块，无内置 UI | Go 库 / Caddy / Envoy 插件，无内置 UI |
| 内存占用（RSS） | 压测下 ~35–60 MB | 压测后 ~21 MB | 空载 ~768 MB，压测后 ~1.37 GB | 偏低至中等（随规则与并发增长） | 偏低至中等（随 Go GC 波动） |
| 检测方式 | L0 DAG + L1 AST + OpenAPI + GBDT | 同左 | 独立 detector 进程语义分析 + 规则 | SecLang 正则规则 | SecLang 正则规则 |
| `GET`（C=1 / C=64） | 11,731 / 54,145 QPS | 5,738 / 30,086 QPS | 3,812 / 16,007 QPS | — | — |
| `POST JSON 80B`（C=32） | 42,709 QPS (0.75 ms) | 24,839 QPS (1.29 ms) | 13,463 QPS (2.38 ms) | — | — |
| `POST JSON 4KB`（C=16） | 26,113 QPS (0.61 ms) | 12,369 QPS (1.29 ms) | 3,255 QPS (4.91 ms) | — | — |
| `403` 拦截路径（C=64） | 87,564 QPS (0.73 ms) | 44,981 QPS (1.42 ms) | 13,261 QPS (4.82 ms) | — | — |

### 三套公开测试集准确度

**BlazeHTTP**（33,877 条真实 HTTP 代理回放样本，C=16）。ModSecurity 和 Cloudflare 的数值引自 [BlazeHTTP](https://github.com/chaitin/blazehttp) 官方公开结果，未在本地复测。

| WAF / 配置 | 检出率 TPR（403 / 非200） | 误报率 FPR（403 / 非200） | 准确率 | 耗时 / 吞吐 | 平均 / P99 延迟 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| NanoWAF（默认） | 96.50% / 97.57% | 0.084% / 0.096% | 99.85% | 1.45s / 23,328 RPS | 0.61 ms / 3.27 ms |
| SafeLine v9.4.7（平衡，本地实测） | 81.59% / 81.75% | 0.021% / 0.021% | 99.63% | 7.25s / 4,668 RPS | 3.29 ms / 15.62 ms |
| SafeLine v9.4.7（高强度，本地实测） | 89.34% / 89.50% | 0.093% / 0.096% | 99.71% | 6.11s / 5,539 RPS | 2.76 ms / 14.37 ms |
| ModSecurity（CRS PL1 / PL4，官方） | 69.74% / 94.61% | 17.58% / 52.46% | 82.20% / 48.34% | — | — |
| Cloudflare 免费版（官方） | 10.70% | 0.07% | 98.40% | — | — |

按 Host 分组留出 20% 做 OOD 验证时，NanoWAF 的 TPR 为 99.39%、FPR 为 0.115%。关闭 `NanoScore` 仅运行确定性 L0+L1 引擎时，该样本集的检出率保持一致。

**GoTestWAF 与 waf-bypass**（[GoTestWAF](https://github.com/wallarm/gotestwaf) 共 822 条请求、[waf-bypass](https://github.com/nemesida-waf/waf-bypass) 共 2,997 条请求，全部本地实测）：

| WAF / 配置 | GoTestWAF 综合分 | GoTestWAF 检出 (TP) | GoTestWAF 误报 (FP) | waf-bypass 检出 (TPR) | waf-bypass 误报 (FP) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| NanoWAF（默认） | 87.46% | 93.81% (637/679) | 0.00% (0/141) | 82.48% (2,472/2,997) | 0.00% (0/9) |
| SafeLine v9.4.7（平衡） | 55.26% | 53.81% (360/669) | 0.00% (0/141) | 59.73% (1,790/2,997) | 0.00% (0/9) |
| SafeLine v9.4.7（高强度） | 69.09% | 67.02% (445/664) | 2.13% (3/141) | 72.41% (2,170/2,997) | 0.00% (0/9) |

在 GoTestWAF 中，NanoWAF 对 8 KB–128 KB 填充绕过以及 SQLi、RCE、SSTI、SSI、NoSQLi、LDAP、LFI、CRLF 均为 100% 检出（0 请求失败）；在 `waf-bypass` 中，SSI / API / RFI 为 100%，XSS 绕过 87.8%，SSRF 81.3%，LDAP 78.6%。

### 原生反代细项

Release 编译，直连上游基线延迟 `0.034 ms`：

| 测试项 | 吞吐 | 平均延迟 | P50 / P99 |
| :--- | ---: | ---: | ---: |
| 纯检测引擎（单核，clean JSON） | ~30,000 req/s | ~0.03 ms | 35 μs / 48 μs |
| `NanoScore` GBDT 推理（48 树） | — | 0.19 μs | — |
| HTTP 反代 `GET`（C=1 / C=64） | 11,731 / 54,145 QPS | 0.085 / 1.179 ms | 0.083 / 2.864 ms |
| HTTP 反代 `POST JSON 80B`（C=1 / C=32） | 9,951 / 42,709 QPS | 0.100 / 0.747 ms | 0.097 / 2.325 ms |
| HTTP 反代 `POST JSON 4KB`（C=1 / C=16） | 5,888 / 26,113 QPS | 0.169 / 0.610 ms | 0.166 / 1.759 ms |
| HTTP 反代 `POST 32KB` / `32KB gzip`（C=1） | 1,180 / 1,400 QPS | 0.846 / 0.713 ms | 0.778 / 0.853 ms |
| HTTP `403` 拦截路径（C=64） | 87,564 QPS | 0.729 ms | 0.685 / 1.843 ms |

## 常用命令与二次开发

```bash
cargo test                                                        # 单元与端到端测试
./target/release/nanowaf bench --iterations 10000                 # 内置攻防与速度基准
./target/release/nanowaf bench --blazehttp ./path/to/testcases    # 回放 BlazeHTTP 样本集
./target/release/nanowaf test-payload --query "id=' OR (7^3)=4--" # 调试单个载荷并输出追踪信息
./target/release/nanowaf export-rules ./my-rules                  # 导出内置默认规则包
./target/release/nanowaf train-model --blazehttp ./testcases      # 重新训练 models/nanoscore.json
```

修改前端控制台时，需要先在 `web/` 下构建静态产物（Rust 端通过 `rust-embed` 打包 `web/dist`），再重新编译：

```bash
cd web && pnpm install && pnpm build
cd .. && cargo build --release
```

推送 `v*` 标签会自动触发发版流水线，构建 4 个平台的二进制包，并将 `linux/amd64` + `linux/arm64` 多架构镜像推到 GHCR。

## 相关文档

- [架构与请求处理链路](docs/DESIGN.zh-CN.md)
- [蜜罐与反制插件配置（`rules/honeypots.toml`）](docs/ANTI_AI_HONEYPOT_PLUGIN.zh-CN.md)
- [配置示例](nanowaf.example.toml)

本项目基于 [AGPL-3.0](LICENSE) 协议开源。管理控制台基础框架衍生自 `shadcn-admin`（MIT 协议，见 [web/LICENSE-shadcn-admin](web/LICENSE-shadcn-admin)）。
