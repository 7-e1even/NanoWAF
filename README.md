<p align="center">
  <img src="assets/logo.svg" alt="NanoWAF Logo" width="96" height="96" />
</p>

<h1 align="center">NanoWAF</h1>

<p align="center">
  <strong>纯 Rust 单二进制、亚毫秒级语义 WAF 与反 AI 安全网关</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/rust-2024-orange.svg" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/binary-~11MB%20single%20file-0ea5e9.svg" alt="Single Binary" />
</p>

单二进制（~11 MB，内置 React 控制台），无需 Docker 集群或外置数据库。采用「协议解码与反走私 + SQL/HTML5/JS/Shell 语义 AST 引擎 + 正向 OpenAPI 校验 + 微秒白盒 GBDT (`NanoScore`) + 反 AI 蜜罐黑洞」架构。

---

## 核心能力

- **协议与解码（L0）**：CL.TE/TE.CL 走私阻断、`trusted_proxies` 防 XFF 伪造、多层 `gzip/deflate/br/zstd` 解压与炸弹防护、递归解码（URL / 过长 UTF-8 / HTML5 实体 / UTF-7 / Base64 / 嵌套 JSON）。
- **语义检测与虚拟补丁（L1）**：SQL Pratt AST 常量折叠、HTML5 状态机 & JS AST 反混淆、Bash/RCE/SSI/SSTI/NoSQLi/LDAP/XXE/SSRF/反序列化检测；支持 `rules/*.toml` 与控制台热重载 CVE 虚拟补丁。
- **正向安全与白盒评分（M1 / M2）**：OpenAPI 3.x 契约校验 + 自动类型格学习；36 维域名无关编译特征的纯 Rust GBDT（`< 1 μs` 推理，可解释归因）。
- **反 AI 渗透与响应守卫（L2 / L3）**：TLS JA4 指纹、跨 IP 无状态金丝雀归并、Yarx 反向 POC 陷阱、Tarpit 静默黑洞，以及响应侧敏感信息防泄漏（DLP）。
- **开箱即用控制台**：多站点 SNI HTTPS、HTTP/HTTPS 上游 Keep-Alive 连接池、IP 黑白名单、CC 限频与等候室、本地 PoW 人机验证、站点登录/SSO、网页防篡改与告警审计。

---

## 横向对比与基准评测

以下 NanoWAF 与 **雷池 SafeLine v9.4.7** 的全部准确度、吞吐、延迟与内存数据均在同一台主机、同一上游与相同压测客户端下同机实测（均关闭单 IP 频控/CC 封禁，仅测纯 WAF 检测与反代性能）。

### 1. 架构、资源与同机反代吞吐对比

| 维度 | **NanoWAF（原生单进程）** | **NanoWAF（Docker `host`）** | **雷池 SafeLine v9.4.7（社区版）** | **ModSecurity (CRS)** | **Coraza (Go + CRS)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **部署形态** | **单二进制 (~11 MB)**，内置 Web UI | 单容器镜像，内置 Web UI | 多容器集群（7 容器：Tengine/Detector/PG 等） | Nginx/Apache 动态模块，无原生 UI | Go 库/Caddy/Envoy 插件，无原生 UI |
| **内存占用** | **~35–60 MB**（含压测） | **~21 MB**（压测后实测） | 空载 ~768 MB，压测后 **~1.37 GB** | 轻~中（随规则与并发增长） | 轻~中（Go GC 随流量波动） |
| **检测机制** | L0 解码 DAG + L1 AST 语义 + OpenAPI + 白盒 GBDT | 同左 | 语义分析（独立 detector 服务）+ 规则 | SecLang 正则规则集 | SecLang 正则规则集 |
| **`GET` 吞吐（C=1 / C=64）** | **11,731 / 54,145 QPS** | **5,738 / 30,086 QPS** | 3,812 / 16,007 QPS | 高并发受锁与正则制约 | 并发扩展优于 ModSecurity |
| **`POST JSON 80B`（C=32）** | **42,709 QPS**（0.75 ms） | **24,839 QPS**（1.29 ms） | 13,463 QPS（2.38 ms） | — | — |
| **`POST JSON 4KB`（C=16）** | **26,113 QPS**（0.61 ms） | **12,369 QPS**（1.29 ms） | 3,255 QPS（4.91 ms） | — | — |
| **403 拦截路径（C=64）** | **87,564 QPS**（0.73 ms） | **44,981 QPS**（1.42 ms） | 13,261 QPS（4.82 ms） | — | — |

### 2. 三套独立测试集同机准确度对比

**A. BlazeHTTP 全量样本集（33,877 条真实 HTTP 代理回放，C=16）**（ModSecurity / CloudFlare 为 [BlazeHTTP](https://github.com/chaitin/blazehttp) 官方公开数据）：

| WAF / 模式 | 检出率 (TPR) | 误报率 (FPR) | 准确率 (Acc) | 耗时 / 吞吐 | 平均 / P99 延迟 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **NanoWAF（默认，403 / 非200）** | **96.50%** / **97.57%** | 0.084% / 0.096% | **99.85%** | **1.45s / 23,328 RPS** | **0.61 ms / 3.27 ms** |
| **雷池 SafeLine v9.4.7（平衡，同机实测）** | 81.59% / 81.75% | **0.021%** / **0.021%** | 99.63% | 7.25s / 4,668 RPS | 3.29 ms / 15.62 ms |
| **雷池 SafeLine v9.4.7（高强度，同机实测）** | 89.34% / 89.50% | 0.093% / 0.096% | 99.71% | 6.11s / 5,539 RPS | 2.76 ms / 14.37 ms |
| ModSecurity（CRS PL1 / PL4，官方） | 69.74% / 94.61% | 17.58% / 52.46% | 82.20% / 48.34% | — | — |
| CloudFlare（免费版，官方） | 10.70% | 0.07% | 98.40% | — | — |

> 说明：NanoWAF 严格 OOD 20% 留出验证 TPR **99.39%** / FPR **0.115%**；关闭 `NanoScore` GBDT 仅跑纯确定性 L0+L1 引擎时检出率保持一致。

**B. 跨数据集泛化同机对比（Wallarm GoTestWAF 822 请求 + Nemesida waf-bypass 2,997 请求）**：

| WAF / 模式 | [GoTestWAF](https://github.com/wallarm/gotestwaf) 综合分 | GoTestWAF 攻击检出 (TP) | GoTestWAF 误报 (FP) | [waf-bypass](https://github.com/nemesida-waf/waf-bypass) 攻击检出 (TPR) | waf-bypass 误报 (FP) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **NanoWAF（默认）** | **87.46%** | **93.81%** (637/679) | **0.00%** (0/141) | **82.48%** (2,472/2,997) | **0.00%** (0/9) |
| **雷池 SafeLine v9.4.7（平衡，实测）** | 55.26% | 53.81% (360/669) | **0.00%** (0/141) | 59.73% (1,790/2,997) | **0.00%** (0/9) |
| **雷池 SafeLine v9.4.7（高强度，实测）** | 69.09% | 67.02% (445/664) | 2.13% (3/141) | 72.41% (2,170/2,997) | **0.00%** (0/9) |

> 单项亮点：NanoWAF 在 GoTestWAF 的 8KB–128KB 填充绕过 / SQLi / RCE / SSTI / SSI / NoSQLi / LDAP / LFI / CRLF 均为 **100%**（0 请求失败）；在 `waf-bypass` 中 SSI / API / RFI **100%**、XSS 绕过 **87.8%**、SSRF **81.3%**、LDAP **78.6%**。

### 3. NanoWAF 原生反代细项（Release 编译，直连上游基线 `0.034 ms`）

| 测试项 | 吞吐 | 平均延迟 | P50 / P99 |
| :--- | ---: | ---: | ---: |
| 纯检测引擎（单核，clean JSON） | **~30,000 req/s** | ~0.03 ms | 35 μs / 48 μs |
| `NanoScore` GBDT 推理（48 树） | — | **0.19 μs** | — |
| HTTP 代理 `GET`（C=1 / C=64） | **11,731 / 54,145 QPS** | 0.085 / 1.179 ms | 0.083 / 2.864 ms |
| HTTP 代理 `POST JSON 80B`（C=1 / C=32） | **9,951 / 42,709 QPS** | 0.100 / 0.747 ms | 0.097 / 2.325 ms |
| HTTP 代理 `POST JSON 4KB`（C=1 / C=16） | **5,888 / 26,113 QPS** | 0.169 / 0.610 ms | 0.166 / 1.759 ms |
| HTTP 代理 `POST 32KB` / `32KB gzip`（C=1） | **1,180 / 1,400 QPS** | 0.846 / 0.713 ms | 0.778 / 0.853 ms |
| HTTP 403 拦截路径（C=64） | **87,564 QPS** | 0.729 ms | 0.685 / 1.843 ms |

---

## 快速开始

### 1. Docker 一键启动（推荐）

```bash
# 单条命令直接拉起（:8080 反代 / :9090 控制台，配置与规则持久化在 nanowaf-data）
docker run -d --name nanowaf --restart unless-stopped \
  -p 8080:8080 -p 9090:9090 \
  -e NANOWAF_UPSTREAM=http://host.docker.internal:3000 \
  --add-host host.docker.internal:host-gateway \
  -v nanowaf-data:/data \
  ghcr.io/7-e1even/nanowaf:latest

# 或使用 Docker Compose
docker compose up -d
```

首次启动会自动生成配置与管理员密码，查看密码：`docker logs nanowaf`（也可用 `-e NANOWAF_ADMIN_PASSWORD=xxx` 指定）。

### 2. 下载预编译二进制 / 源码编译

从 [GitHub Releases](https://github.com/7-e1even/NanoWAF/releases) 下载对应平台压缩包（Linux x64/ARM64、macOS Apple Silicon/Intel、Windows x64），或本地编译：

```bash
cargo build --release
./target/release/nanowaf serve --config nanowaf.example.toml --rules-dir ./rules
```

本地调试可追加 `--no-auth` 跳过登录。

### 3. 常用命令与 CI 发版

```bash
cargo test                                                        # 单元与 E2E 测试
./target/release/nanowaf bench --iterations 10000                 # 内置攻防与速度基准
./target/release/nanowaf bench --blazehttp ./path/to/testcases    # 跑 BlazeHTTP 样本集
./target/release/nanowaf test-payload --query "id=' OR (7^3)=4--" # 单载荷可解释调试
./target/release/nanowaf export-rules ./my-rules                  # 导出默认规则包
```

推送 `v*` 标签（如 `git tag v0.1.0 && git push origin v0.1.0`）自动触发 GitHub Actions 打包 5 平台二进制并推送 `linux/amd64` + `linux/arm64` 多架构镜像至 GHCR。前端二次开发在 `web/` 下执行 `pnpm install && pnpm build` 后重新编译即可。

---

## 文档与协议

- [架构说明](docs/DESIGN.md)
- [反 AI 蜜罐与欺骗插件](docs/ANTI_AI_HONEYPOT_PLUGIN.md)
- [配置示例](nanowaf.example.toml)
- 开源协议：[AGPL-3.0](LICENSE)（控制台基础框架基于 MIT 协议的 `shadcn-admin`，见 [web/LICENSE-shadcn-admin](web/LICENSE-shadcn-admin)）
