# 反 AI 蜜罐与欺骗插件（`rules/honeypots.toml`）

通过热重载配置提供「零梯度响应 + 跨 IP 追踪 + 扫描器反向欺骗 + 静默黑洞」，无需改动业务代码，默认对正常用户零侵入。

## 核心机制

1. **零梯度响应**：拦截后不向外部暴露命中规则与分值，对可疑请求的 5xx 响应脱敏并加随机抖动，消除 AI 试错反馈。
2. **跨 IP 金丝雀归并**：诱饵中自动签发无状态 `{{token}}`；攻击者换代理 IP 访问后续路径时自动归并回原实体。
3. **静默黑洞（Sinkhole）**：确权攻击者后切断上游转发（后端 0 流量），返回异步 Tarpit + 拟真死胡同消耗其步数与上下文。
4. **指纹扰乱与 Yarx 反向陷阱**：默认剥离真实后端头；仅对扫描器/可疑实体注入假指纹头或假 `/favicon.ico`，并按正则捕获动态回显（支持 `{{var}}`、`{{md5(var)}}`、`{{b64(var)}}`、`{{mul(a,b)}}`、`{{add(a,b)}}`、`{{token}}`）。

## 配置示例（`rules/honeypots.toml`）

修改后 2 秒内自动热重载：

```toml
[fingerprint]
enabled = true
strip_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]
poison_mode = "scanners_and_suspects"   # off | scanners_and_suspects | all_4xx
fake_server = "Apache-Coyote/1.1"

# 1. 诱饵投放（默认仅在 4xx 响应头投放，不侵入正常页面）
[[lures]]
id = "LURE-4XX-SPEC"
enabled = true
trigger = "4xx"                         # 4xx | suspect | path_prefix:/api
place = "header"                        # header | html_comment | html_script | robots
header_name = "Link"
content = '</v2/internal-spec.yaml?ref={{token}}>; rel="describedby"'

# 2. 蜜罐与 Yarx 动态回显陷阱
[[traps]]
id = "TRAP-SPEC"
path = "/v2/internal-spec.yaml"
status = 200
content_type = "application/yaml; charset=utf-8"
tarpit_ms = 800
action = "sinkhole"                     # log_only | tarpit | quarantine | sinkhole
body = 'openapi: 3.0.0\ninfo: { title: Internal API, version: 2.0 }\n'

[[traps]]
id = "YARX-THINKPHP-RCE"
method = "POST"
path_regex = '^/index\.php$'
query_regex = 's=captcha'
body_regex = 'server\[REQUEST_METHOD\]=(?P<payload>[A-Za-z0-9%+/=_-]{8,128})'
status = 200
tarpit_ms = 1200
action = "sinkhole"
body = '<html><body>{{payload}}1</body></html>'
```

## 批量导入 Yarx / Xray POC

```bash
./target/release/nanowaf import-yarx ./references/yarx/pocs -o rules/yarx_traps.toml
```

生成的 `*_traps.toml` 放入 `rules/` 后会自动热加载。
