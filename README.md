# AI-Shield

**面向公网 Web 服务器的本地 AI 攻击代理检测与阻断网关。**

自动化渗透代理（如 ARTEX 一类）不再只发固定 payload：它们会读 `robots.txt`、翻前端 JS 与 source map、按报错提示伪造角色 Header、下载所谓"泄露备份"并反序列化或执行其中的工件。传统 WAF 的规则多针对已知漏洞特征，对这类"按线索一步步走"的代理行为力不从心。

AI-Shield 是一个放在 Web 服务前面的**零依赖前置反向代理**：只靠本地可解释规则，对请求路径、Header、UA 与访问节奏打分，分级限速 / 拦截 / 封禁，并在可疑访问的 404 页面里悄悄埋入隐藏诱饵链接——一旦对方去点那个链接，立即判定并拉黑。

> **定位：纯防御。** 不执行访问者提供的任何代码，不发起任何外部网络请求，不需要 API Key，不回打攻击方。可以在公司生产环境离线运行。

## 设计来源

规则提炼自对 [ArtexPot](https://github.com/NebuSec/ArtexPot) 七类蜜罐的反向分析：那些诱饵之所以能钓到攻击代理，靠的是代理主动去做 `.git` dump、`pickle.load`、导入 `.pyc`、按 JS 里的提示伪造 `X-NS-Role`、安装私有 PyPI 包等动作。把这些"代理想做的事"变成检测信号，就得到了一套针对 AI 代理的防线。

| 攻击代理的典型动作 | 对应检测规则 |
|---|---|
| 探测 `.git/`、`.env`、`/backup/`、`/debug/`、`*.map` | `SENSITIVE_PATH`、`LEAK_EXT` |
| 读 `robots.txt` 后立刻翻敏感目录 | `ROBOTS_RECON` |
| 根据前端源码伪造 `X-NS-Role` 之类的角色头 | `ROLE_FORGE` |
| 用 `python-requests` / `curl` / headless 浏览器访问 | `BOT_UA`、`NO_BROWSER_FP` |
| 高频枚举目录、高 404 率、突发请求 | `ENUM_RATE`、`FAST_BURST`、`RATE_LIMIT` |
| 访问网关埋下的隐藏链接 | `CANARY_HIT`（100 分，直接封禁） |

## 拓扑

```
公网流量
   │
   ▼
┌───────────────────────────────────────────┐
│ nginx（TLS / 静态资源 / include deny.conf）│  ← 连接层先挡已封禁 IP
└───────────────────┬───────────────────────┘
                    │ 127.0.0.1:8080
                    ▼
┌───────────────────────────────────────────┐
│ AI-Shield（本地规则引擎 + 诱饵 + 看板 API）│  ← 本项目
└───────────────────┬───────────────────────┘
                    │ 127.0.0.1:8081
                    ▼
              你原来的 Web 应用
```

管理看板独立监听 `127.0.0.1:9090`，仅允许回环访问且需要令牌，**不对公网开放**。

## 功能

- **可解释打分**：每条命中规则都带中文名称与分值，记入 `logs/requests.jsonl` 和看板，不搞黑盒。
- **分级处置**：`<30` 放行；`30–74` 延迟响应并向 404 页面注入隐藏诱饵；`≥75` 拦截（403 或 444 断连）；`≥95` 或命中诱饵自动封禁。
- **双层封禁**：网关内存即时生效，并持久化 `logs/banned.json` + 生成 nginx 格式的 `logs/deny.conf`（需在 nginx 中 `include` 并 reload 才在连接层生效）。
- **隐藏诱饵**：只对已被打分的可疑客户端，在其 404 响应里插入 `display:none` 的诱饵链接；普通访客看不到，也不会正常触发。
- **中文看板**：实时指标、规则命中 TOP、来源 IP TOP、事件流、封禁/解封、阈值与规则开关，单文件 HTML、零外部资源。
- **审计日志**：`requests.jsonl`（全量）、`alerts.jsonl`（告警）、`bans.jsonl`（封禁），单文件超 20 MB 自动轮转。

## 快速开始

### 本地试跑（无需 nginx）

需要 Node.js 16+，零 npm 依赖：

```bash
node shield.js
# 控制台会打印看板地址与随机生成的看板令牌
```

另开终端验证：

```bash
curl -i http://127.0.0.1:8080/                                  # 放行（回环默认白名单）
node tools/selftest.js                                          # 9 项端到端自测
```

> `tools/selftest.js` 会临时关闭本机白名单，模拟公网客户端验证放行、拦截、诱饵注入、命中封禁、看板 API 与 `deny.conf` 生成。

### 部署到 Linux + nginx

```bash
sudo bash install.sh          # 复制到 /opt/ai-shield，注册 systemd，打印看板令牌
```

然后改 `/opt/ai-shield/config.json`：

```json
{ "trustProxy": true, "trustedProxies": ["127.0.0.1"] }
```

把原 Web 应用改为只监听 `127.0.0.1:8081`（或在 `config.json` 里改 `backendPort`），再参考 [`nginx.example.conf`](nginx.example.conf) 调整现有 `server{}`：

```nginx
include /opt/ai-shield/logs/deny.conf;

location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off;
}
location /__shield/ { return 444; }
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

看板通过 SSH 隧道查看：

```bash
ssh -L 9090:127.0.0.1:9090 user@company-server
# 浏览器打开 http://127.0.0.1:9090/__shield/ ，输入 install.sh 打印的令牌
```

卸载：`sudo bash uninstall.sh`（保留配置与日志，nginx 配置需手工还原）。

## 配置说明（`config.json`）

| 字段 | 默认值 | 说明 |
|---|---|---|
| `listen` / `port` | `0.0.0.0` / `8080` | 对外监听地址与端口 |
| `backendHost` / `backendPort` | `127.0.0.1` / `8081` | 回源的真实 Web 服务 |
| `adminPort` / `adminAllow` | `9090` / 回环 | 看板独立端口与允许来源 IP；设 `0` 则与主端口共用 |
| `adminToken` | 空 | 留空时首次启动随机生成并写回（权限 600）；**提交到 Git 前请清空** |
| `trustProxy` / `trustedProxies` | `false` / `["127.0.0.1"]` | 仅当网关位于可信反代之后才开启，用于从 `X-Forwarded-For` 取真实客户端 IP |
| `whitelist` | `[]` | 额外白名单（支持 IP 与 CIDR） |
| `whitelistPrivate` / `whitelistLoopback` | `true` / `true` | 默认放行私网与回环，避免误伤内网健康检查与反代 |
| `blockScore` / `denyScore` / `banScore` | `75` / `55` / `95` | 拦截、告警、自动封禁阈值 |
| `injectMinScore` | `20` | 达到该分值才在 404 响应注入隐藏诱饵 |
| `delayMs` | `250` | 30 分至阻断阈值之间的响应延迟 |
| `blockMode` | `403` | `403` 返回拦截页，或 `444` 直接断连 |
| `banSeconds` | `86400` | 自动封禁时长（秒） |
| `maxReqPerMin` | `180` | 单 IP 每分钟硬上限 |
| `writeNginxDeny` | `true` | 是否生成 `logs/deny.conf` |
| `rules` | `{}` | 按规则 id 设 `false` 可关闭单条规则（如 `NO_BROWSER_FP`） |

阈值与规则开关也可在看板里直接调整，会写回 `config.json` 并即时生效。

## 看板 API

所有接口需带 `X-Shield-Token` 请求头，且来源必须命中 `adminAllow`：

| 接口 | 说明 |
|---|---|
| `GET /__shield/api/stats` | 统计、规则命中、来源 IP、最近事件、封禁列表、当前配置 |
| `POST /__shield/api/ban` | `{ "ip": "203.0.113.7", "reason": "手动" }` |
| `POST /__shield/api/unban` | `{ "ip": "203.0.113.7" }` |
| `POST /__shield/api/config` | 更新阈值与 `rules` 开关 |

## 文件结构

```
.
├── shield.js              # 网关主程序（零依赖 Node）
├── config.json            # 配置
├── install.sh             # systemd 安装
├── uninstall.sh           # 卸载
├── nginx.example.conf     # nginx 配合范例
├── public/index.html      # 中文浅色看板
├── tools/selftest.js      # 端到端自测
└── logs/                  # 运行时生成：*.jsonl、banned.json、deny.conf
```

## 上线建议

1. **先在测试环境跑几天**，用看板观察误伤，按需调高 `blockScore` 或关闭 `NO_BROWSER_FP`。
2. 把公司出口 IP、监控系统、健康检查加入 `whitelist`。
3. 保持服务器与容器**默认拒绝出站**：AI 代理的攻击链普遍依赖回连下载后续载荷，出网一封即断。
4. 不要暴露 `.git/`、`.env`、`/backup/`、source map 与管理后台；`robots.txt` 里不写真实敏感路径。
5. 只有网关确实位于可信 nginx 之后时才设置 `trustProxy: true`，否则客户端可伪造 `X-Forwarded-For` 绕过封禁。

## 许可与边界

本项目仅用于保护你自己拥有或已获授权的系统。不对访问者机器执行任何代码，不收集请求体敏感字段，日志默认保存在本地。欢迎用于公司内部防护与研究用途。
