# 独立代理指南（PROXY_GUIDE）

> 免 TUN · 三平台 · 零依赖 · 凭据零泄露

## 为什么需要独立代理

Antigravity 的地区解锁只解决**账号地区校验**。真正的网络访问（模型请求、WebSocket 长连接）仍由 `agy` CLI 与桌面端 `language_server` 直接发起。如果你所在的网络无法直连 Antigravity 服务端，就需要给这两个进程单独注入代理——这就是本工具的"独立代理"能力。

**为什么不用 TUN（全局虚拟网卡）？**

| 方案 | 需要管理员 | 影响范围 | 稳定性 |
| :--- | :--- | :--- | :--- |
| 系统 TUN / 全局代理 | 是 | 本机所有软件 | 改路由有风险，代理软件崩了全断网 |
| **本工具的应用级代理** | 否 | 仅 Antigravity 相关进程 | 只注入目标进程，互不影响 |

## 强制 HTTP/1.1 是干什么的

Antigravity 的 Go 后端经 HTTP/2 走代理时，长连接会被代理频繁掐断，表现为 `Post: EOF` 或请求卡死。本工具幂等地注入 `GODEBUG=http2client=0`，强制目标进程用 HTTP/1.1——这是经实战验证最稳的姿势。

## 主流代理软件默认端口速查

| 软件 | 混合端口 | SOCKS 端口 |
| :--- | :--- | :--- |
| Clash Verge Rev / Clash | 7897 | 7891 |
| Mihomo | 7890 | 7891 |
| FlClash | 7897 | 7891 |
| v2rayN | 10808 / 10809 | 10808 |
| sing-box | 1080 | 1080 |
| Surge (macOS) | 6152 | 6153 |
| Shadowrocket (iOS 无本地代理) | — | — |

> 混合端口同时支持 HTTP 与 SOCKS5，本工具**优先推荐 `http://`**：Go 的 grpc-go 与 WebSocket 只原生支持 HTTP CONNECT，且由代理解析远程 DNS，兼容性最好。

## 协议选择

- `http://127.0.0.1:7897` —— **首选**。TCP → CONNECT → TLS → HEAD 全链路验证。
- `https://...` —— 代理本身走 TLS（少见，但支持）。
- `socks5h://...` —— SOCKS5 + **远程 DNS 解析**（域名交给代理解析，避免 DNS 污染）。
- `socks5://...` —— SOCKS5 + 本地 DNS 解析（本机先解析域名再交给代理）。

## 三平台分场景用法

### 自动探测并保存

```bash
# 检测本机所有可用代理（系统代理 + 环境变量 + 常见端口），端到端验证后推荐最优
python3 hakimi-linux.py proxy detect --save --json
```

### 手动指定带账密代理

```bash
python3 hakimi-linux.py proxy config --proxy http://user:password@127.0.0.1:7897
```

> 账密只写入本地 `proxy.json`（POSIX 0600 权限），终端输出与 JSON 报告全部脱敏为 `***`。

### 终端环境导出

```bash
# Bash / Zsh
eval "$(python3 hakimi-linux.py proxy env)"

# Fish
python3 hakimi-linux.py proxy env --shell fish | source

# PowerShell / CMD（Windows）
python3 hakimi-linux.py proxy env --shell powershell
python3 hakimi-linux.py proxy env --shell cmd

# 取消代理
eval "$(python3 hakimi-linux.py proxy env --unset)"
```

### 单次运行 agy CLI（带代理）

```bash
python3 hakimi-linux.py proxy agy -- <agy 参数...>
```

### 桌面端直启（带代理 + HTTP/1.1 + 回环保护）

```bash
# 直接启动（已在运行会自动提示重启）
python3 hakimi-linux.py proxy desktop

# 强制重启（让新代理环境变量生效）
python3 hakimi-linux.py proxy desktop --restart

# 只预览将执行的命令与参数
python3 hakimi-linux.py proxy desktop --dry-run
```

### 一键搞定（推荐）

```bash
# 无参默认 up：自动补丁 + 自动探测代理 + HTTP/1.1 + 桌面直启
python3 hakimi-linux.py
```

## WSL2 跨宿主要点

WSL2 是 NAT 网络，`127.0.0.1` 指向**子系统自己**而非 Windows 宿主。本工具会自动：

1. 读 Windows 注册表拿宿主代理配置；
2. 从 `/proc/net/route` / `/etc/resolv.conf` 探测宿主 IP；
3. 把 `127.0.0.1:<port>` 映射为 `<宿主IP>:<port>` 并并发探测。

**Windows 侧要求**：代理软件需开启「允许局域网连接」（Clash Verge 在 设置 → 局域网连接 打开），否则宿主防火墙会拦截子系统连接。

## 故障排查矩阵

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| `HTTP 407` | 代理需要账密但未提供 / 账密错误 | `proxy config --proxy http://user:pass@host:port` |
| `TLS 握手超时` | 代理端口连通但无法外联 | 换节点 / 换协议 |
| `Post: EOF` 频繁断连 | 走了 HTTP/2 | 确认 `GODEBUG=http2client=0` 已注入（`proxy status` 看 force_http1） |
| 2.40+ 前端白屏 | 明文 `http://127.0.0.1` 回环被代理劫持 | 本工具已强锁 `localhost,127.0.0.1,::1` 进 bypass，无需手动处理 |
| 已开全局 TUN 仍报无代理 | TUN 接管了全部流量 | 本工具会自动探测直连可达并提示「直连可用」，直接继续即可 |
| Windows 双击后一闪而过 | 未安装 Python | 装 Python 3.9+ 并勾选 PATH；或看 `hakimi.bat` 的 pause 提示 |

## 安全说明

- 代理 URL 中的用户名/密码：终端输出、JSON 报告、Chromium `--proxy-server` 参数**全链路脱敏**。
- 代理配置落盘：POSIX `0600` / Windows 当前用户私有目录。
- 本工具只注入环境变量与 Chromium 启动参数，**不拦截任何外发请求**、不修改系统路由。
