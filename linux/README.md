# hakimi-linux

Linux 版 Antigravity 地区解锁工具，作用于三类 ELF64 二进制：

- `agy` CLI（默认探测 `~/.local/bin/agy`、`$PATH` 等）
- `~/.antigravity-hub-server/bin/<ver>-<arch>/language_server`（agy CLI / Remote SSH 实际使用的语言服务）
- Linux 桌面版 Antigravity 内置 `language_server`（标准安装目录、`.desktop` / `$PATH`、日志 `main.log` 与运行中进程自动发现）

原理与 macOS 版一致：解析 Go `.gopclntab` 符号表定位
`authclient.ValidateAndOnboardAccount`，自适应匹配 `ineligibleTiers` 的
`"free-tier"` 限制分支，把条件跳转改成无条件跳转；`allowedTiers` 分支保持不动。
不写死 SHA-256 / 固定偏移，不修改提示词，不注入任何外发请求拦截。

支持 Linux ELF64 `x86-64` / `arm64`，兼容 PIE（通过 `.rela.dyn` 的
`firstmoduledata` 反推 Go text base）与非 PIE。

`agy 1.5.28+` 将 `free-tier` 校验拆入 `authclient.checkFreeTierEligibility` 后，
优先匹配前向循环 + `selected-tier` 门控分支；若遇到短跳转 / REX 前缀 `cmpb` /
数据驱动控制流导致循环与门控均无法安全识别，则自动回落到**抽离函数入口短路**：
在 `authclient.checkFreeTierEligibility` 入口写入 `return nil`
（`x86-64`: `31 c0 31 db c3`；`arm64`: `mov x0, xzr; mov x1, xzr; ret`），
语义等价于「跳过 free-tier 限制」，且仍要求该函数体内含 `free-tier` 字面量锚点
并拒绝覆盖多分支歧义或 `allowedTiers` 异常修改，否则一律 fail-closed。

---

## 快速使用

```bash
# 最简傻瓜一键安装（在仓库根目录执行，同时覆盖 agy CLI、hub、桌面版及 VSCode 后端）
bash ./build-hakimi.sh

# 只读检查（默认命令）
python3 linux/hakimi-linux.py
# 或
bash linux/hakimi-linux.sh status

# 备份并解锁所有目标（CLI + hub + 桌面版）
python3 linux/hakimi-linux.py patch

# 只看会改哪些字节，不写入
python3 linux/hakimi-linux.py patch --dry-run

# 从备份还原
python3 linux/hakimi-linux.py restore

# 只处理指定文件
python3 linux/hakimi-linux.py patch --binary ~/.local/bin/agy
python3 linux/hakimi-linux.py patch --glob '~/.antigravity-hub-server/bin/*/language_server'
```

`status` 退出码：全部目标已解锁返回 `0`，存在未解锁/失败/未发现目标返回 `1`，
便于脚本或 CI 判断。

---

## 目标发现

未显式传 `--binary` / `--glob` 时，自动扫描：

| 类别 | 路径 |
|------|------|
| `agy` CLI | `$AGY_CLI_BIN`、`~/.local/bin/agy`、`~/.local/bin/agy.real`（代理 wrapper 场景）、`~/.antigravity/antigravity/bin/agy`、`~/.antigravity/bin/agy`、`~/bin/agy`、`$PATH`、`/usr/local/bin/agy`、`/usr/bin/agy` |
| `language_server`（Hub/SSH） | `~/.antigravity-hub-server/bin/*/language_server`（所有已下载版本） |
| `language_server`（桌面版） | `$ANTIGRAVITY_DESKTOP_BIN`、`$ANTIGRAVITY_BIN`、`~/.local/share/antigravity`、`/opt/antigravity`、`/usr/share/antigravity`、`which antigravity`、`~/.local/share/applications/*.desktop`、`~/.config/Antigravity/logs/main.log` 与当前运行中桌面版进程（支持任意解压/便携目录如 `Antigravity-x64/resources/bin/language_server`） |

`--no-cli` / `--no-hub` / `--no-desktop` 可分别关闭对应类别的自动扫描；macOS 官方 `/Applications/Antigravity.app` 路径守卫继续保留。

---

## 备份与还原

- 状态目录：`$HAKIMI_LINUX_STATE_DIR`，默认 `$XDG_STATE_HOME/hakimi-linux`
  （通常是 `~/.local/state/hakimi-linux`）。
- 首次 `patch` 前会把原文件复制到 `backups/<文件名>.<sha12>.orig`，
  并写入 `backups/manifest.json`（原文件 / 补丁后 SHA-256、时间、架构）。
- `restore` 会校验当前文件仍是补丁后的 SHA-256 再还原；如果文件已被
  `agy update` 替换，默认跳过（避免把新版降级回旧版），确认要还原可加 `--force`。
- 写入采用同目录临时文件 + `rename` 原子替换，并保留原文件权限与属主。

---

## 更新后自动重打

`agy update` 或 hub server 升级会替换二进制，需要重新打补丁。可安装 systemd
用户定时器：

```bash
python3 linux/hakimi-linux.py install-timer              # 默认每 10 分钟检查
python3 linux/hakimi-linux.py install-timer --interval-minutes 30
python3 linux/hakimi-linux.py timer-status
python3 linux/hakimi-linux.py uninstall-timer
```

定时器执行 `patch --quiet`，已打过补丁的文件会直接跳过。若当前会话没有
systemd 用户总线，命令会打印等价 cron 行，可自行加入 `crontab -e`：

```cron
*/10 * * * * /usr/bin/env python3 /path/to/linux/hakimi-linux.py patch --quiet
```

---

## 运行中的 language_server

Linux 上替换正在运行的可执行文件不会影响已启动进程（旧 inode 继续运行），
因此：

- 打完补丁后，`patch` 会打印仍在运行的 PID；
- 需要重启 `agy` 或重新建立 Remote SSH 连接，新的 language_server 才会加载补丁；
- 本工具**不会**自动 kill 任何进程（避免打断正在使用的会话）。

---

## 与 macOS 版的关系

核心特征与以下实现保持一致：

- `payload/dist/meter-ssh.js`：Linux ELF64 `analyzeX64RegionInRange` / `analyzeArm64RegionInRange`
- `unlock/agy-cli/agy-patch.py`：独立 Python 版单文件解锁器

本工具在两者基础上增加了多目标扫描、备份/还原、状态查询和 systemd 定时自动修复。
macOS 桌面包构建（`build-hakimi.sh`）不受影响。

---

## Linux 免 TUN 独立代理与桌面直启 (`agy-proxy`)

> 傻瓜式 3 步上手文档与命令速查表见：[`linux/PROXY_GUIDE.md`](PROXY_GUIDE.md)。

参考 [WhiteBr1ck/agy-powertools](https://github.com/WhiteBr1ck/agy-powertools) 的免 TUN 独立代理设计，提供零外部依赖（仅 Python 3 标准库）的 Linux 启动与检测脚本 `linux/agy-proxy.py`（包装脚本 `linux/agy-proxy.sh`）：

- **多协议支持**：`http://`、`https://`、`socks5://`、`socks5h://`（支持可选 `user:pass@` 认证与 IPv6，日志与状态输出自动脱敏凭据）。
- **自动检测本机代理**：并发检测 GNOME / Deepin (DDE) / KDE 系统代理、WSL2 宿主代理、环境变量及常见本地代理端口（`7897 / 7890 / 10808 / 10809 / 1080 / 20171`），排序推荐可用地址。
- **端到端连通性测试**：校验 TCP 端口 + HTTP/HTTPS `CONNECT` 或 SOCKS5 (RFC 1928/1929) 隧道握手 + 目标 `https://daily-cloudcode-pa.googleapis.com/` TLS/HTTP 延迟。
- **强制 HTTP/1.1**：默认注入 `GODEBUG=http2client=0`，禁用 Go `net/http` HTTP/2 长连接复用，缓解经代理停顿后的 `Post: EOF` 断连（可用 `--no-force-http1` 关闭）。
- **桌面直启与 `agy` 无感接管**：自动发现 Linux Antigravity 桌面端，清洗 Electron 环境变量并注入代理环境与 Chromium `--proxy-server` / `--proxy-bypass-list`（自动将 `socks5h://` 映射为 `socks5://` 并剥离命令行凭据），支持生成 `.desktop` 快捷方式及兼容 `hakimi-linux.py` `agy.real` 约定的 CLI 包装器。

### 常用命令

```bash
# 1. 自动检测本机代理并测试连通性（加 --save 自动保存推荐代理到 ~/.config/hakimi-linux/proxy.json）
python3 linux/agy-proxy.py detect --save

# 2. 手动测试指定代理（支持 http:// https:// socks5:// socks5h://）
python3 linux/agy-proxy.py test http://127.0.0.1:7897
python3 linux/agy-proxy.py test socks5://127.0.0.1:7890

# 3. 手动保存代理配置（含绕过规则与强制 HTTP/1.1）
python3 linux/agy-proxy.py config --proxy http://127.0.0.1:7897 --force-http1 --bypass '.corp.local'

# 4. 带独立代理运行 agy CLI（未固定地址时自动检测本机代理）
python3 linux/agy-proxy.py agy -- --version
# 或安装 ~/.local/bin/agy 包装器（原文件自动备份为 agy.real，兼容 hakimi-linux.py 地区解锁）
python3 linux/agy-proxy.py install-wrapper
python3 linux/agy-proxy.py uninstall-wrapper

# 5. 在当前终端会话导出 / 清除代理环境变量
eval "$(python3 linux/agy-proxy.py env)"
eval "$(python3 linux/agy-proxy.py env --unset)"

# 6. 桌面直启 Linux Antigravity（支持 --dry-run 预览、--restart 重启旧实例、--debug-port）
python3 linux/agy-proxy.py desktop --dry-run
python3 linux/agy-proxy.py desktop --restart

# 7. 安装 / 卸载 Linux 应用菜单与桌面直启 .desktop 快捷方式
python3 linux/agy-proxy.py install-desktop --desktop-shortcut
python3 linux/agy-proxy.py uninstall-desktop
```
