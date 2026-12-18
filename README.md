# antigravity-unlock-region

**Antigravity / agy 跨平台地区解锁 + 免 TUN 独立代理工具**

> 纯 Python 3.9+ 标准库（零 pip、零 Node.js 运行时依赖） · Linux / macOS / Windows · x86-64 / arm64

---

## 核心特性

- **三平台一键解锁**：自动发现并修补 `agy` CLI、VSCode 扩展后端、Hub/Remote SSH 与桌面端的 `language_server`（ELF64 / Mach-O / Fat Mach-O / PE32+，含 macOS `.app` 内层目标与自动重签回滚）。
- **免 TUN 独立代理**：不改系统路由、零管理员权限，只给 Antigravity 相关进程注入代理环境；自动识别已开全局 TUN / 直连可用网络。
- **零依赖零泄露**：只用标准库；代理账密在终端、JSON 报告与 Chromium 参数中全链路脱敏。
- **安全 Fail-Closed**：任何补丁歧义、锚点缺失、容器不支持都拒绝落盘；备份只读、防降级还原。

---

## 30 秒傻瓜式上手

打开你的代理软件（或已开全局 TUN），然后：

| 平台 | 命令 |
| :--- | :--- |
| **Windows** | 双击 `windows\hakimi.bat`（或终端 `py hakimi-linux.py`） |
| **macOS** | 终端运行 `python3 hakimi-linux.py` |
| **Linux / WSL2** | 终端运行 `python3 hakimi-linux.py` |

就这么简单：自动补丁 → 自动探测并验证代理 → 强制 HTTP/1.1 → 自动启动/重启 Antigravity。

> 无图形环境的服务器 / SSH 会话：自动跳过桌面直启，完成 CLI/Hub 解锁与代理配置，并打印 `proxy env` 用法。

**前置条件**：安装 Python 3.9+（Windows 安装时勾选 `Add to PATH`）。

---

## 命令速查

| 场景 | 命令 |
| :--- | :--- |
| 一键搞定（默认） | `python3 hakimi-linux.py` |
| 一键启动（带选项） | `python3 hakimi-linux.py up [--dry-run] [--no-launch] [--no-proxy] [--proxy URL] [--json]` |
| 只读状态巡检 | `python3 hakimi-linux.py status [--json]` |
| 手动打地区补丁 | `python3 hakimi-linux.py patch [--dry-run] [--stop-running] [--no-desktop] [--sign-identity ID] [--json]` |
| 从备份精准还原 | `python3 hakimi-linux.py restore [--force] [--binary PATH] [--json]` |
| 一键健康诊断 | `python3 hakimi-linux.py doctor [--json]` |
| 代理管理 | `python3 hakimi-linux.py proxy <status\|detect\|test\|config\|env\|agy\|desktop>` |
| Linux 定时重补 | `install-timer` / `timer-status` / `uninstall-timer` |

### 退出码契约

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 成功 |
| `1` | 一般失败（存在未解锁目标 / 代理不可达） |
| `2` | 参数错误或非法代理/bypass 配置 |
| `3` | `patch` 未发现任何可处理的二进制目标 |
| `130` | 用户 Ctrl+C 中断 |

### 常用选项

| 选项 | 说明 |
| :--- | :--- |
| `--dry-run` | 纯预览，不落盘不拉起 |
| `--no-launch` | 只做补丁与代理检测，不启动桌面 |
| `--no-proxy` | 跳过代理检测，仅做补丁/直启 |
| `--json` | 机器可读 JSON 报告 |
| `--binary PATH` | 手动指定目标二进制（可重复） |
| `--proxy URL` | 手动指定代理（http/https/socks5/socks5h） |

---

## 目标自动发现路径

| 类别 | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| **agy CLI** | `$AGY_CLI_BIN`、`~/.local/bin/agy[.real]`、`~/.antigravity/.../agy`、`~/bin/agy`、`$PATH`、`/usr/local/bin/agy` | `$AGY_CLI_BIN`、`~/.local/bin/agy[.real]`、`/opt/homebrew/bin/agy`（静态解析 Homebrew wrapper）、`$PATH` | `%AGY_CLI_BIN%`、`%USERPROFILE%\.local\bin\agy[.real].exe`、`%LOCALAPPDATA%\Programs\antigravity\bin\agy.exe` |
| **VSCode 扩展后端** | `~/.gemini/bin/agy` | `~/.gemini/bin/agy` | `%USERPROFILE%\.gemini\bin\agy.exe` |
| **Hub / Remote SSH** | `~/.antigravity-hub-server/bin/*/language_server*` | 同左 | `%USERPROFILE%\.antigravity-hub-server\bin\*\language_server*.exe` |
| **桌面端 language_server** | `$ANTIGRAVITY_DESKTOP_BIN`、`/opt/antigravity`、`/usr/share/antigravity`、XDG `.desktop`、`main.log`、`/proc` | `~/Applications/Antigravity.app`、`/Applications/Antigravity.app`（内层 `Contents/Resources/bin/language_server*`） | `%ANTIGRAVITY_DESKTOP_BIN%`、`%LOCALAPPDATA%\Programs\Antigravity`、`%ProgramFiles%\Antigravity`、卸载注册表、`main.log` |

> 任何 `.orig` 备份路径（含 `/Applications/Antigravity.app.orig`）永久拒绝。

---

## 工作原理与安全边界

### 多格式自适应解锁

1. 解析容器：ELF64（x86-64/arm64，PIE 走 `.rela.dyn` 反推 `runtime.text`）、Mach-O 64 & Fat、PE32+（校验 CheckSum，32 位 PE 拒绝）。
2. 扫描 Go `.gopclntab` 魔数，定位 `authclient.checkFreeTierEligibility` / `authclient.ValidateAndOnboardAccount`。
3. 三代策略按优先级匹配：
   - 历史代际 `ineligibleTiers` 后向循环 → 条件跳转改无条件；
   - `1.5.28+` selected-tier 门控分支 → 改无条件跳转至 `return nil`；
   - `eligibility-stub` 入口短路（仅当函数体含 `free-tie` 锚点）。
4. 写入后**内存二次验证**全部切片为 `patched`，否则拒绝落盘。

### 安全红线

- **零提示词篡改**：绝不修改任何 System Prompt、工具声明或会话内容。
- **零外发请求拦截**：绝不注入 fetch/WebSocket/XHR 钩子。
- **Fail-Closed**：歧义、allowedTiers 异常、锚点缺失、PE32 → 坚决拒绝落盘。
- **凭据零泄露**：代理账密全链路脱敏；配置 POSIX 0600。
- **备份只读**：`.orig` 备份只读，防降级还原（`restore` 校验当前文件 = patched_sha256）。

---

## 常见问题 FAQ

**Windows 提示文件被占用（PermissionError）？**
Antigravity 正在运行。`patch` 加 `--stop-running` 自动优雅关闭；或先退出桌面端再运行。

**macOS 提示重签失败？**
自动回滚到原始备份。检查 `codesign --verify` 报错；或显式 `--sign-identity` 指定签名身份。

**官方更新后补丁失效？**
直接再次运行 `python3 hakimi-linux.py`（或 `install-timer` 自动重补）。

**WSL2 连不上宿主代理？**
Windows 侧代理需开启「允许局域网连接」。本工具已自动把 `127.0.0.1` 映射为宿主 IP。

**代理连不上 / 直连 TUN？**
`python3 hakimi-linux.py proxy detect --json` 看候选；或已开全局 TUN 时本工具自动判定直连可用。

**想还原官方原版？**
`python3 hakimi-linux.py restore [--binary PATH]`，SHA-256 校验后无损还原。

---

## 开发

```bash
python3 -m unittest discover -s tests -v    # 全量测试（零依赖、离线）
python3 -m compileall -q hakimi-linux.py core linux tests
bash -n linux/hakimi-linux.sh linux/agy-proxy.sh
```

架构与工程约束见 [AGENTS.md](AGENTS.md)，独立代理专题见 [PROXY_GUIDE.md](PROXY_GUIDE.md)。

## 致谢与协议

本项目演进自 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) 与 [WhiteBr1ck/agy-powertools](https://github.com/WhiteBr1ck/agy-powertools) 等上游开源项目，完整版权与致谢见 [NOTICE.md](NOTICE.md)，代码以 [MIT License](LICENSE) 发布。

> 免责声明：本项目仅供学习与技术研究，使用本工具可能违反 Antigravity 服务条款，请自行评估风险。
