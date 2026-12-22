# antigravity-unlock-region

Antigravity / agy 跨平台地区解锁与免 TUN 应用级代理工具。支持 Linux（含 WSL2）、macOS、Windows，目标架构为 x86-64 和 arm64。运行时只需 Python 3.9+ 标准库，不用安装 pip 包或 Node.js。

## AI 一键安装与运行

把下面整段提示词发给你常用的 AI 编程助手（需具备终端执行权限），它就会自动克隆仓库、检查环境并运行一键流程：

```text
请帮我在本机安装并运行 antigravity-unlock-region（https://github.com/xd-jiang/antigravity-unlock-region）。

步骤：
1. 若当前目录不是该仓库，执行 git clone https://github.com/xd-jiang/antigravity-unlock-region.git 并进入仓库根目录。
2. 确认可用的 Python 3.9+ 解释器（python 或 python3 均可），不要安装 pip 包或 Node.js。
3. 先运行 `python unlock-region.py up --dry-run` 预览将要做的操作，再运行 `python unlock-region.py up` 完成解锁并启动。
4. 结束时汇报退出码与关键输出；若失败，运行 `python unlock-region.py doctor --json` 给出诊断结论和下一步建议。

约束：
- 不要修改系统代理、路由或防火墙设置；桌面端绕过列表保持 localhost,127.0.0.1,::1。
- 不要修改任何应用提示词、会话内容或工具声明，不要拦截外发请求。
- 不要修补、移动或删除任何 .orig 备份文件；失败或出现歧义时按工具报错停止，不要绕过 Fail-Closed 检查。
- Windows 上如遇文件占用，先关闭 Antigravity 相关进程；macOS 重签失败时如实汇报，不要跳过签名校验。
- 不要把我本机的代理凭据、路径或配置内容发到外部。
```

## 快速上手

在仓库根目录打开终端。三平台使用同一命令，先确认 `python --version` 显示 3.9 或更高（Windows 上确认 Python 已加入 `PATH`）。

```text
python unlock-region.py --help
python unlock-region.py
```

无参等同 `up`：处理检测到的目标，配置代理，有图形环境且能找到桌面端时尝试启动。没有图形环境则跳过桌面启动。`up --dry-run` 不写入补丁、不启动桌面；如也不想探测代理，可加 `--no-proxy`。

`unlock-region.py` 是仓库唯一 CLI 入口，不提供旧脚本或兼容别名。Linux 已安装的旧托管产物不自动迁移。

## 命令速查

| 场景 | 命令 |
| :--- | :--- |
| 预览一键流程 | `python unlock-region.py up --dry-run` |
| 只读状态巡检 | `python unlock-region.py status --json` |
| 补丁预览 | `python unlock-region.py patch --dry-run` |
| 从备份还原 | `python unlock-region.py restore` |
| 健康诊断 | `python unlock-region.py doctor` |
| 列出代理子命令 | `python unlock-region.py proxy --help` |

用 `python unlock-region.py <子命令> --help` 查看完整选项。`status` 可查看自动发现的 `agy`、扩展后端、Hub 和桌面端目标；也可用 `--binary PATH` 指定目标。脚本可用 `--json` 读取结构化结果，并检查退出码：`0` 成功，`1` 一般失败，`2` 参数或配置错误，`3` 表示 `patch` 无目标，`130` 表示 Ctrl+C 中断。

## 独立代理指南

应用级代理只影响从本工具启动的目标进程，不修改系统的路由或代理设置。支持 HTTP CONNECT、TLS 代理（`https://`）、SOCKS5（本地 DNS）和 SOCKS5H（代理端 DNS）。代理软件的端口以其实际设置为准。

### 探测、配置和启动

```text
python unlock-region.py proxy detect --json
python unlock-region.py proxy config --proxy http://127.0.0.1:7897
python unlock-region.py proxy status --json
python unlock-region.py proxy agy -- --version
python unlock-region.py proxy desktop --dry-run
```

- `detect` 从系统设置、环境变量和常见端口收集候选并探测连通性；加 `--save` 保存推荐项。`config --clear` 清除本工具的代理配置。
- `proxy agy` 将 `--` 后的参数传给目标进程。`proxy desktop` 支持 `--restart`，仅在需要让新代理设置生效时使用。
- 代理默认强制 HTTP/1.1（`GODEBUG=http2client=0`），以降低部分代理环境中 HTTP/2 长连接遇到 `Post: EOF` 的概率。

### 导出到当前终端

```bash
# Bash / Zsh
eval "$(python unlock-region.py proxy env)"
eval "$(python unlock-region.py proxy env --unset)"
# 显式直连会清除当前 shell 中代理变量及本工具注入的 HTTP/1.1 标记
eval "$(python unlock-region.py proxy env --no-proxy)"

# Fish
python unlock-region.py proxy env --shell fish | source
```

PowerShell 和 CMD 可分别用 `python unlock-region.py proxy env --shell powershell` 和 `python unlock-region.py proxy env --shell cmd` 生成相应的环境设置命令。含认证的代理 URL 会随环境变量导出，请勿把 `proxy env` 的输出粘贴到日志或工单。

### Linux 托管集成

以下是 Linux 上由 CLI 生成的用户级集成，并非仓库里的额外入口：

| 功能 | 安装或查看 | 卸载 |
| :--- | :--- | :--- |
| `agy` 代理包装器 | `python unlock-region.py proxy install-wrapper` | `python unlock-region.py proxy uninstall-wrapper` |
| `.desktop` 启动器 | `python unlock-region.py proxy install-desktop` | `python unlock-region.py proxy uninstall-desktop` |
| systemd 用户定时器 | `python unlock-region.py install-timer` / `python unlock-region.py timer-status --json` | `python unlock-region.py uninstall-timer` |

新生成的托管文件指向 `unlock-region.py` 的绝对路径；定时器需要可用的 systemd 用户会话。

## 排障

- **Windows 找不到 `python` 或文件被占用**：检查 `python --version`；若目标被占用，退出相关程序后再操作。
- **macOS 重签失败**：工具会尝试回滚。查看报错并用 `python unlock-region.py doctor --json` 检查状态。
- **WSL2 找不到 Windows 宿主代理**：NAT 模式下，确认宿主代理监听的端口可由 WSL2 访问；`proxy detect` 可报告探测到的候选。
- **代理连接失败**：`HTTP 407` 时核对认证设置；TLS 超时时核对代理地址、协议和连通性。`proxy status` 可检查生效配置和 HTTP/1.1 设置。

## 安全边界

不改提示词、工具声明或会话，不拦截外发请求。补丁发现歧义、不支持的目标或验证失败时拒绝写入；`.orig` 备份只读。代理凭据在诊断输出、JSON 报告和 Chromium 参数中脱敏；POSIX 上代理配置以 `0600` 保存。桌面端代理配置保留回环地址直连。

## 开发

```text
python -m compileall -q unlock-region.py core tests
python -m unittest discover -s tests -v
```

[CI 配置](.github/workflows/ci.yml)在 Ubuntu、macOS 和 Windows 上分别跑 Python 3.9、3.11、3.13 的测试。这是自动化验证矩阵，不代表对所有架构或真实应用版本均做了实机验证。工程约束见 [AGENTS.md](AGENTS.md)。

## 致谢与授权

本项目整合了以下上游开源项目与社区成果，项目许可见 [LICENSE](LICENSE)。

| 项目 | 贡献 | 授权 |
| :--- | :--- | :--- |
| [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi)（含 `哈基米.app`） | 提供了最初的多格式地区解锁算法、Electron 注入载荷、macOS 构建与 codesign 方案。本仓库 `core/patcher.py` 的 Go `.gopclntab` 三代自适应解锁核心即由其 `region-unlock-core.py` 演化而来 | 按其仓库 LICENSE |
| [WhiteBr1ck/agy-powertools](https://github.com/WhiteBr1ck/agy-powertools) | 提供了免 TUN 应用级代理直启架构（HTTP/HTTPS/SOCKS5 探测、Electron 环境清洗、`--proxy-server` 注入）。本仓库 `core/proxy.py` 的探测与直启逻辑吸收自其设计 | 按其仓库 LICENSE |
| antigravity-context-viewer | 提供了 Antigravity 会话与上下文的调试思路 | — |

## 免责声明

本项目仅供学习与技术研究。使用本项目解锁地区限制可能违反 Antigravity 服务条款，请自行评估风险并遵守当地法律与平台规则。
