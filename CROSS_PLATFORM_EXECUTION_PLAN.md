# Antigravity 跨平台地区解锁与独立代理重构：详细设计、架构与执行计划

> **文档状态**：已对齐全部 7 项架构决策与交互细节（最终定稿版）  
> **适用仓库**：`antigravity-unlock-region`（基于 `cli117/antigravity-hakimi` 演进）  
> **支持平台**：**Linux (`x86-64` / `arm64`, 含 WSL2)** · **macOS (`arm64` / `x86-64`)** · **Windows (`x86-64` / `arm64`)**  
> **技术栈约束**：仅使用 **Python 3.9+ 标准库**（零 `pip` 依赖、零 `Node.js` 运行时依赖），严守「零提示词修改、零外发请求拦截、异常 Fail-Closed、凭据零明文泄露」安全红线。

---

## 目录

1. [一、项目目标与最终敲定的 7 项核心决策](#一项目目标与最终敲定的-7-项核心决策)
2. [二、总体架构设计](#二总体架构设计)
   - [2.1 仓库瘦身清理清单与目标目录树](#21-仓库瘦身清理清单与目标目录树)
   - [2.2 系统分层架构图](#22-系统分层架构图)
   - [2.3 默认傻瓜式一键启动（`up`）完整流程图](#23-默认傻瓜式一键启动up完整流程图)
   - [2.4 状态、备份与配置持久化布局](#24-状态备份与配置持久化布局)
3. [三、核心模块详细设计](#三核心模块详细设计)
   - [3.1 多格式二进制地区解锁引擎 (`core/patcher.py`)](#31-多格式二进制地区解锁引擎-corepatcherpy)
   - [3.2 跨平台适配与安全运维层 (`core/platform_adapter.py`)](#32-跨平台适配与安全运维层-coreplatform_adapterpy)
   - [3.3 三平台免 TUN 独立代理与桌面直启引擎 (`core/proxy.py`)](#33-三平台免-tun-独立代理与桌面直启引擎-coreproxypy)
   - [3.4 统一 CLI 入口、傻瓜式默认启动与兼容包装 (`hakimi-linux.py`)](#34-统一-cli-入口傻瓜式默认启动与兼容包装-hakimi-linuxpy)
4. [四、跨平台关键工程细节与避坑防御清单](#四跨平台关键工程细节与避坑防御清单)
5. [五、详细中文文档体系设计](#五详细中文文档体系设计)
6. [六、全量自动化测试与三平台 CI 设计](#六全量自动化测试与三平台-ci-设计)
7. [七、分阶段详细执行计划与验收门禁](#七分阶段详细执行计划与验收门禁)

---

## 一、项目目标与最终敲定的 7 项核心决策

### 1.1 核心需求与最终决策矩阵

| 维度 | 最终敲定方案 | 核心设计理由 |
| :--- | :--- | :--- |
| **1. 代理核心定位** | **免 TUN 应用级自动代理**（不改系统路由、零管理员权限），支持 HTTP / HTTPS / SOCKS5 / SOCKS5H 自动探测与连通性验证、强制 HTTP/1.1 与桌面直启；同时自动兼容已开全局 TUN / 可直连网络 | 零特权、不影响本机其他软件、无需对接特定代理客户端私有 API；即便用户已开全局 TUN 也能平滑识别并直启 |
| **2. macOS 桌面端策略** | **三平台行为统一**：`patch` / `up` 默认直接纳入 `/Applications/Antigravity.app`（及 `~/Applications/Antigravity.app`）内层 `language_server`（仅修补该二进制，不改外层 `.app` 结构）；强制备份 → 新 inode 写入 → 保留原 `Identifier` 重签 → `--verify` 校验 → 失败自动回滚；支持 `--no-desktop` 跳过，**永久禁止触碰 `.orig` 备份** | 去掉 `哈基米.app` 后，macOS 用户无需记额外开关即可与其他平台一致完成一键解锁；失败自动回滚与 `restore` 保障可逆性 |
| **3. 仓库结构与兼容层** | **根目录 `hakimi-linux.py` + `core/` 三大内聚模块 + `linux/` 薄转发兼容层 + `windows/*.bat`**；彻底移除 `哈基米.app` 与 Node.js 体系，**旧版本不打留档 tag** | 告别 4000 行巨型单文件，职责边界清晰易测试；同时保留 `linux/` 旧命令路径，确保已有 Linux 脚本与用户习惯无缝过渡 |
| **4. 额外非核心补丁** | **本轮不引入 SSD 写入放大缓解 (`core/ssd_mitigation.py`)** | 恪守「不过度设计、实用为先」，聚焦把三平台地区解锁与独立代理做稳做透，避免未经三平台实机校验的额外二进制修改 |
| **5. 默认交互与文件锁** | **默认傻瓜式一键启动**：无参数直接运行 `hakimi-linux.py`（及 `linux/hakimi-linux.sh`、双击 `windows/hakimi.bat`）默认执行 `up`（自动补丁 + 自动代理 + 强制 H1.1 + 桌面直启，无桌面/无图形环境自动降级为 CLI/Hub 解锁 + 代理提示）；只读巡检使用 `status`。<br>Windows 文件锁：`patch` 默认遇占用安全报错（加 `--stop-running` 自动优雅关闭）；`up` 按需自动优雅重启占用进程；`hakimi.bat` 出错时自动 `pause` 防止闪退 | 新手零记忆成本「运行即用」；同时保留脚本/CI 可预期的 `status` 与显式 `patch` 安全语义 |
| **6. 周边运维能力范围** | **极简精简版**：三平台全部支持核心补丁 + 代理直启 / `env` / `up`；仅保留原 Linux 已有的 `install-timer`、`proxy install-desktop` 与 `proxy install-wrapper` 完整向后兼容，macOS / Windows 不堆叠 `launchd` / `schtasks` / `.app` 启动器 / `.lnk` / `.cmd` 包装器（调用时给出清晰中文引导） | 避免为低频 OS 胶水（plist/schtasks/WScript.Shell）引入数百行脆弱代码，大幅降低维护与跨平台故障面 |
| **7. 文档、版权与 CI 收口** | 输出**详尽的中文 `README.md` 与 `PROXY_GUIDE.md`**（分平台傻瓜指南、命令速查、常见代理端口、FAQ 排错）；新增 `LICENSE`（MIT）与 `NOTICE.md`（保留对 `哈基米.app` 等上游的致谢与版权）；精简 `AGENTS.md`（`< 8KB`）；配置三平台 GitHub Actions CI；重构验收完成后清理 `todo.md` 与本计划文档 | 确保普通用户照着中文文档 1 分钟跑通，开源合规清晰，CI 覆盖三平台 × 多版本 Python |

### 1.2 不可妥协的工程安全红线

1. **零提示词篡改**：绝不修改任何 System Prompt、子代理提示词、工具声明或用户会话内容。
2. **零外发请求拦截**：绝不注入 `fetch` / `WebSocket` / `XMLHttpRequest` 等应用层中间人钩子。
3. **Fail-Closed 二进制补丁原则**：遇到多候选歧义（`ambiguous`）、`allowedTiers` 被异常修改（`corrupted_allowed_tiers`）、缺少 `free-tier` 字面量锚点、不支持的容器（如 32 位 PE32）或内存重验失败时，**坚决拒绝落盘**。
4. **凭据与隐私零泄露**：代理 URL 中的用户名/密码在终端输出、日志、JSON 报告及 Chromium 命令行参数中全链路脱敏；配置文件落盘严格限制最小权限（POSIX `0600` / Windows 用户私有目录）。
5. **备份只读守卫**：任何 `.orig` 备份归档（尤其是 `/Applications/Antigravity.app.orig`）始终只读，严禁修补或覆写。

---

## 二、总体架构设计

### 2.1 仓库瘦身清理清单与目标目录树

#### 删除清单（直接移除，不保留旧版 tag）

| 待删路径 | 原职责 | 迁移去向 |
| :--- | :--- | :--- |
| `build-hakimi.sh`、`set-hakimi-icon.sh` | macOS `哈基米.app` 构建与换图标 | 彻底移除 |
| `src/`（全部 `src/renderer/*`） | Electron 渲染层 UI 与看板 | 彻底移除 |
| `payload/`（`payload/dist/*.js`、`payload/dist/i18n/*`、`region-unlock-core.py`） | Electron ASAR 注入载荷与同步源 | `region-unlock-core.py` 完整迁入 `core/patcher.py`，其余移除 |
| `scripts/`（全部构建/打包/同步/JS 解锁脚本） | Node.js 构建工具链 | 彻底移除（单源 Python 不再需要同步脚本） |
| `unlock/agy-cli/agy-patch.py` | 旧独立 CLI 解锁脚本 | Mach-O / PE / Homebrew wrapper / `codesign` 逻辑吸收至 `core/patcher.py` 与 `core/platform_adapter.py` 后移除 |
| `package.json`、`test/*.test.js` | Node.js 包配置与 JS 测试集 | 补丁与代理全部测试场景移植至 `tests/*.py` 后移除 |
| `todo.md`、`CROSS_PLATFORM_EXECUTION_PLAN.md` | 临时需求清单与重构计划 | Phase 6 验收全部通过后清理 |

#### 重构后最终目录树

```text
antigravity-unlock-region/
├── hakimi-linux.py                 # 三平台统一 CLI 主入口（无参默认傻瓜式一键启动 up）
├── core/                           # 零外部依赖核心包（仅 Python 3.9+ 标准库）
│   ├── __init__.py                 # 版本号（TOOL_VERSION）与核心常量导出
│   ├── patcher.py                  # 容器解析(ELF64/Mach-O/Fat/PE64) + Go .gopclntab + 三代自适应解锁核心 + PE CheckSum
│   ├── platform_adapter.py         # OS/Arch/WSL/GUI 识别、三平台目标发现、进程/文件锁、codesign、SHA-256 备份还原、Linux systemd
│   └── proxy.py                    # 三平台系统代理采集、4协议端到端探针、直连/TUN 兼容、H1.1、桌面直启、env 与 Linux 兼容封装
├── linux/                          # 原 Linux 路径向后兼容薄封装（保留旧路径调用契约）
│   ├── hakimi-linux.py             # 引入根目录并转发至主入口 main()
│   ├── hakimi-linux.sh             # POSIX sh 快捷包装（无参同样默认傻瓜式 up）
│   ├── agy-proxy.py                # 转发至主入口 proxy 子命令
│   └── agy-proxy.sh                # POSIX sh 代理快捷包装
├── windows/                        # Windows 便捷入口脚本
│   ├── hakimi.bat                  # 无参双击默认执行 up（出错自动 pause 防闪退）；传参透传给 hakimi-linux.py
│   └── agy-proxy.bat               # 转发至 hakimi-linux.py proxy ...
├── tests/                          # 纯 Python 3 unittest 自动化测试套件（零依赖、离线可跑）
│   ├── __init__.py
│   ├── fixtures.py                 # 真实字节级合成 ELF64 / Mach-O / Fat Mach-O / PE64 (x64 & arm64) 镜像工厂
│   ├── test_patcher.py             # 三容器 × 双架构 × 三代策略 + PE CheckSum + 全部 Fail-Closed 反例测试
│   ├── test_platform_adapter.py    # 三平台目标发现、Homebrew wrapper、进程/锁、codesign 回滚、备份防降级还原、Linux timer
│   ├── test_proxy.py               # URL/Bypass/H1.1、三平台系统代理、真实回环4协议网络测试、桌面直启、env、Linux wrapper
│   └── test_cli_e2e.py             # 主入口默认傻瓜式 up、全子命令、兼容层转发、退出码与 JSON 输出契约端到端测试
├── .github/workflows/ci.yml        # Ubuntu / macOS / Windows × Python 3.9 / 3.11 / 3.13 自动化 CI
├── LICENSE                         # MIT 许可证
├── NOTICE.md                       # 对哈基米.app 及上游开源项目的致谢与版权声明
├── README.md                       # 详尽中文总文档（三平台傻瓜教程、命令速查、FAQ、原理与安全）
├── PROXY_GUIDE.md                  # 详尽中文独立代理指南（免 TUN 原理、主流代理配置、WSL2、排查手册）
└── AGENTS.md                       # 精简后的 AI Agent 工程约束（< 8KB）
```

### 2.2 系统分层架构图

```mermaid
flowchart TD
    User["用户 (终端 / 双击 hakimi.bat / Linux 快捷方式)"] --> Entry["hakimi-linux.py 统一入口 (无参默认 up)"]
    LinuxCompat["linux/hakimi-linux.py & agy-proxy.py & *.sh"] --> Entry
    WinBat["windows/hakimi.bat & agy-proxy.bat"] --> Entry

    Entry --> CmdUp["默认傻瓜式一键命令: up"]
    Entry --> CmdPatch["补丁命令族: status / patch / restore / doctor"]
    Entry --> CmdProxy["代理命令族: proxy status / detect / test / config / env / agy / desktop"]
    Entry --> CmdLinuxOnly["Linux 兼容运维: install-timer / proxy install-desktop / install-wrapper"]

    CmdUp --> Patcher["core/patcher.py\n多格式二进制解锁引擎"]
    CmdUp --> Adapter["core/platform_adapter.py\n跨平台安全运维层"]
    CmdUp --> Proxy["core/proxy.py\n三平台独立代理与直启引擎"]
    CmdPatch --> Patcher
    CmdPatch --> Adapter
    CmdProxy --> Proxy
    CmdProxy --> Adapter
    CmdLinuxOnly --> Adapter
    CmdLinuxOnly --> Proxy

    Patcher --> C1["ELF64 (Linux x64/arm64, PIE .rela.dyn)"]
    Patcher --> C2["Mach-O 64 & Fat (macOS arm64/x64)"]
    Patcher --> C3["PE32+ / PE64 (Windows x64/arm64, CheckSum)"]
    C1 & C2 & C3 --> GoCore["Go .gopclntab + 三代自适应 Fail-Closed 解锁核心"]

    Adapter --> P1["Linux: /proc, XDG, systemd --user"]
    Adapter --> P2["macOS: Homebrew, .app 内层 language_server, codesign 回滚"]
    Adapter --> P3["Windows: winreg, Get-CimInstance, 文件锁退避, normcase 去重"]

    Proxy --> S1["系统代理采集: GNOME/KDE/WSL2 / scutil / winreg"]
    Proxy --> S2["纯标准库4协议探针: HTTP / HTTPS(MemoryBIO) / SOCKS5 / SOCKS5H"]
    Proxy --> S3["强制 HTTP/1.1 (GODEBUG) + 锁定回环 Bypass + 脱离式桌面直启"]
```

### 2.3 默认傻瓜式一键启动（`up`）完整流程图

当用户直接运行 `python3 hakimi-linux.py`（或 `py hakimi-linux.py` / 双击 `windows/hakimi.bat` / 运行 `hakimi-linux.py up`）时，程序按以下清晰、幂等、容错的流水线执行：

```mermaid
flowchart TD
    Start["运行 hakimi-linux.py (默认 up)"] --> Step1["阶段 1: 自动检测平台 (OS / Arch / WSL2 / GUI可用性)"]
    Step1 --> Step2["阶段 2: 自动发现全部目标\n(agy CLI / VSCode 扩展 / Hub / 桌面端 language_server)"]
    Step2 --> HasTargets{"是否发现至少 1 个目标?"}
    HasTargets -- "否" --> WarnNoTarget["友好提示未检测到 Antigravity/agy\n引导安装路径或 --binary 手动指定"] --> Step4
    HasTargets -- "是" --> CheckPatch["逐个只读分析状态 (patched / unpatched)"]
    CheckPatch --> NeedPatch{"存在未解锁目标?"}
    NeedPatch -- "否 (全部已解锁)" --> Step4["阶段 3: 自动解析有效代理"]
    NeedPatch -- "是" --> WinLock{"Windows 且目标进程运行中?"}
    WinLock -- "是" --> StopProc["自动优雅关闭占用中的 Antigravity / language_server\n并等待进程句柄释放"] --> DoPatch
    WinLock -- "否" --> DoPatch["SHA-256 备份 -> 内存补丁+二次校验 -> 原子写入\n(macOS 自动重签+验签, 失败回滚)"]
    DoPatch --> PatchOK{"补丁是否全部成功?"}
    PatchOK -- "否" --> FailExit["清晰打印失败原因与修复建议 (exit 1)"]
    PatchOK -- "是" --> Step4

    Step4 --> ResolveProxy["优先读取已保存且可用的代理配置;\n否则自动检测系统代理 / 环境变量 / 常见端口并端到端测通"]
    ResolveProxy --> ProxyFound{"找到可用代理?"}
    ProxyFound -- "是" --> SaveProxy["自动保存推荐代理配置 (开启强制 HTTP/1.1)"] --> Step5
    ProxyFound -- "否" --> DirectProbe["尝试直连目标验证地址\n(检测是否已开全局 TUN / 直连可用)"]
    DirectProbe --> DirectOK{"直连可达?"}
    DirectOK -- "是" --> DirectMode["标记「直连/全局 TUN 可用模式」\n仍自动注入 GODEBUG=http2client=0 防断连"] --> Step5
    DirectOK -- "否" --> WarnNoProxy["输出清晰中文提示: 未检测到可用代理也无法直连\n列出常见代理软件排查指引 (exit 1, 传 --no-proxy 可跳过)"]

    Step5["阶段 4: 判断桌面端与图形环境"] --> HasDesktop{"已找到桌面端且有 GUI\n且未传 --no-launch?"}
    HasDesktop -- "否 (纯 CLI / 无头服务器 / SSH)" --> PrintSummary["打印简洁中文完成报告:\n已解锁目标 + 生效代理 + 终端 export/env 一行用法 (exit 0)"]
    HasDesktop -- "是" --> RunningDesktop{"桌面端已在运行?"}
    RunningDesktop -- "是 (刚打完补丁或需应用新代理)" --> RestartDesktop["优雅退出旧桌面实例并清理残留锁\n脱离式直启桌面端 (注入代理 + HTTP/1.1 + 回环 Bypass)"]
    RunningDesktop -- "否" --> LaunchDesktop["脱离式直启桌面端\n(注入代理 + HTTP/1.1 + 回环 Bypass)"]
    RestartDesktop & LaunchDesktop --> Done["打印简洁成功摘要 (exit 0)"]
```

> **为什么这样设计才叫真正的「傻瓜式」**：
> - **桌面前台用户**：打开代理软件（或已开全局 TUN）→ 双击 `windows/hakimi.bat` 或终端运行一行 `python3 hakimi-linux.py` → 自动解锁 + 自动配好代理 + 自动启动/重启 Antigravity，全程零手动填端口。
> - **Linux 无头服务器 / WSL2 纯 CLI 用户**：同样一行 `python3 hakimi-linux.py` → 自动解锁 `agy` CLI 和 Hub `language_server` + 自动探测并保存代理（含 WSL2 自动映射 Windows 宿主代理）→ 识别无 GUI 桌面，不报错，直接给出 `eval "$(python3 hakimi-linux.py proxy env)"` 提示。
> - **脚本/排错用户**：支持 `--dry-run`（纯预览不落盘不拉起）、`--no-launch`（只做补丁与代理检测，不启动桌面）、`--no-proxy`（跳过代理检测，仅做补丁/直启）、`--json`（机器可读报告），以及独立的 `status` / `patch` / `restore` / `doctor` / `proxy ...` 子命令。

### 2.4 状态、备份与配置持久化布局

| 平台 | `state_dir`（备份文件与 `manifest.json`） | `config_dir`（代理配置 `proxy.json`） | 兼容性说明 |
| :--- | :--- | :--- | :--- |
| **Linux** | `$HAKIMI_STATE_DIR` > `$HAKIMI_LINUX_STATE_DIR` > `$XDG_STATE_HOME/hakimi-linux` > `~/.local/state/hakimi-linux` | `$XDG_CONFIG_HOME/hakimi-linux` > `~/.config/hakimi-linux` | 与原 `linux/hakimi-linux.py` 和 `linux/agy-proxy.py` 100% 同目录，老用户零迁移成本 |
| **macOS** | `$HAKIMI_STATE_DIR` > `$HAKIMI_LINUX_STATE_DIR` > `~/Library/Application Support/hakimi-unlock` | `~/Library/Application Support/hakimi-unlock` | 符合 macOS 标准应用数据目录规范 |
| **Windows** | `%HAKIMI_STATE_DIR%` > `%LOCALAPPDATA%\hakimi-unlock` | `%LOCALAPPDATA%\hakimi-unlock` | 隔离在当前用户私有目录，避免权限冲突 |

- **备份目录结构**：`<state_dir>/backups/<basename>.<sha12>.orig` + `<state_dir>/backups/manifest.json`（键为 `os.path.normcase(os.path.realpath(path))`，记录 `original_sha256`、`patched_sha256`、`patched_at`、`format`、`arch`、`fn_name`、`codesign_identifier`）。
- **代理配置文件**：`<config_dir>/proxy.json`（POSIX 下权限强制 `0600`，原子写入；保存 `proxy_url`、`bypass`、`force_http1`、`verify_url`、`updated_at`）。

---

## 三、核心模块详细设计

### 3.1 多格式二进制地区解锁引擎 (`core/patcher.py`)

本模块是纯字节级计算核心，**零文件系统、零子进程、零平台耦合**，在任意操作系统上都能分析/修补全部三大平台的二进制镜像。

#### 1. 统一容器解析层（`parse_containers(data) -> list[dict]`）

所有容器解析后输出统一结构的切片列表（Thin 二进制返回 1 个切片，Fat/Universal Mach-O 返回全部 64 位受支持架构切片）：

```python
{
    "format": "ELF64" | "Mach-O" | "PE64",
    "arch": "x86-64" | "arm64",
    "slice_offset": int,        # Fat Mach-O 切片文件偏移；其余为 0
    "slice_size": int,          # 切片长度
    "text_va": int,             # .text / __text 虚拟地址
    "text_off": int,            # 相对 slice 的文件偏移
    "text_size": int,           # 有效代码长度（PE 取 min(VirtualSize, SizeOfRawData)）
    "rela_dyn": tuple | None,   # ELF64 PIE .rela.dyn 节元组
    "sections": list,           # 节表 [(name, va, file_off, size), ...]
    "pe_meta": dict | None,     # PE 专用: checksum_offset, orig_checksum, has_authenticode
}
```

- **ELF64（Linux）**：校验 `\x7fELF` + `EI_CLASS=2` + `EI_DATA=1`，支持 `e_machine = 0x3E (x86-64)` / `0xB7 (arm64)`，解析 `.text` 与 `.rela.dyn`。
- **Mach-O 64 & Fat Mach-O（macOS）**：
  - Thin Mach-O 64：识别小端 `0xFEEDFACF`（字节 `cf fa ed fe`），支持 `CPU_TYPE_ARM64 (0x0100000C)` / `CPU_TYPE_X86_64 (0x01000007)`，扫描 `LC_SEGMENT_64 (0x19)` 提取 `__text`。
  - Fat / Universal Mach-O：识别大端 `0xCAFEBABE`（`FAT_MAGIC`）与 `0xCAFEBABF`（`FAT_MAGIC_64`），逐个校验越界并提取所有受支持 64 位架构切片，确保双架构包全部解锁。
- **PE32+ / PE64（Windows）**：
  - 校验 `MZ` + `e_lfanew` + `PE\0\0`，支持 `IMAGE_FILE_MACHINE_AMD64 (0x8664)` 与 `IMAGE_FILE_MACHINE_ARM64 (0xAA64)`；
  - 严格校验 `OptionalHeader.Magic == 0x20B`（PE32+），明确拒绝 32 位 PE (`0x10B`) 防止 `ImageBase` 偏移错位；
  - 读取 `OptionalHeader.CheckSum`（`opt + 64`）与 `DataDirectory[4]`（Authenticode 签名目录存在状态）；
  - 补丁写入后若原 `CheckSum != 0`，按 Windows 标准 `CheckSumMappedFile` 16-bit 进位折叠算法自动重算并回写 `CheckSum`。

#### 2. 跨容器统一 Go `runtime.text` 基址对齐（修复隐藏偏移隐患）

- 扫描 Go `.gopclntab` 魔数 `0xFFFFFFF1` / `0xFFFFFFF0` + `[0, 0, minlc, 8]`（`minlc=4` for arm64，`1` for x86-64）。
- **关键修复**：对 **ELF64 / Mach-O / PE64** 全部统一执行 `resolve_go_text_base()`：
  1. 优先判断 `text_va <= text_start < text_va + text_size`，命中即精确计算 `go_toff = text_off + (text_start - text_va)`（解决 Windows PE / macOS Mach-O 因 CRT/cgo stub 导致 `runtime.text` 不在 `.text` 首字节的偏移问题）；
  2. 仅当 ELF64 PIE 的 `text_start == 0` 时，走 `.rela.dyn` 反推 `firstmoduledata`；
  3. 其余安全回退至 `text_va / text_off`。

#### 3. 三代自适应地区解锁核心与 Fail-Closed 保障

完整继承现有 `payload/dist/region-unlock-core.py` 经实战验证的算法，按优先级单遍分析 `authclient.checkFreeTierEligibility` 与 `authclient.ValidateAndOnboardAccount`：

1. **策略 1（历史代际后向循环）**：匹配 `ineligibleTiers` 比较 `"free-tier"`（长度 `9` + `"free-tie"` + `'r'`）的后向循环，区分并保护 `allowedTiers` 循环不被修改；将条件跳转改为无条件跳转。
2. **策略 2（`1.5.28+` 门控分支）**：匹配 `checkFreeTierEligibility` 内前向跳过循环 + 后续 `selected-tier` 门控分支（x86-64 `test r, r; je ret_nil` / arm64 `cbz reg, ret_nil`），将其改为无条件跳转至 `return nil`。
3. **策略 3（`eligibility-stub` 入口短路安全兜底）**：仅当策略 1/2 返回 `pattern_missing` 或 `function_too_small`（**绝不绕过** `ambiguous` 或 `corrupted_allowed_tiers`），且 `checkFreeTierEligibility` 函数体内确含 `"free-tie"` 字面量锚点时，在函数入口写入 `return nil`（`x86-64`: `31 C0 31 DB C3`；`arm64`: `mov x0, xzr; mov x1, xzr; ret`）。
4. **写入后内存二次验证**：`apply_patch(buf)` 对每个切片写入字节、按需重算 PE `CheckSum` 后，立即在内存重跑 `analyze(buf)`，强制断言全部切片均为 `status == "patched"` 且 `branch_offset` 一致，否则抛出 `PatchError` 阻止落盘。

---

### 3.2 跨平台适配与安全运维层 (`core/platform_adapter.py`)

本模块封装全部操作系统差异，确保上层 CLI 和 `proxy.py` 无需写零散的 `sys.platform` 分支。

#### 1. 平台与环境自动探测 (`detect_platform() -> PlatformInfo`)

```python
@dataclass(frozen=True)
class PlatformInfo:
    os_name: str       # "linux" | "darwin" | "windows"
    arch: str          # "x86-64" | "arm64"
    is_wsl: bool       # WSL1 / WSL2 环境识别
    has_gui: bool      # Linux 检查 DISPLAY/WAYLAND_DISPLAY；macOS/Windows 默认 True（SSH 无窗口会话除外）
    home_dir: str
    state_dir: str
    config_dir: str
```

#### 2. 三平台目标二进制自动发现规则表

| 类别 | Linux | macOS (`darwin`) | Windows (`windows`) |
| :--- | :--- | :--- | :--- |
| **`agy` CLI** | `$AGY_CLI_BIN`、`~/.local/bin/agy[.real]`、`~/.antigravity/.../agy`、`~/bin/agy`、`$PATH`、`/usr/local/bin/agy`、`/usr/bin/agy` | `$AGY_CLI_BIN`、`~/.local/bin/agy[.real]`、`/opt/homebrew/bin/agy`（**静态正则解析** `.homebrew-command-wrappers/agy`，绝不执行 shell）、`/usr/local/bin/agy`、`$PATH` | `%AGY_CLI_BIN%`、`%USERPROFILE%\.local\bin\agy[.real].exe`、`%LOCALAPPDATA%\Programs\antigravity\bin\agy.exe`、`%USERPROFILE%\.antigravity\bin\agy.exe`、`shutil.which("agy.exe")` |
| **VSCode 扩展后端** | `~/.gemini/bin/agy` | `~/.gemini/bin/agy` | `%USERPROFILE%\.gemini\bin\agy.exe` |
| **Hub / Remote SSH** | `~/.antigravity-hub-server/bin/*/language_server*` | `~/.antigravity-hub-server/bin/*/language_server*` | `%USERPROFILE%\.antigravity-hub-server\bin\*\language_server*.exe` |
| **桌面端 `language_server`** | `$ANTIGRAVITY_DESKTOP_BIN`、`/opt/antigravity`、`/usr/share/antigravity`、`~/.local/share/antigravity`、XDG `.desktop`、`main.log`、`/proc` | `$ANTIGRAVITY_DESKTOP_BIN`、`~/Applications/Antigravity.app`、`/Applications/Antigravity.app`（`Contents/Resources/bin/language_server*` 及 `Contents/Resources/app/extensions/antigravity/bin/`） | `%ANTIGRAVITY_DESKTOP_BIN%`、`%LOCALAPPDATA%\Programs\Antigravity`、`%LOCALAPPDATA%\Antigravity`、`%ProgramFiles%\Antigravity`、卸载注册表（`HKCU/HKLM` `winreg`）、`%APPDATA%\Antigravity\logs\main.log`、运行中进程 |

- **路径去重与守卫**：统一使用 `os.path.normcase(os.path.realpath(path))` 去重（防止 Windows 盘符大小写重复处理）；任何 `.orig` 备份路径（含 `/Applications/Antigravity.app.orig`）始终强制拒绝。

#### 3. 跨平台进程探测、优雅退出与原子写入

- **进程探测 (`running_pids_for_paths`)**：
  - Linux：扫描当前用户 `/proc/<pid>/exe`（去除 ` (deleted)` 后缀）；
  - macOS：使用 `ps -eo pid=,comm=` / `lsof` 匹配目标真实路径；
  - Windows：通过 `powershell -NoProfile -NonInteractive -WindowStyle Hidden` 调用 `Get-CimInstance Win32_Process`（兼容 Win10/11，不依赖已废弃 `wmic`）匹配 `ExecutablePath`（`normcase`）。
- **优雅停止 (`stop_processes`)**：
  - Unix：`SIGTERM` → 轮询等待最多 5 秒 → 仍存活且允许时 `SIGKILL`；
  - Windows：`taskkill /PID <pid>` → 轮询等待句柄释放 → 超时后 `/F /T` 强制结束并短暂等待文件系统释放锁。
- **原子写入 (`atomic_write`)**：
  - 同目录 `tempfile.mkstemp` 写入 + `fsync`；
  - Linux / macOS：保留原文件权限与属主（`hasattr(os, "chown")` 守卫），`os.replace` 强制换新 inode（避免 macOS Apple Silicon `cs_blob` 内核签名缓存触发 `SIGKILL`）；
  - Windows：目标为只读时先加 `S_IWRITE`；`os.replace` 遇 `PermissionError`（防病毒短时扫描锁）执行有限退避重试（`0.15s / 0.35s / 0.7s`），仍被占用则清理临时文件并抛出清晰中文错误。

#### 4. macOS 代码签名闭环（仅限 Mach-O 目标，失败自动回滚）

1. 修补前通过 `codesign -dv <path>` 正则提取原 `Identifier` 并剥离 `-[0-9a-fA-F]{40}` 随机后缀；
2. 原子替换新 inode 后，按优先级选择签名身份：`--sign-identity` / `$HAKIMI_CODESIGN_IDENTITY`（附加 `--timestamp=none` 避免离线 TSA 报错）→ 默认 ad-hoc 签名 `--sign -`，附带 `--options runtime` 与 `--identifier <orig_id>`；
3. 立即执行 `codesign --verify --verbose=1 <path>`；**重签或验签任一步失败，立即用刚刚生成的 SHA-256 原始备份原子回滚目标文件并返回错误**，绝不留下无法启动的损坏二进制。

#### 5. SHA-256 备份、防降级还原与 Linux 定时任务兼容

- 首次 `patch` 前生成 `<basename>.<sha12>.orig` 并校验 SHA-256，更新 `manifest.json`；
- `restore` 校验当前文件仍等于 `patched_sha256`（防止把官方刚更新的新版降级回旧版；传 `--force` 可强制还原）且备份文件完整未损坏，写回原始字节（恢复官方原始签名字节，无需额外重签）；
- `install-timer` / `uninstall-timer` / `timer-status`：Linux 完整保留 `systemd --user` 定时器与 cron 兜底提示；macOS / Windows 返回清晰引导（建议升级后直接再次运行 `hakimi-linux.py` 或 `windows/hakimi.bat`）。

---

### 3.3 三平台免 TUN 独立代理与桌面直启引擎 (`core/proxy.py`)

完整继承 `linux/agy-proxy.py` 已实战验证的全部协议与安全逻辑，扩展至 macOS 与 Windows 原生支持。

#### 1. URL / Bypass 规范化与 `2.40+` 回环保护

- 支持 `http://`、`https://`、`socks5://`、`socks5h://`（自动校验端口、规范 IPv6 `[::1]`、拒绝换行/控制字符/空格等注入字符）；
- 凭据全链路脱敏 `mask_proxy_url()`：终端输出、JSON 报告与 Chromium `--proxy-server` 参数均绝不泄露用户名/密码；
- **强锁定本地回环绕过**：`normalize_proxy_bypass()` 无论用户怎么自定义 `--bypass`，始终强制保留 `localhost,127.0.0.1,::1`，同步写入 `NO_PROXY` / `no_proxy` 与 Chromium `--proxy-bypass-list`（**防御 Antigravity `2.40+` 明文 `http://127.0.0.1` 回环被代理劫持导致白屏**）。

#### 2. 三平台系统代理自动采集与排序策略

| 平台 | 系统代理数据源 | 实现方式（纯标准库） |
| :--- | :--- | :--- |
| **Linux** | GNOME / DDE (`gsettings`)、KDE (`kioslaverc`) | 子进程只读 `gsettings` + 解析 `~/.config/kioslaverc` |
| **WSL2** | Windows 宿主注册表 + 默认网关/宿主 IP 映射 | 只读 `reg.exe query` + 解析 `/proc/net/route` / `/etc/resolv.conf`，自动把 `127.0.0.1:<port>` 映射为 `<wsl_host_ip>:<port>` |
| **macOS** | 系统网络代理 (`scutil --proxy`) | 解析 `HTTPEnable`/`HTTPSProxy`/`SOCKSEnable` 等键值 |
| **Windows** | IE/系统代理注册表 (`HKCU\...\Internet Settings`) | 直接 `import winreg` 原生读取 `ProxyEnable` 与 `ProxyServer`（支持单值 `127.0.0.1:7897` 与多协议串 `http=...;https=...;socks=...`，零子进程开销、零黑框闪烁） |

- **三层候选汇集**：系统代理（`system`）+ 环境变量（`env`）+ 常见本地端口扫描（`port`: `7897 / 7890 / 10808 / 10809 / 1080 / 20171 / 7891 / 6152`，对开放端口同时探测 `http://` 与 `socks5h://`）；
- **最优排序策略**：`端到端验证通过 (verified)` > `来源优先级 (system > env > port)` > `协议优先级 (http > https > socks5h > socks5)` > `延迟毫秒数`（Clash/Mihomo 混合端口优先选 `http://`，最大化兼容 Go `grpc-go` 与 WebSocket）。

#### 3. 纯标准库四协议端到端探针 + 直连/全局 TUN 探测

- **`http://`**：TCP → `CONNECT host:port HTTP/1.1`（可选 Basic 认证，识别 `407`）→ TLS 升级 → `HEAD /`；
- **`https://`**：TCP → 外层 TLS → `CONNECT` → Python 标准库 `ssl.MemoryBIO` 实现 **TLS-in-TLS** 内层握手 → `HEAD /`；
- **`socks5://` & `socks5h://`**：TCP → RFC 1928 Greeting → 可选 RFC 1929 认证 → `CONNECT`（`socks5h` 强制 `ATYP=0x03` 远程域名解析）→ TLS → `HEAD /`；
- **直连 / 全局 TUN 兜底探测 (`probe_direct`)**：当未发现可用本地代理时，直接向验证地址（默认 `https://daily-cloudcode-pa.googleapis.com/`）发起 TLS `HEAD /` 探针，若可达则明确告知「当前网络可能已处于全局 TUN / 直连可用状态」，允许平滑直启。

#### 4. 强制 HTTP/1.1、环境变量清洗与三平台桌面直启

- **强制 HTTP/1.1**：幂等注入 `GODEBUG=http2client=0`（保留用户已有其他 `GODEBUG` 项），消除 Go HTTP/2 经代理长连接频繁 `EOF` 断连问题；
- **Electron 环境清洗**：启动桌面端前移除 `ELECTRON_RUN_AS_NODE`、`NODE_OPTIONS` 等污染变量；Windows 上统一按大小写去重只写大写规范键（`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`），避免 Windows 大小写不敏感环境块冲突；
- **三平台脱离式直启**：
  - **Linux**：自动发现桌面二进制（XDG `.desktop` / `main.log` / `/proc` / 标准目录）→ `Popen(..., start_new_session=True)`；
  - **macOS**：直接定位 `/Applications/Antigravity.app/Contents/MacOS/Antigravity`（及 `~/Applications/...`）→ **`Popen([exec_bin, *chromium_args], env=target_env, start_new_session=True)`**（不用 `open -a`，避免 `launchd` 丢弃自定义 `HTTP_PROXY` 和 `GODEBUG`）；
  - **Windows**：自动发现 `%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe` / `%ProgramFiles%` / 卸载注册表 / `main.log` → `Popen(..., creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)`；
  - 检测已有运行实例：必要时优雅退出旧实例并清理残留 `SingletonLock` 再拉起，防止 Electron 单实例转发导致代理环境变量未生效。
- **终端环境导出 (`proxy env`)**：支持 `--shell sh | fish | powershell | cmd` 及 `--unset`（按当前平台自动推断默认 shell）；
- **单次代理运行 CLI (`proxy agy`)**：Unix 使用 `os.execvpe`，Windows 使用 `subprocess.run(..., env=target_env).returncode` 同步阻塞透传退出码；
- **Linux 兼容安装命令**：`proxy install-desktop` / `uninstall-desktop` / `install-wrapper` / `uninstall-wrapper` 完整保留原 Linux 逻辑；macOS / Windows 调用时输出友好中文引导。

---

### 3.4 统一 CLI 入口、傻瓜式默认启动与兼容包装 (`hakimi-linux.py`)

#### 1. 命令总览表

| 场景 | 推荐命令 | 说明 |
| :--- | :--- | :--- |
| **傻瓜式一键搞定（默认）** | `python3 hakimi-linux.py`（Windows: `py hakimi-linux.py` 或双击 `windows/hakimi.bat`） | 等价于 `up`：自动补丁 + 自动探测并验证代理 + 强制 H1.1 + 启动桌面端（无 GUI 时自动降级完成 CLI/Hub 解锁与配置） |
| **一键启动（带选项）** | `python3 hakimi-linux.py up [--dry-run] [--no-launch] [--no-proxy] [--proxy URL] [--json]` | 支持只预览、不拉起桌面、跳过代理或手动指定代理 |
| **只读状态巡检** | `python3 hakimi-linux.py status [--json]` | 扫描三平台全部目标、展示格式/架构/解锁状态/运行 PID |
| **手动打地区补丁** | `python3 hakimi-linux.py patch [--dry-run] [--stop-running] [--no-desktop] [--sign-identity ID] [--json]` | 仅执行地区解锁与备份；Windows 遇锁可加 `--stop-running` |
| **从备份精准还原** | `python3 hakimi-linux.py restore [--force] [--binary PATH] [--json]` | 校验 SHA-256 后无损还原官方原始二进制 |
| **一键健康诊断** | `python3 hakimi-linux.py doctor [--json]` | 汇总平台信息、全部目标补丁状态、备份完整性、代理连通性、`2.40+` 统一会话标记（只读）与运行进程 |
| **代理子命令族** | `python3 hakimi-linux.py proxy <status\|detect\|test\|config\|env\|agy\|desktop>` | 完整独立代理管理，同时兼容 `linux/agy-proxy.py <subcmd>` |
| **Linux 兼容运维命令** | `install-timer` / `timer-status` / `uninstall-timer` / `proxy install-desktop` / `proxy install-wrapper` | 100% 保留原 Linux 能力；非 Linux 平台返回友好提示 |

#### 2. 统一退出码契约

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 成功（`status` 表示发现目标且全部已解锁；`up` 表示流水线全部完成） |
| `1` | 一般失败（存在未解锁目标、补丁/还原失败、代理不可达且直连不可达等） |
| `2` | 命令行参数错误或非法代理/bypass 配置 |
| `3` | `patch` 未发现任何可处理的二进制目标 |
| `130` | 用户 `Ctrl+C` 中断 |

#### 3. 兼容包装层行为

- `linux/hakimi-linux.py`：自动将仓库根目录加入 `sys.path`，委托根目录 `hakimi-linux.py` 的 `main()`；
- `linux/agy-proxy.py`：自动委托根目录 `hakimi-linux.py` 的 `main(["proxy", *argv])`；
- `linux/hakimi-linux.sh` / `linux/agy-proxy.sh`：POSIX `bash` 自动定位 `python3`/`python` 并 `exec` 对应脚本；
- `windows/hakimi.bat`：自动探测 `py -3` → `python` → `python3`；**无参数双击时执行 `hakimi-linux.py up` 并在非零退出码时执行 `pause`**（避免窗口一闪而逝），有参数时直接透传全部参数；
- `windows/agy-proxy.bat`：自动透传至 `hakimi-linux.py proxy %*`。

---

## 四、跨平台关键工程细节与避坑防御清单

| 编号 | 平台 | 典型坑点 | 根因 | 本方案确定性解法 |
| :---: | :---: | :--- | :--- | :--- |
| **D1** | Windows | 补丁写入运行中 `.exe` 报 `PermissionError (WinError 5/32)` | Windows 内核锁定正在执行的镜像文件 | 补丁前执行进程探测；`patch` 清晰报错并提示 `--stop-running`，`up` 自动优雅关闭占用进程并等待句柄释放，再带退避重试 `os.replace` |
| **D2** | Windows | `os.getuid` / `os.chown` 抛出 `AttributeError` | Windows Python 无 POSIX UID/属主接口 | 全部 POSIX 调用严格以 `plat.os_name != "windows"` / `hasattr(os, ...)` 隔离 |
| **D3** | Windows | 盘符/路径大小写不同导致重复扫描或备份键错配 | `C:\Users\A\agy.exe` 与 `c:\users\a\agy.exe` 字符串不等 | 去重键与 `manifest.json` 索引统一采用 `os.path.normcase(os.path.realpath(p))` |
| **D4** | Windows | `os.execvpe` 导致控制台错乱与退出码丢失 | Windows CRT `_execvpe` 派生子进程后立即结束父进程 | Windows 下 `proxy agy` 改用 `subprocess.run(..., env=target_env).returncode` 同步阻塞透传 |
| **D5** | Windows | CMD/PowerShell 打印中文或 `✓`/`✗` 触发 `UnicodeEncodeError` | Windows 旧控制台默认 `cp936` 代码页 | 主入口首行执行 `sys.stdout.reconfigure(encoding="utf-8", errors="replace")`（含 `stderr`），且提供安全纯文本符号 |
| **D6** | Windows | `HTTP_PROXY` 与 `http_proxy` 冲突引发环境块异常 | Windows 环境变量键名大小写不敏感 | `build_target_env` 在 Windows 上按键名大小写去重并统一写入规范大写键 |
| **D7** | macOS | 修补 Mach-O 后执行直接 `Killed: 9 (SIGKILL)` | Apple Silicon 内核 `cs_blob` 按 inode 缓存签名并强制合法签名 | `mkstemp` + `os.replace` 强制换新 inode → 保留原 `Identifier` 重签 `codesign --force --options runtime` → `--verify` 失败自动回滚备份 |
| **D8** | macOS | `open -a Antigravity.app` 启动丢失代理与 `GODEBUG` 环境变量 | `open` 由 `launchd` 拉起，不继承调用者环境变量 | `proxy desktop` 直接 `Popen([".../Contents/MacOS/Antigravity", *args], env=target_env, start_new_session=True)` |
| **D9** | macOS / PE | Go `runtime.text` 存在节内非零偏移导致函数定位偏移 | CRT/cgo stub 导致 `pclntab.text_start > text_va` | `resolve_go_text_base` 对全部容器优先校验 `text_va <= text_start < text_va + text_size` 精确算偏移 |
| **D10** | 全平台 | 桌面端已运行时拉起新实例不生效或黑屏 | Electron 单实例锁把激活转发给旧进程，忽略新环境变量 | 检测运行实例，需要切换代理或刚打完补丁时先优雅退出旧实例并清理残留 `SingletonLock` 再直启 |
| **D11** | WSL2 | 读取到 Windows 宿主 `127.0.0.1:7897` 在 WSL2 中无法连通 | WSL2 NAT 模式下 `127.0.0.1` 指向子系统而非 Windows 宿主 | 自动探测默认网关/`resolv.conf` 宿主 IP，将 `127.0.0.1` 候选自动映射为 `<wsl_host_ip>:<port>` 并并发探测 |
| **D12** | 全平台 (`2.40+`) | Antigravity `2.40+` 本地前端白屏或连不上语言服务 | `2.40+` 启用明文 `http://127.0.0.1` 回环，若被代理拦截即断开 | `normalize_proxy_bypass` 强制锁定 `localhost,127.0.0.1,::1` 永不被移除，同步下发 `NO_PROXY` 与 Chromium bypass |
| **D13** | Linux 无头服务器 | 无桌面端或无 `DISPLAY` 时直接跑默认 `up` 报错 | 服务器环境只有 `agy` CLI / Hub，没有图形界面 | `up` 自动识别 `has_gui=False` 或未发现桌面端，平滑完成解锁与代理配置后打印 CLI 用法并正常返回 `0` |

---

## 五、详细中文文档体系设计

重构后把文档当作一等公民，确保零基础用户和进阶开发者都能快速查阅：

1. **`README.md`（详细中文主文档）**：
   - **项目简介与核心特性**：一句话说明支持三平台、免 TUN 自动代理、零外部依赖、安全红线。
   - **30 秒傻瓜式快速上手（分平台独立卡片/步骤）**：
     - **Windows**：安装 Python 3.9+（勾选 PATH）→ 克隆/下载压缩包 → 双击 `windows\hakimi.bat` 或终端运行 `py hakimi-linux.py`；
     - **macOS**：终端运行 `python3 hakimi-linux.py`（同时说明自动处理 CLI / Hub / VSCode / `Antigravity.app` 与重签回滚机制）；
     - **Linux / WSL2**：终端运行 `python3 hakimi-linux.py`（附无头服务器 CLI 场景说明与原 `linux/hakimi-linux.py` 兼容说明）。
   - **常用命令速查表**：`up`、`status`、`patch`、`restore`、`doctor`、`proxy ...`、Linux 定时任务与常用选项示例。
   - **目标自动发现路径一览表**（三平台 CLI / VSCode / Hub / Desktop 路径及环境变量覆盖说明）。
   - **工作原理与安全边界说明**：清晰解释 `.gopclntab` 自适应解锁、不写死偏移、不改提示词、不拦截外发请求、SHA-256 备份还原机制。
   - **常见问题排查 FAQ**（覆盖 Windows 杀毒/文件占用、macOS 重签与官方更新后重打、WSL2 宿主代理开启「允许局域网连接」、代理连不上/直连 TUN、还原官方原版等高频场景）。
   - **致谢与开源协议**：清晰指向 `NOTICE.md` 与 `LICENSE`。
2. **`PROXY_GUIDE.md`（详细中文独立代理指南）**：
   - 为什么需要独立代理 & 为什么推荐免 TUN + 强制 HTTP/1.1（原理解析，通俗易懂）；
   - 主流代理工具默认端口速查表（Clash Verge Rev / Mihomo / FlClash / v2rayN / sing-box / Surge / Shadowrocket 等）；
   - 协议选择建议（为什么混合端口优先 `http://`，`socks5h://` vs `socks5://` 远程 DNS 解析区别）；
   - 三平台分场景用法：自动探测保存、手动指定带账密代理、终端 `env` 导出（Bash / Zsh / Fish / PowerShell / CMD）、单次运行 `proxy agy`、桌面直启 `proxy desktop`、WSL2 跨宿主配置要点；
   - 故障排查矩阵（407 认证失败、TLS 握手超时、2.40+ 回环白屏、已开全局 TUN 直连说明）。
3. **`NOTICE.md` & `LICENSE`**：完整 MIT 许可证，及对 `cli117/antigravity-hakimi`（`哈基米.app`）、`antigravity-context-viewer`、`agy-powertools` 的致谢与版权声明。
4. **`AGENTS.md`（精简重构版，`< 8KB`）**：彻底消除原 32KB 截断问题，清晰列出纯 Python 新仓库架构、安全红线、开发与测试命令。

---

## 六、全量自动化测试与三平台 CI 设计

### 6.1 测试设计原则
- **零外部依赖纯 `unittest`**：三平台直接运行 `python3 -m unittest discover -s tests -v`（Windows: `py -m unittest discover -s tests -v`）。
- **测真实实现，极少 Mock**：
  - 补丁测试使用字节级真实的合成 ELF64 / Mach-O / Fat Mach-O / PE64 镜像；
  - 代理测试在 `127.0.0.1` 启动真实的本地 TCP / HTTP CONNECT / HTTPS (TLS-in-TLS) / SOCKS5 / SOCKS5H 代理服务器与目标自签 HTTPS 服务器，真实跑通网络栈；
  - CLI 测试通过真实子进程调用 `hakimi-linux.py` 及兼容脚本，校验真实退出码、stdout/stderr、JSON 契约与磁盘副作用。

### 6.2 测试模块与核心覆盖矩阵

| 测试文件 | 核心覆盖用例 |
| :--- | :--- |
| `tests/fixtures.py` | 合成 12+ 真实二进制夹具：ELF64 PIE x64 / ELF64 arm64 / `1.5.28+` 门控 / Mach-O arm64（含非零 `text_start` delta）/ Mach-O x64 `eligibility-stub` / Fat Mach-O (`arm64+x64`) / PE64 x64（含非零 CheckSum 与 Authenticode 目录）/ PE64 x64 门控 / PE64 arm64 `eligibility-stub` / PE32 拒绝夹具 / `ambiguous` / `corrupted_allowed_tiers` / 无锚点反例 |
| `tests/test_patcher.py` | 三容器 × 双架构 × 三代策略完整 `analyze → apply_patch → re-analyze → 幂等二次 patch`；Canary 与 `allowedTiers` 字节级零改动断言；PE `CheckSum` 算法与回写精确校验；Fat Mach-O 双切片同时解锁；全部 Fail-Closed 边界反例 |
| `tests/test_platform_adapter.py` | Linux / macOS / Windows 模拟目录目标自动发现（含 macOS `/Applications/Antigravity.app` 默认纳入、`.orig` 永久拒绝、Homebrew wrapper 静态解析拒绝恶意脚本、Windows 大小写路径去重）；SHA-256 备份与防降级还原（`--force` 覆盖、损坏备份拦截）；macOS `codesign --verify` 失败自动回滚备份；Windows `PermissionError` 文件锁重试与无残留临时文件；Linux `systemd` unit 转义与非 Linux 友好引导 |
| `tests/test_proxy.py` | URL/IPv6/注入字符拦截与全链路凭据脱敏；`2.40+` 回环 Bypass 强锁定；`GODEBUG=http2client=0` 幂等增删；三平台系统代理文本解析（GNOME / KDE / WSL2 `reg.exe` / macOS `scutil` / Windows `ProxyServer`）；真实本地回环 HTTP / 407 认证 / HTTPS TLS-in-TLS / SOCKS5 / SOCKS5H / 混合端口优先级排序 / 直连兜底探测；四类 Shell `env` 导出与 `--unset`；`desktop --dry-run` 环境清洗校验；Linux 兼容 `install-desktop` / `install-wrapper` 托管标记保护 |
| `tests/test_cli_e2e.py` | 主入口 `hakimi-linux.py` 默认无参傻瓜式 `up`（含 `--dry-run`、无 GUI 服务器平滑降级、直连/回环代理闭环）；完整生命周期 `status (1) → patch --dry-run (0) → patch (0) → status (0) → doctor --json (0) → restore (0) → status (1)`；`linux/hakimi-linux.py` 与 `linux/agy-proxy.py` 兼容层子进程转发；全量 `compileall` 与 `bash -n` 语法校验 |

### 6.3 三平台 GitHub Actions CI (`.github/workflows/ci.yml`)

- 触发条件：`push (main)` 与 `pull_request`；
- 运行矩阵：`[ubuntu-latest, macos-latest, windows-latest]` × Python `["3.9", "3.11", "3.13"]`（共 9 个组合）；
- 执行步骤：`python -m compileall -q hakimi-linux.py core linux tests` → `python -m unittest discover -s tests -v` → Unix 下 `bash -n linux/hakimi-linux.sh linux/agy-proxy.sh`。

---

## 七、分阶段详细执行计划与验收门禁

为确保每一步均可独立验证、风险可控，按以下 **6 个阶段** 顺序实施：

| 阶段 | 核心产出文件 | 详细实施内容 | 验收命令与门禁标准 |
| :--- | :--- | :--- | :--- |
| **Phase 1：构建跨平台补丁核心与夹具测试** | `core/__init__.py`<br>`core/patcher.py`<br>`tests/__init__.py`<br>`tests/fixtures.py`<br>`tests/test_patcher.py` | 迁入 `region-unlock-core.py` 单源算法；实现 ELF64 / Mach-O 64 / Fat Mach-O / PE32+ 容器解析、跨容器统一 `resolve_go_text_base`、PE `CheckSum` 重算、Fat 双切片分析/写入与内存二次验证；编写全部合成夹具与单测 | `python3 -m unittest tests.test_patcher -v` 全绿（覆盖 3 格式 × 2 架构 × 3 代策略 + PE CheckSum + 全部 Fail-Closed 反例） |
| **Phase 2：构建跨平台安全运维适配层** | `core/platform_adapter.py`<br>`tests/test_platform_adapter.py` | 实现三平台探测（OS/Arch/WSL/GUI）、目标自动发现（含 macOS 默认纳入 `.app` 内层 `language_server` 与 `.orig` 守卫、Homebrew 静态解析、Windows `winreg` 与大小写去重）、进程探测与优雅停止、`atomic_write`（含 Windows 锁退避）、macOS `codesign` 重签与失败回滚、SHA-256 备份防降级还原、Linux `systemd` 兼容及测试 | `python3 -m unittest tests.test_platform_adapter -v` 全绿；确认零无守卫的 POSIX 专属调用 |
| **Phase 3：构建三平台独立代理与桌面直启引擎** | `core/proxy.py`<br>`tests/test_proxy.py` | 基于 `linux/agy-proxy.py` 重构并扩展：保留全部 Linux/WSL2 逻辑与 4 协议探针；新增 macOS `scutil --proxy`、Windows `winreg` 读取、直连/全局 TUN 探测、三平台桌面发现与脱离式直启、四类 Shell `env` 导出、Windows `subprocess.run` 透传退出码、锁定 `2.40+` 回环绕过；编写完整回环网络与解析单测 | `python3 -m unittest tests.test_proxy -v` 全绿（含真实回环 HTTP/HTTPS/SOCKS5/SOCKS5H 与零凭据泄露断言） |
| **Phase 4：统一 CLI 入口、傻瓜式默认启动与兼容包装** | `hakimi-linux.py`<br>`linux/hakimi-linux.py`<br>`linux/agy-proxy.py`<br>`linux/hakimi-linux.sh`<br>`linux/agy-proxy.sh`<br>`windows/hakimi.bat`<br>`windows/agy-proxy.bat`<br>`tests/test_cli_e2e.py` | 实现根目录 `hakimi-linux.py`（Windows UTF-8 控制台初始化、无参默认傻瓜式 `up`、`status`/`patch`/`restore`/`doctor`/`proxy`/`install-timer` 等全子命令）；改造 `linux/` 为薄转发兼容层；新增 `windows/*.bat`；编写端到端测试 | `python3 -m unittest discover -s tests -v` 全绿；`bash -n linux/*.sh` 通过；新旧路径与退出码契约 100% 达标 |
| **Phase 5：直接清理旧代码、编写详细中文文档与 CI** | 删除旧目录与文件<br>`LICENSE`<br>`NOTICE.md`<br>`README.md`<br>`PROXY_GUIDE.md`<br>`AGENTS.md`<br>`.github/workflows/ci.yml` | 直接删除 `build-hakimi.sh`、`set-hakimi-icon.sh`、`src/`、`payload/`、`scripts/`、`unlock/`、`package.json`、`test/`（不打留档 tag）；落盘 MIT `LICENSE` 与 `NOTICE.md`；撰写详尽中文 `README.md` 与 `PROXY_GUIDE.md`、精简 `AGENTS.md`（`< 8KB`）及三平台 CI | `python3 -m compileall -q hakimi-linux.py core linux tests` + 全量 `unittest` 全绿；文档零断链；`AGENTS.md` 体积 `< 8KB` |
| **Phase 6：全量终验与临时文档清理** | 清理 `todo.md` 与 `CROSS_PLATFORM_EXECUTION_PLAN.md` | 运行全量单测、本地真机只读 `status` / `doctor` / `up --dry-run` 烟雾验证，核查 `git status` 干净清晰无多余残留，清理临时计划文档 | 全部测试 100% 通过，仓库目录整洁即用 |
