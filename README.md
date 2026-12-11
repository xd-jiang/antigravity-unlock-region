# antigravity-hakimi (`哈基米.app`)

> 面向 **macOS Apple Silicon (ARM64)**，直接从官方更新源拉取并验签最新版 Antigravity（无需预先安装原版，也可离线基于本地只读 `/Applications/Antigravity.app`）构建独立增强版桌面客户端 **`/Applications/哈基米.app`**。与官方客户端共享 Google 登录态、历史对话与设置，同时严格保持官方 `/Applications/Antigravity.app`（及 `.orig`）只读不改。

---

## 核心特性

1. **账号地区 / Free-tier 自适应解锁与版本同步检测**
   - [`meter-region-unlock.js`](payload/dist/meter-region-unlock.js) 动态解析 `language_server` Mach-O Go `.gopclntab` 符号表，优先在 `authclient.ValidateAndOnboardAccount` / `authclient.checkFreeTierEligibility` 中自适应匹配 `"free-tier"` 限制循环或 `1.5.28+` `selected-tier` 门控分支并写入无条件跳转（不依赖写死 SHA-256 或固定偏移）。当重构版式导致循环/门控均无法安全匹配时，进一步回落到**抽离函数入口短路**策略：在 `authclient.checkFreeTierEligibility` 入口写入 `return nil`（`x86-64`：`31 c0 31 db c3`；`arm64`：`mov x0, xzr; mov x1, xzr; ret`），且仅在函数体内确含 `free-tier` 字面量锚点且未触发多命中/`allowedTiers` 异常校验时生效，否则继续 fail-closed。
   - **`agy` CLI 地区解锁（macOS ARM64 & Linux `x86-64` / `arm64`）**：[`meter-cli-unlock.js`](payload/dist/meter-cli-unlock.js) 与独立 Python 版 [`unlock/agy-cli/agy-patch.py`](unlock/agy-cli/agy-patch.py) 支持在 macOS 和 Linux（兼容 ELF64 PIE `.rela.dyn`）上对本机 `agy` CLI 二进制执行自适应地区解锁（循环/门控分支优先，无法匹配时回落到入口短路补丁）。
   - **Google Antigravity VSCode 扩展地区解锁**：[`scripts/vscode-unlock.js`](scripts/vscode-unlock.js) 独立适配扩展实际启动的 `~/.gemini/bin/agy --hub` 后端，支持 macOS ARM64 与 Linux `x86-64` / `arm64`，提供 `npm run unlock:vscode`，不接入桌面端构建链路。
   - **语义化版本同步检测**：比对只读官方 `/Applications/Antigravity.app` 与 `/Applications/哈基米.app` 的 `CFBundleShortVersionString`，仅当官方版本**高于**哈基米版本时弹出同步提示；当哈基米通过内置升级超前于本地只读官方版时自动放行。

2. **双源静默自动升级与一键原子冷替换**
   - **官方反重力 + 哈基米本体双源追新**：直接读取 `app-update.yml` 拉取官方最新 `latest-arm64-mac.yml`（兼容仅含 `version` 的极简清单，仅哈基米升级需要底包时自动去 `x-app-version` 重拉完整清单）与 `Antigravity.zip`（校验 `SHA-512` 与 Google LLC Developer ID 代码签名）；同时通过公开 `github.com` Web 端点（`commits/main.atom` + Git Smart HTTP `info/refs` 兜底与轻量 `compare/*.patch` 祖先探测，零 `api.github.com` 调用，避免共享出口 IP 限流）追踪 `cli117/antigravity-hakimi` 的 `main` 提交，基于包内 `hakimi-build-meta.json` 仅在 `ahead` 时触发，避免误降级本地开发版。后台通过 Electron 内置 Node（`ELECTRON_RUN_AS_NODE=1`）完成构建，不依赖本地仓库路径、`git` 或系统 `node`。
   - **仅验证成功才提示**：检测到上游更新后在独立沙盒静默执行全套构建与校验（`region-unlock` + `pack-hakimi-asar` + `ElectronAsarIntegrity` SHA-256 + 自定义图标沿用 + `codesign --verify --strict`）。**只有全部通过**，顶栏才会亮起「重启更新」提示；点击后由零外部依赖的脱离式冷替换进程 [`hakimi-upgrade-helper.js`](payload/dist/hakimi-upgrade-helper.js) 完成零存活退出屏障、`SingletonLock` 清理、同盘 APFS 原子替换（失败通过 `.prev` 自动回滚）与干净环境重启。
   - **失败静默隔离与原生更新器接管**：若官方新版本导致补丁不兼容，顶栏保持安静且不影响当前版本，仅在「设置」面板更新卡片记录具体失败阶段诊断，并跳过该不兼容版本直到哈基米 `main` 有新提交再重试（期间若 `main` 领先仍可回退执行仅哈基米升级）。同时在模块边界包装接管原生 `dist/updater.js`，禁用必然验签失败的 Squirrel.Mac，消除原版更新按钮闪现消失问题。
   - **严格磁盘防囤积**：官方干净 `Antigravity.zip` 仅维护单槽位缓存（对应当前已安装版本，并避免与 `~/Library/Caches/com.google.antigravity/` 重复留存），哈基米源码 tarball 与失败沙盒用完即删，`.prev` 替换成功后立刻清理，启动时自动执行 Orphan GC 清扫异常中断残留。仅限 macOS 本机窗口，Remote SSH 窗口自动隐藏。

3. **macOS 钥匙串多账号冷切换**
   - 入口位于左下角模型额度卡片标题栏人像图标（停留在未登录页且已有备份账号时，左下角自动浮现快捷切回胶囊；「配置」页同步提供管理卡片），支持保存/更新账号快照、自动同步活动账号最新订阅档位（含 `Google AI Ultra 5x` / `20x` 区分）、行内编辑备注名、添加新账号（不吊销原号 Refresh Token）与两步删除 Vault 备份。
   - **外部接力全冷停换盘**：切换时由零外部依赖的脱离式子进程 [`meter-account-cold-helper.js`](payload/dist/meter-account-cold-helper.js) 等待 `哈基米.app`、`language_server` 与 sidecars 全部归零并清理残留 `SingletonLock`，再执行原子换盘与干净环境变量重启（`open -n`），避免运行中热切导致的内存旧状态残留。
   - **防串号、防误覆盖与零明文落盘**：凭据严格存放于 macOS 系统钥匙串（活动槽位 `("gemini", "antigravity")` ↔ Vault `antigravity-hakimi-accounts`），写入走 `/usr/bin/security -i` stdin 管道，状态刷新仅用不带 `-w` 的元数据探测；写入与匹配以钥匙串凭据内嵌身份为准，检测到当前会话与钥匙串凭据不一致时主动告警并阻止误覆盖他人 Vault 或档位。切换时拦截运行中的 `agy` CLI，清理 `credential-user-scope`、降级 Token 文件与缓存 Mendel 开关，并按账号还原 `agy.onboarding.lastLoginUsername` / `lastLoginIsGcpTos` 以免重复弹出引导确认窗，同时保留 `installation_id` 与共享历史对话。
   - **Remote SSH 远端只读选号冷切**：在 Remote SSH 窗口中支持直接选用本机 macOS 钥匙串 Vault 内已保存的账号（隐藏并拦截保存/新增/改名/删除等本地 Vault 变更操作；远端未登录时同样在左下角浮现快捷切入胶囊）。确认后通过一次性内存凭据经 SSH stdin 在停服后以 `0600` 原子写入远端 `~/.gemini/jetski-standalone-oauth-token`、清理远端 `credential-user-scope` / `antigravity-keyring-unavailable`、同步本机 `app_storage.ssh-<hostId>.json` 引导状态并自动重启远端 `language_server` 原地重连（远端运行 `agy` CLI 时自动拦截不中断旧服务，本机桌面端登录态不受影响）。

4. **左下角模型额度卡片、模型显示管理、Effort 速切与自定义快捷键**
   - 独立停靠于左侧栏底部「设置」上方（侧栏收起或手动最小化时自动缩为双/单同心圆环状态点），实时展示当前模型本周额度与可折叠的 5 小时额度，支持一键切换「已用 / 剩余」口径并在每轮对话结束后自动刷新（10 分钟冷却防抖）。
   - 卡片内置当前模型 **Effort 思考档位**速切步进按钮，并配备二级快捷键浮层，支持录制全局组合键以直达指定模型/档位、上下切换模型或调整 Effort。
   - **原生模型列表显示 / 隐藏**：在原生模型下拉框标题栏注入齿轮按钮进入 `Show / Hide` 编辑态，可按模型开关隐藏不常用项（当前激活模型锁定不可隐藏，支持 `Show all` 一键恢复并自动折叠空分组与重复分隔线）；隐藏名单全局跨重启持久化，同步从 `modelNext` / `modelPrev` 快捷键循环中过滤，已绑定的直达模型预设仍保留可用。
   - **拼车本机周期占比（默认关闭）**：在「配置」页折叠卡片「🚗 拼车本机占比」按需开启（实时生效，无需重启）。开启后按账号与配额池自动追踪主周期（`weekly` 等非 `5h` 窗口），在自然到期、官方 `resetTime` 跳变（>10 分钟）或突发回满（残量回弹 ≥10%）时自动清零重计；自动归因本机活跃期间的额度降幅并排除其他设备消耗，支持直填占比校准或单人一键校准、可配置预警阈值（默认 50%）与极简百分比一键复制，并在左下角额度卡片展示原生扁平占比行、在 Token 面板顶部展示账号总用量与本机占比叠加进度条。仅限本机窗口，Remote SSH 窗口自动隐藏。

5. **实时上下文监控、缓存命中率告警与纯 Token 历史看板**
   - 顶栏悬浮胶囊（Context Meter）实时展示当前会话上下文 Token 占用进度、输入/输出速率（`tok/s`）、上下文缓存命中率，以及 8 类失败原因自动分类诊断。
   - 顶栏内置纯图标 `/compact` 快捷压缩按钮；缓存命中率智能区分新会话首轮冷启动与多轮缓存失效（琥珀色/红色告警与悬停构成气泡），并在会话详情提供四维缓存速览卡片。
   - 历史看板统计桌面端、CLI 与已同步的 Remote SSH 远端主机纯 Token 消耗（输入 / 输出 / 缓存读取），提供按需惰性渲染的日/周/月/年/累计热力图、来源筛选（全部 / 桌面端 / CLI / SSH）、按模型与档位分组的输出速率中位数对比，以及订阅套餐（按 `userTier.id` 区分 `Google AI Ultra 5x` 与 `20x`）与 Prompt / Flow 额度池详情；支持归档元数据缓存（60s TTL）、远端只读按天聚合缓存（`~/.gemini/antigravity/remote_token_usage_v1.json`，不污染本机 `brain/` 与拼车本机周期占比）与隐藏标签页自动暂停空闲轮询。

6. **Shell 代码块一键运行、文件路径右键定位与打开、简体中文界面与 Markdown 单波浪线修复**
   - **Shell 代码块一键 `▶ 运行`**：自动识别聊天区 `bash` / `sh` / `zsh` / `shell` / `console` / `terminal` 代码块（适配宿主 `div.code-block` 卡片与 `<pre>`，优先从 React Fiber 读取完整原始 `codeSnippet`，排除非 Shell 代码块、终端卡片与编辑器），在代码块头部操作栏挂载 **`▶ 运行`** 按钮。**单击直接执行（零二次确认）**，自动按当前会话 `cascadeId` 对齐项目工作区根目录作为 `cwd`（兼顾相对与绝对路径并保留登录 Shell `PATH`），在代码块下方展开可折叠流式输出抽屉（实时 stdout/stderr、生效目录、耗时、退出码、停止/重跑/复制输出）；检测到会重启宿主 `哈基米.app` 的命令或 **`Shift + 点击` / 右键菜单** 时自动在独立系统 Terminal 窗口执行。仅限本机桌面窗口生效，Remote SSH 窗口自动隐藏并拦截。
   - **文件路径右键定位与打开（Finder / 「打开方式 >」）**：右键点击聊天区的本地 `file://` 链接、文件芯片或行内路径（支持 `~/...` 和工作区相对路径，可带行列号，如 `package.json:12:3`、`文档/示例.js#L4C2`，严格排除网页链接、代码块、图片与编辑器）即可弹出原生风格菜单，支持 **在 Finder 中显示**（文件已删除时自动回退打开父目录）、**打开方式 ▸**（自动探测本机 VS Code / Cursor / Windsurf / Trae / Zed / Sublime Text / Xcode / JetBrains IDE 及 iTerm / Ghostty / Warp / Terminal，编辑器支持行号列号跳转，系统默认打开自动拦截 `.command`/`.app`/`.pkg` 等可执行/安装包防误触）、**复制路径**与**复制文件**。仅限本机桌面窗口，Remote SSH 窗口自动禁用并拦截 IPC。
   - **全量简体中文界面**：通过 `app.asar` 预加载注入全量简体中文词库（`zh-CN.json`）与 DOM 翻译引擎（`i18n-runtime.js`），严格限定于本地 Electron DOM 界面渲染，不触碰聊天正文、代码块或外发请求，支持在面板中随时切回英文界面。
   - **Markdown `remark-gfm` 单波浪线修复**：在 `dist/preload.js` 注入本地回环主框架作用域的预加载钩子，将 `remark-gfm` 默认配置设为 `singleTilde: false`，防止数值范围或路径中的单 `~` 被误渲染为删除线，同时保留标准 `~~删除线~~`。

7. **Remote SSH 远端无缝适配（Linux `x86-64` / `arm64` & macOS `Darwin`）**
   - [`meter-ssh.js`](payload/dist/meter-ssh.js) 注入 `dist/remote/bootstrapScript.js` 与 `dist/remote/remoteManager.js`：
     - 连接 **Linux 主机** 时，自动对远端 `~/.antigravity-hub-server/bin/<ver>-<arch>/language_server`（64 位 ELF `x86-64` / `arm64`，兼容 PIE `.rela.dyn`）执行自适应地区解锁并接管重启未修补服务（日志写远端 `hakimi-patch.log`，异常自动 fail-open，不污染引导 stdout）。
     - 连接 **macOS（另一台 MacBook）** 时，自动放行 `Darwin (arm64 / x86-64)` 目标主机并适配 BSD 工具链：**优先无缝附着远端 Mac 上正在运行的桌面版 `哈基米.app`**（扫描 `~/.gemini/antigravity/daemon/hub_*.json`，经 BSD `ps` 与 `--noproxy '*'` `/healthz` 双重校验，自动补齐 `lspPort: 0` 与 `ui-bootstrap` 特性，并禁止远端误杀/强切桌面进程），未启动桌面版时自动兜底复用 `/Applications/哈基米.app/Contents/Resources/bin/language_server` 后台拉起。
   - SSH 窗口内同样生效简体中文界面、顶部 Context Meter 监控条与只读本机 Vault 的远端账号冷切换（自动重启远端服务并原地重连），复用窗口独立 Electron `session` 走内置 SSH SOCKS5 通道直连远端语言服务，并与本机自定义代理（`hakimi-network.js`）及本机窗口严格隔离。

8. **应用内实时预览换图标与一键健康诊断**
   - **应用内直接更换/还原图标**（「配置」页「应用图标（哈基米）」卡片）：支持点击选图或从 Finder 直接拖入本地图片（`PNG` / `JPG` / `WebP` / `HEIC` / `ICNS` 等），实时渲染 **当前 → 新图标** 预览并支持在线切换「自动添加 macOS 圆角留白遮罩 / 原图直出」；点击应用后先在隔离沙盒（APFS CoW 克隆）完成图标替换、ASAR 摘要更新与 `codesign --verify --strict` 校验，全部通过后再经脱离式冷替换进程原子替换并重启；支持一键恢复官方默认图标（依次只读提取本地官方包 / 单槽底包缓存 / 自动留存的默认图标快照），后续覆盖构建与自动升级会自动沿用自定义图标。Remote SSH 窗口自动隐藏并拦截。
   - 命令行仍支持 `build-hakimi.sh --icon` / `--raw-icon` / `--default-icon` 与 `set-hakimi-icon.sh` 原位秒级换图。
   - `npm run doctor`（[`scripts/doctor.js`](scripts/doctor.js)）一键只读核查官方纯净隔离、语义化版本同步、`ElectronAsarIntegrity` 摘要、`codesign --verify --strict`、原生更新器接管状态、地区解锁状态、运行进程与 `agy` CLI 状态。

---

## 安全与隔离设计

- **只读官方守卫 (`assertNotOfficialAntigravityApp`)**：构建、签名、图标替换与冷切换重启全链路强制校验目标路径绝非 `/Applications/Antigravity.app`、`/Applications/Antigravity.app.orig` 或其符号链接。
- **Bundle 身份保留**：`/Applications/哈基米.app` 保留内部 `CFBundleIdentifier` (`com.google.antigravity`) 与可执行文件名 `Antigravity`，与官方客户端共享登录态与本地会话目录。
- **持久化本机代码签名（保留 TCC 系统权限）**：首次执行 `build-hakimi.sh` 会自动通过系统 `/usr/bin/openssl` 在用户登录钥匙串生成每机唯一的 10 年期自签代码签名证书 `Hakimi Local Codesign`（仅需一次 Touch ID / 密码批准 `codeSign` 信任，无需 `sudo`，仓库不包含任何私钥）；后续重构建、应用内自动升级与换图标均自动沿用同一证书，使「完全磁盘访问权限」等 macOS 系统隐私授权持久保留（无界面环境或取消授权时自动回退 ad-hoc）。
- **零提示词与零外发请求篡改**：不修改任何系统提示词、工具声明或会话消息正文，预加载脚本与渲染层不包含任何 `fetch` / `WebSocket` / `XMLHttpRequest` 外发请求拦截钩子。

---

## 快速使用

### 1. 构建并安装 `/Applications/哈基米.app`

```bash
# 一键安装或升级（默认拉取/复用官方最新签名版 + 覆盖安装 + 解锁本机 agy CLI + 自动打开/重启）
bash ./build-hakimi.sh

# 指定一张本地图片作为应用图标（支持 PNG/JPG/WebP/HEIC/ICNS）
bash ./build-hakimi.sh --icon ~/Pictures/hakimi.jpg

# 纯离线使用本机 /Applications/Antigravity.app 构建（不联网）
bash ./build-hakimi.sh --local

# 单独解锁本机 agy CLI 或运行只读健康诊断
npm run unlock:cli
npm run doctor
```

### 2. 在 Linux 一键解锁（`agy` CLI、hub、桌面版 Antigravity 与 VSCode 扩展）

Linux 环境无需 macOS `codesign`，直接运行根目录脚本即可完成一键扫描与备份解锁（`agy` CLI、~/.antigravity-hub-server 下的 `language_server`、桌面版 Antigravity 内置 `language_server` 以及若存在的 VSCode `~/.gemini/bin/agy`）：

```bash
# 方式一（推荐，一键傻瓜安装：自动扫描并备份解锁本机全部 Linux 目标）
bash ./build-hakimi.sh

# 若桌面版解压在自定义目录且尚未启动过，可用 --from 指定路径；只读预检可加 --stage-only：
bash ./build-hakimi.sh --from /path/to/Antigravity-x64
bash ./build-hakimi.sh --stage-only

# 方式二（仅 CLI / Node.js CLI 命令）：
bash ./build-hakimi.sh --cli-only
npm run unlock:cli
# 仅检测状态或显式指定二进制路径：
node scripts/cli-unlock.js --analyze
node scripts/cli-unlock.js --apply --binary ~/.local/bin/agy

# 方式三（无 Node.js 环境，纯 Python 3）：
python3 unlock/agy-cli/agy-patch.py --in-place

# 方式四（纯 Python 3 精细控制：status / patch / restore / systemd 定时重打）：
python3 linux/hakimi-linux.py status     # 只读检查
python3 linux/hakimi-linux.py patch      # 备份并解锁全部目标
python3 linux/hakimi-linux.py restore    # 从备份还原
python3 linux/hakimi-linux.py install-timer   # 更新后自动重打（systemd 用户定时器）
```

> 无需重启电脑；若桌面版 Antigravity 或 `agy` 正在运行，退出并重新打开即可加载补丁。`linux/hakimi-linux.py` 的详细说明（目标发现规则、备份清单、定时器、运行中进程处理）见 [`linux/README.md`](linux/README.md)。

macOS 上通过 Homebrew 安装的 `agy` 若指向 `.homebrew-command-wrappers/agy` 启动脚本，Node.js 与 Python 工具会静态解析该 cask 的标准包装格式，定位同版本目录内的真实 `antigravity` 二进制再检测/修补；自动检测与 `--binary` 均支持，包装脚本和入口软链接保持不变，官方 `.app` 路径保护同样适用。

### 3. 单独解锁 Google Antigravity VSCode 扩展（macOS / Linux）

VSCode 扩展默认下载并启动 `~/.gemini/bin/agy --hub --app_data_dir=antigravity`，与本机其他 `agy` CLI 路径相互独立。本入口独立处理该扩展后端，支持 macOS ARM64 Mach-O 与 Linux `x86-64` / `arm64` ELF64（macOS 端不接入 `哈基米.app` 构建链路，Linux 下 `bash ./build-hakimi.sh` 检测到 `~/.gemini/bin/agy` 时会自动顺带处理，也不会在显式路径失败时回退修改其他 `agy`）。

```bash
# 只读检查扩展后端状态
npm run unlock:vscode -- --analyze

# 备份并解锁默认的 ~/.gemini/bin/agy
npm run unlock:vscode

# 显式指定二进制（支持绝对/相对路径、~/、空格与符号链接）
npm run unlock:vscode -- --analyze --binary '~/custom path/agy'
npm run unlock:vscode -- --binary '~/custom path/agy'
```

完成后重载 VSCode 窗口或重启 Antigravity Agent Server。扩展更新替换 `agy` 后需重新运行 `npm run unlock:vscode`。Remote-SSH 场景需在远端 Linux 检出仓库后执行；Windows 暂不支持。自定义目标所在目录必须可写，且目标必须是受支持的 Mach-O / ELF64 可执行文件（不执行普通 Shell wrapper）。

### 4. 为已构建的 `哈基米.app` 快速换图标

`set-hakimi-icon.sh` 原位替换 `.icns` 与 `app.asar/icon.png` 并刷新完整性与签名（约 1~2 秒，不重新复制 `language_server`）：

```bash
# 替换图标（应用正在运行时可加 --restart 自动重启）
bash ./set-hakimi-icon.sh ~/Pictures/new-icon.png --restart

# 自定义图标不加圆角遮罩
bash ./set-hakimi-icon.sh --icon ~/Pictures/logo.png --raw-icon

# 还原为官方默认图标（从官方 app 只读提取）
bash ./set-hakimi-icon.sh --restore --restart
```

### 5. 构建参数说明

直接运行 `./build-hakimi.sh` 即可一步完成：**拉取/复用官方最新签名版**（断网时自动回退本机官方源）→ **覆盖安装** → **联动解锁本机 `agy` CLI** → **自动重启或首次打开 `哈基米.app`**（Linux 上则自动一键备份并解锁 `agy` CLI、`hub` 与桌面版 `language_server` 及存在的 VSCode `~/.gemini/bin/agy`）。

```text
./build-hakimi.sh [选项]
  --stage-only                    仅试运行校验（macOS 在 /tmp 试构建并验签；Linux 走 --dry-run 只读分析）
  --local                         强制纯离线使用本机只读官方源 (macOS: 优先 /Applications/Antigravity.app.orig，其次 /Applications/Antigravity.app)
  --from <path>                   macOS: 指定只读官方 Antigravity.app 本地源路径；Linux: 指定桌面版 Antigravity 目录或 language_server
  --fetch-latest                  强制从官方更新源拉取/复用最新 Antigravity（默认已开启；显式指定时断网不回退本机旧版）
  --app <path>                    指定输出 .app 路径 (默认: /Applications/哈基米.app；严禁指向官方 Antigravity.app)
  -i, --icon <path>               指定本地图片作为应用图标 (不传时若旧副本已有自定义图标会自动保留)
  --raw-icon                      配合 --icon 使用，不自动添加 macOS 圆角矩形留白遮罩
  --default-icon                  覆盖旧副本时强制恢复为默认官方图标
  --no-restart, --no-open         构建完成后不自动退出/重启或自动打开目标应用
  --no-cli                        跳过本机 agy CLI（及 Linux VSCode ~/.gemini/bin/agy）地区解锁联动
  --no-overwrite                  若输出 .app 路径已存在则报错退出而不覆盖
  --cli-only                      仅对本机 agy CLI 执行地区解锁，跳过桌面端构建/扫描（支持 Linux 与 macOS）
  --cli-bin <path>                指定 agy 二进制路径并严格校验解锁
  --client-lang <zh-CN|en>        初始化桌面端界面语言 (首次默认为 zh-CN)
  --sign-identity <id>            可选：指定 macOS 代码签名证书名称或 40 位 SHA-1 哈希（也可通过 HAKIMI_CODESIGN_IDENTITY 设置）
  --adhoc                         可选：强制使用临时 ad-hoc 签名 (--sign -)，跳过本机持久化代码签名证书自动配置
  --force, -r, --restart, --patch-cli
                                  向下兼容参数（现均已默认开启；显式传 --patch-cli 时 CLI 解锁失败会返回非 0）
```

---

## 开发与测试

```bash
# 编译渲染层 src/renderer/* -> payload/dist/meter-renderer.js
npm run build:renderer

# 自动编译渲染层并运行全部自动化单测
npm test

# 只读健康诊断（支持 --json / --allow-missing）
npm run doctor

# 安全沙盒构建验证（仅在 /tmp 目录构建与验签，不动 /Applications 与用户目录；离线可加 --local）
bash ./build-hakimi.sh --stage-only
bash ./build-hakimi.sh --stage-only --local
```

## 目录结构

- `build-hakimi.sh`：一键安装脚本（macOS 自动拉取/验签官方最新、自定义图标、地区解锁、ASAR 重打包、`codesign` 持久化签名、覆盖安装重启及 CLI 解锁；Linux 自动扫描并备份解锁 `agy` CLI、`hub`、桌面版 `language_server` 与存在的 VSCode `~/.gemini/bin/agy`）
- `set-hakimi-icon.sh`：针对已构建 `哈基米.app` 原位秒级替换/还原图标的轻量脚本
- `scripts/`：
  - `build-renderer.js`：将 `src/renderer/*` 编译拼装为 `payload/dist/meter-renderer.js`
  - `pack-hakimi-asar.js` / `replace-asar-icon.js`：调用自包含打包器重打包官方 `app.asar`、注入主进程/预加载（含 Markdown `singleTilde: false` 修复）/Remote SSH/`dist/updater.js` 钩子、替换内置 `icon.png` 并计算头摘要 SHA-256
  - `build-macos-icon.js`：本地图片转 `.icns` 与 `512x512` Dock PNG
  - `region-unlock.js` / `cli-unlock.js` / `doctor.js`：地区解锁 CLI、`agy` CLI 解锁 CLI、只读健康诊断工具
  - `lib/target-app-lifecycle.sh`：目标 `.app` 进程探测与零存活退出屏障公共库
- `payload/dist/`：
  - `asar-engine.js` / `hakimi-asar-packer.js` / `modular-installer.js` / `modules-config.js` / `binary-utils.js`：ASAR 读写与自包含打包、官方路径守卫、钩子注入（含 Markdown `singleTilde` 修复）、状态持久化（含语义化版本同步与 `markdownFixReady` 校验）与 Mach-O/ELF Go 符号解析公共工具
  - `hakimi-builder.js` / `hakimi-codesign.js` / `hakimi-updater.js` / `hakimi-upgrade-helper.js` / `hakimi-icon-manager.js`：官方源极简/完整清单拉取与 Google 验签、基于公开 GitHub Web 端点（`commits/main.atom` / `info/refs` / `compare/*.patch`，零 `api.github.com`）的 `main` 提交对比与沙盒试构建、持久化本机代码签名证书自动创建与身份继承、双源静默升级状态机与 `dist/updater.js` 接管桥接、应用内图标实时预览与沙盒替换/还原、零依赖脱离式 APFS 原子冷替换与 Orphan GC
  - `meter-region-unlock.js` / `meter-cli-unlock.js` / `meter-ssh.js` / `meter-enhance.js`：桌面端与 `agy` CLI 地区解锁、Remote SSH 远端 ELF64 自动解锁、一次性远端账号冷切重启编排与会话通道、后台语言服务检测与重启
  - `meter-account-cold-helper.js` / `meter-account-switcher.js`：macOS 钥匙串多账号冷切换独立工作进程与编排引擎（含钥匙串身份防错配、活动账号档位同步与 Remote SSH 只读 Vault 选号同步）
  - `meter-main.js` / `meter-shell-runner.js` / `meter-file-actions.js` / `local-api.js` / `meter-collector.js` / `meter-core.js` / `meter-storage.js` / `meter-quota-cycle.js`：主进程 IPC（含本机 Shell 代码块流式执行/工作区 `cwd` 解析、本地文件路径定位/打开方式与复制、拼车周期占比路由）、本地 API、Token 历史与额度采集、主周期重置追踪与本机占比归因、Ultra `5x`/`20x` 套餐识别及纯 Token 统计分析
  - `i18n/i18n-runtime.js` & `i18n/zh-CN.json`：桌面端简体中文 DOM 翻译运行时与词库
- `src/renderer/`：Context Meter 悬浮胶囊、Shell 代码块一键 `▶ 运行` 按钮与内嵌流式输出抽屉（`code-block-runner.js`）、文件路径右键定位与「打开方式 ▸」菜单（`file-context-menu.js`）、原生模型列表显示/隐藏管理（`model-visibility.js`）、拼车本机周期占比与预警卡片（`quota-cycle.js`）、顶栏升级提示与设置面板、左下角模型额度与 Effort 速切卡片、自定义快捷键浮层、多账号冷切换浮层、速率对比与纯 Token 热力图源码
- `unlock/agy-cli/agy-patch.py`：独立 Python 版 `agy` CLI 自适应地区解锁工具
- `linux/`：Linux 专用轻量补丁工具（`hakimi-linux.py` / `hakimi-linux.sh` / `README.md`），自动覆盖 `agy` CLI、`~/.antigravity-hub-server/bin/*/language_server` 与桌面版 `language_server`，支持 `status` / `patch` / `restore` 与 systemd 用户定时器自动重打，严禁触碰 macOS 官方 `/Applications/Antigravity.app`
- `test/`：自动化单元测试套件（持久化代码签名、Shell 代码块一键运行、双源自动升级与原子冷替换、应用内图标替换与还原、冷切账号与防错配、ARM64/ELF64 地区解锁与 Linux 独立工具、ASAR 打包与符号守卫、模型额度/显示隐藏/拼车周期占比与快捷键、Remote SSH）

---

## 网络代理

在 Context Meter 的「配置」页打开「网络代理」，启用自定义代理并填写 HTTP 代理地址（例如 Clash 的 `http://127.0.0.1:7897`），点击「保存设置」，再选择「立即重启」或稍后自行重启。

配置保存在 macOS 用户目录的 `~/Library/Application Support/AntigravityContextMeter/modules.json`，应用启动时在官方主入口执行前读取，向后台进程注入 `HTTP_PROXY` / `HTTPS_PROXY` 及对应小写变量，并为本机 Electron session 设置同一代理。Dock/Finder 启动、账号冷切换和应用内更新重启都会重新加载配置。本地回环通信保持直连。

关闭自定义代理并重启后，恢复启动时继承的外部代理环境。首版支持无认证的 HTTP 代理入口；Remote SSH 窗口沿用独立 SSH 通道，隐藏此配置卡片。

## 致谢与上游项目

- **Context Meter / 看板与汉化基础**：本项目的前端监控面板、纯 Token 统计与桌面端简体中文化运行时基于 [`elviscjn-cjn/antigravity-context-viewer`](https://github.com/elviscjn-cjn/antigravity-context-viewer)（`v0.8.3`）演进，在此基础上构建了 macOS Apple Silicon 独立 `/Applications/哈基米.app` 打包体系、双源静默自动升级与原子冷替换、自适应账号地区与 `agy` CLI 解锁、Remote SSH 远端自动解锁、左下角模型额度/Effort/快捷键卡片、macOS 钥匙串多账号冷切换及自定义图标能力。
