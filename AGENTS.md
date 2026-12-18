# AGENTS.md — Antigravity 跨平台地区解锁与独立代理

## 仓库是什么

`antigravity-unlock-region` 是一个**纯 Python 3.9+ 标准库**（零 pip、零 Node.js 运行时依赖）的工具：对 Antigravity / agy 的 Go 二进制做地区解锁，并为其注入免 TUN 应用级代理。支持 Linux（含 WSL2）、macOS、Windows，x86-64 与 arm64。

## 目录结构

```
hakimi-linux.py        # 三平台统一 CLI 主入口（无参默认傻瓜式 up）
core/
  patcher.py           # ELF64/Mach-O/Fat/PE32+ 容器解析 + Go .gopclntab 三代解锁核心 + PE CheckSum
  platform_adapter.py  # 平台探测、目标发现、进程/文件锁、codesign、SHA-256 备份还原、Linux systemd
  proxy.py             # 三平台系统代理采集、4 协议端到端探针、H1.1、桌面直启、env 导出
linux/                 # 原 Linux 路径向后兼容薄转发（委托根入口）
windows/               # hakimi.bat（无参默认 up）/ agy-proxy.bat 便捷入口
tests/                 # 纯 unittest 测试（fixtures.py 为字节级合成二进制工厂）
.github/workflows/ci.yml
```

## 安全红线（不可妥协）

1. **零提示词篡改**：绝不修改 System Prompt、子代理提示词、工具声明或会话内容。
2. **零外发请求拦截**：绝不注入 fetch/WebSocket/XHR 等应用层中间人钩子。
3. **Fail-Closed 补丁**：歧义（ambiguous）、allowedTiers 异常（corrupted_allowed_tiers）、锚点缺失、PE32 等不支持容器、内存重验失败 → 一律拒绝落盘。
4. **凭据零明文泄露**：代理 URL 的用户名/密码在终端、JSON 报告、Chromium 参数中全链路脱敏（`mask_proxy_url`）；配置落盘 POSIX 0600。
5. **备份只读守卫**：`.orig` 备份归档只读，禁止修补/覆写；`/Applications/Antigravity.app.orig` 永不触碰。

## 关键设计决策

- `core/patcher.py` 是**纯字节计算**：零文件系统、零子进程、零平台耦合；任意 OS 上可分析/修补三平台镜像。
- 所有分支偏移由 Go `.gopclntab` 自适应定位，**不写死偏移**。
- 三代策略：历史后向循环 → 1.5.28+ selected-tier 门控 → eligibility-stub 入口短路兜底。
- macOS 只修补 `.app` **内层** `language_server`，不改外层结构；强制备份 → 新 inode → 保留 Identifier 重签 → verify → 失败回滚。
- 代理回环 `localhost,127.0.0.1,::1` 永不被 bypass 移除（防御 2.40+ 白屏）。
- Windows 环境块按大写键去重；`proxy agy` 用 `subprocess.run` 透传退出码（不用 execvpe）。

## 开发与测试命令

```bash
# 全量测试（零依赖、离线可跑）
python3 -m unittest discover -s tests -v

# 单模块
python3 -m unittest tests.test_patcher -v
python3 -m unittest tests.test_platform_adapter -v
python3 -m unittest tests.test_proxy -v
python3 -m unittest tests.test_cli_e2e -v

# 语法校验
python3 -m compileall -q hakimi-linux.py core linux tests
bash -n linux/hakimi-linux.sh linux/agy-proxy.sh
```

## 测试原则

- **测真实实现，极少 mock**：补丁用字节级合成 ELF64/Mach-O/Fat/PE64 镜像；代理在 127.0.0.1 起真实 HTTP CONNECT / TLS-in-TLS / SOCKS5 / SOCKS5H 服务器与自签 HTTPS 目标；CLI 用真实子进程校验退出码与 JSON 契约。
- 夹具工厂在 `tests/fixtures.py`，逐字节移植自已验证的 Node 夹具；改夹具先改工厂。
- 任何新容器格式/新策略都必须同时补正向用例与 Fail-Closed 反例。

## 提交前自检

- [ ] 全量 unittest 通过
- [ ] compileall 通过（三平台）
- [ ] 无未守卫的 POSIX 专属调用（os.getuid/os.chown/os.kill 等需 hasattr/平台分支包裹）
- [ ] 新增公共 API 有中文 docstring 与测试
- [ ] 文档（README/PROXY_GUIDE）与实现同步
- [ ] 凭据脱敏断言覆盖新输出路径
