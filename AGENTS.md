# AGENTS.md — Antigravity 跨平台 CLI

## 维护入口与模块

- `unlock-region.py`：唯一 CLI 入口（`python unlock-region.py`）；处理参数、分发命令、输出结果。无参默认 `up`，不提供旧入口或转发别名。
- `core/patcher.py`：纯字节计算，负责容器解析和补丁；不访问文件系统、不启动子进程，不写死目标偏移。
- `core/platform_adapter.py`：平台与目标发现、进程/文件锁、备份与还原、macOS 重签、Linux systemd。
- `core/proxy.py`：代理发现与探测、环境导出和目标进程启动，生成 Linux 托管代理包装器和 `.desktop` 文件。
- `tests/`：`unittest` 测试；`tests/fixtures.py` 是合成二进制夹具工厂。CI 见 [.github/workflows/ci.yml](.github/workflows/ci.yml)，用户用法见 [README.md](README.md)。

维持 Python 3.9+ 标准库约束，不增加 pip 或 Node.js 运行时依赖。

## 安全红线（不可妥协）

1. **零提示词篡改**：不修改 System Prompt、子代理提示词、工具声明或会话内容。
2. **零外发请求拦截**：不注入 fetch、WebSocket、XHR 等应用层中间人钩子。
3. **Fail-Closed 补丁**：歧义、`allowedTiers` 异常、锚点缺失、PE32 等不支持的容器或内存重验失败，一律拒绝落盘。
4. **凭据脱敏**：代理 URL 在终端诊断、JSON 报告、Chromium 参数中用 `mask_proxy_url` 等现有机制脱敏；POSIX 配置文件权限为 `0600`。`proxy env` 的环境赋值不能当诊断日志输出。
5. **备份只读**：`.orig` 归档禁止修补或覆写；永不触碰 `/Applications/Antigravity.app.orig`。

## 平台约束

- macOS 只处理 `.app` 内层 `language_server`，不改外层结构；先备份，再写入新 inode、保留 Identifier 重签并验证，失败回滚。
- Windows 的代理环境键按大写去重；`proxy agy` 使用 `subprocess.run` 透传退出码。POSIX 专属调用必须有平台或能力守卫。
- 桌面代理绕过列表始终保留 `localhost,127.0.0.1,::1`。
- Linux 新生成的包装器、`.desktop` 与 systemd 单元引用当前 CLI 的绝对路径；不迁移旧产物，不改已有状态路径或托管标识。

## 验收

```text
python -m compileall -q unlock-region.py core tests
python -m unittest discover -s tests -v
```

- 开发时可单跑 `python -m unittest tests.test_cli_e2e -v` 等受影响模块。最终本地跑全量命令；三平台覆盖以实际 CI 结果为准。
- CLI 回归用真实子进程校验退出码、JSON 和入口；代理集成使用回环测试服务。不要用真实应用安装或用户配置充当夹具。
- 修改二进制夹具先改工厂；新容器或策略同时覆盖正向和 Fail-Closed 反例。变更新增公共接口时附中文 docstring 与测试，新输出路径覆盖凭据脱敏断言。
- 用户可见命令、平台约束或目录变化时同步 README 与此处相关约束。
