# NOTICE — 致谢与版权声明

本项目 `antigravity-unlock-region` 是对以下上游开源项目与社区成果的演进、整合与重构。我们向这些项目的作者表达诚挚谢意：

## 上游项目

| 项目 | 贡献 | 授权 |
| :--- | :--- | :--- |
| [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi)（含 `哈基米.app`） | 提供了最初的多格式地区解锁算法、Electron 注入载荷、macOS 构建与 codesign 方案。本仓库 `core/patcher.py` 的 Go `.gopclntab` 三代自适应解锁核心即由其 `region-unlock-core.py` 演化而来 | 按其仓库 LICENSE |
| [WhiteBr1ck/agy-powertools](https://github.com/WhiteBr1ck/agy-powertools) | 提供了免 TUN 应用级代理直启架构（HTTP/HTTPS/SOCKS5 探测、Electron 环境清洗、`--proxy-server` 注入）。本仓库 `core/proxy.py` 的探测与直启逻辑吸收自其设计 | 按其仓库 LICENSE |
| antigravity-context-viewer | 提供了 Antigravity 会话与上下文的调试思路 | — |

## 演进说明

- 本仓库已将上述项目的单源算法与代理逻辑整合为**纯 Python 3.9+ 标准库**实现（`core/` 三大模块），零 `pip` / 零 `Node.js` 运行时依赖。
- 原 `哈基米.app`、Electron 渲染层与 Node.js 构建工具链已彻底移除，不做留档 tag。
- 本仓库输出的补丁与代理逻辑仅作用于**用户自行安装的 Antigravity 软件本身**，不修改任何 System Prompt、不拦截任何外发请求。

## 免责声明

本项目仅供学习与技术研究。使用本项目解锁地区限制可能违反 Antigravity 服务条款，请自行评估风险并遵守当地法律与平台规则。
