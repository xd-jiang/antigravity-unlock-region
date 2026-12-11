# Linux `agy` / Antigravity 免 TUN 代理傻瓜指南

不需要开全局 TUN，不需要装任何依赖（只要系统有 `python3`）。  
自动识别本机代理（Clash / Mihomo / v2ray 等），支持 **HTTP / HTTPS / SOCKS5**、**连通性测试**、**防 EOF 断连（强制 HTTP/1.1）** 与 **桌面双击直启**。

---

## 一、3 步搞定（照抄即可）

> 先确保你的代理软件（如 Clash / Mihomo / v2rayA）已打开。

### 第 1 步：自动检测并保存代理

```bash
python3 linux/agy-proxy.py detect --save
```

看到 `✓ 可用` 和 `已保存推荐代理` 就成功了。

### 第 2 步：按你的使用方式选一个（可全选）

- **用命令行 `agy`（装一次，以后直接敲 `agy` 自动走代理）：**

  ```bash
  python3 linux/agy-proxy.py install-wrapper
  ```

- **用 Linux 桌面版 Antigravity（生成桌面快捷方式，以后双击图标直启）：**

  ```bash
  python3 linux/agy-proxy.py install-desktop --desktop-shortcut
  ```

### 第 3 步：立刻生效

- 命令行：直接运行 `agy` 即可。
- 桌面端：如果当前已经开着 Antigravity，执行一次重启让代理生效：

  ```bash
  python3 linux/agy-proxy.py desktop --restart
  ```

---

## 二、日常常用命令速查

| 想做什么 | 直接复制这行命令 |
| :--- | :--- |
| 看当前代理配置和状态 | `python3 linux/agy-proxy.py status` |
| 自动找本机代理并保存 | `python3 linux/agy-proxy.py detect --save` |
| 测试代理通不通 | `python3 linux/agy-proxy.py test` |
| 测试指定代理地址 | `python3 linux/agy-proxy.py test http://127.0.0.1:7897` |
| 手动设置 HTTP 代理 | `python3 linux/agy-proxy.py config --proxy http://127.0.0.1:7897` |
| 手动设置 SOCKS5 代理 | `python3 linux/agy-proxy.py config --proxy socks5://127.0.0.1:10808` |
| 手动设置带密码的代理 | `python3 linux/agy-proxy.py config --proxy http://用户名:密码@127.0.0.1:7897` |
| 开关强制 HTTP/1.1（防 EOF） | 默认开启；关闭用 `config --no-force-http1`，重开用 `config --force-http1` |
| 桌面直启（不重启旧窗口） | `python3 linux/agy-proxy.py desktop` |
| 桌面重启并应用最新代理 | `python3 linux/agy-proxy.py desktop --restart` |
| 不装包装器，单次带代理跑 `agy` | `python3 linux/agy-proxy.py agy -- --version` |
| 只让当前终端窗口临时走代理 | `eval "$(python3 linux/agy-proxy.py env)"` |
| 取消当前终端窗口的代理 | `eval "$(python3 linux/agy-proxy.py env --unset)"` |
| 临时不走代理直连启动 | 在 `agy` 或 `desktop` 后加 `--no-proxy` |

---

## 三、怎么卸载还原

```bash
python3 linux/agy-proxy.py uninstall-wrapper   # 还原 ~/.local/bin/agy
python3 linux/agy-proxy.py uninstall-desktop   # 删除应用菜单与桌面快捷方式
python3 linux/agy-proxy.py config --clear      # 删除保存的代理配置
```

---

## 四、常见问题

1. **`detect` 提示未检测到可用代理？**
   - 确认本机代理软件已启动，且能正常访问外网。
   - 若端口不是常见的 `7897 / 7890 / 10808 / 10809 / 1080 / 20171`，直接手动指定：
     ```bash
     python3 linux/agy-proxy.py test http://127.0.0.1:你的端口
     python3 linux/agy-proxy.py config --proxy http://127.0.0.1:你的端口
     ```
2. **对话停顿后报 `Post: EOF` 断连？**
   - 本脚本默认开启 **强制 HTTP/1.1**（自动注入 `GODEBUG=http2client=0`）。用 `python3 linux/agy-proxy.py status` 确认 `强制 H1.1 : 是` 即可。
3. **`agy update` 升级后不自动走代理了？**
   - 重新执行一次覆盖包装即可（原版地区解锁兼容 `agy.real`）：
     ```bash
     python3 linux/agy-proxy.py install-wrapper --force
     ```
4. **桌面版装在自己解压的目录里，提示找不到桌面客户端？**
   - 传一次 `--app` 绑定路径即可：
     ```bash
     python3 linux/agy-proxy.py install-desktop --desktop-shortcut --app /你的路径/Antigravity-x64/antigravity
     ```
5. **代理已开，但 `agy` 仍提示地区/地址不支持（`User location is not supported` / `Detected location: CN`）？**
   - 原因通常是**当前代理节点 IP 被 Google 判为 CN/香港（俗称“送中”）**，或规则模式下 Google 对应的代理组选到了送中节点。
   - 解决：把代理节点（包括规则模式下的代理组）切到**新加坡 / 美国 / 干净的日本节点**，并优先使用 `http://` 代理地址（`detect --save` 现已默认优先推荐 `http://`，兼容 Go gRPC 与远程 DNS）。
