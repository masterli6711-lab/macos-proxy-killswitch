# macOS Proxy Kill Switch（指纹浏览器断线保护）

零外部依赖（纯 macOS 自带 Python 3.9+ 标准库），专为 **macOS + Shadowrocket（小火箭）+ 指纹浏览器（如 AdsPower / SunBrowser）+ 住宅代理 IP** 设计的防直连断线保护工具集。

提供两种模式，按需选择：

---

## 模式一：看门狗断线保护 + 本地网页设置面板（`watchdog_killswitch.py` v2.0）

**不修改小火箭或 macOS 防火墙**，后台常驻监控，并自带本地设置界面 **`http://127.0.0.1:18899`**（仅监听本机 `127.0.0.1`）：

* **网页可视化配置**：总开关、小火箭隧道检测、出口 IP 校验方式（关闭 / 系统网络 / **通过住宅 SOCKS5**）、锁定出口 IP、一键测试连接、自动清理上次标签页、系统通知、开机自启开关，以及实时状态与日志查看。
* **0.25 秒高速隧道检测**：监控小火箭隧道进程（`MacPacketTunnel`）与默认路由（`utun*`），断线即触发保护。
* **按需出口 IP 防漂移**：仅在指纹浏览器窗口打开时轮询出口 IP，浏览器关闭时暂停轮询，不浪费住宅 IP 流量；支持直接通过住宅 SOCKS5 探测（与指纹浏览器走同一条代理链路）。
* **自动清理上次标签页**：浏览器关闭或被强杀后，自动清理 Chromium 会话恢复缓存（`Default/Sessions/`）并重置 `exit_type`，下次打开始终为默认新标签页（**保留 Cookie 与登录状态**）。

### 快速使用
```bash
# 启动并自动在浏览器打开设置页面 http://127.0.0.1:18899
python3 watchdog_killswitch.py --open

# 或单次命令行状态检查
python3 watchdog_killswitch.py --once
```
启动后，也可以随时双击 `open_settings.command` 打开设置页面；在页面底部可直接开关「开机自启」（自动管理 `~/Library/LaunchAgents/com.user.proxy-killswitch.plist`）。

所有本地设置保存在 `settings.json`（权限 `600`，已在 `.gitignore` 中忽略）。

---

## 模式二：本地双跳熔断代理（`killswitch_proxy.py`）

如果希望做到 **0 毫秒物理防直连** 且 **不让电脑其他软件蹭住宅 IP**：

```text
指纹浏览器 (SOCKS5 127.0.0.1:18888)
   ↓
killswitch_proxy.py（无任何直连代码分支 + 出口 IP 白名单熔断 + 拒绝 UDP + 远端 DNS）
   ↓
第 1 跳：小火箭代理共享端口 (127.0.0.1:1082) -> 前置机场节点
   ↓
第 2 跳：住宅 SOCKS5 IP
```

### 快速使用
```bash
cp config.example.json config.json
# 编辑 config.json 填入住宅 SOCKS5 信息与小火箭共享端口

# 诊断测试
python3 killswitch_proxy.py --test

# 启动
python3 killswitch_proxy.py
```
然后在指纹浏览器中将代理改为 `SOCKS5 -> 127.0.0.1:18888`（取消「跟随系统」），并禁用 WebRTC。

---

## 隐私与安全提示
- `settings.json`、`config.json` 与 `*.log` 均已加入 `.gitignore`，切勿将包含真实住宅 IP、代理账密或本地日志的文件提交到公开仓库。
- 设置页面仅绑定 `127.0.0.1`，并校验 `Host` / `Origin` 与 JSON 请求头以防跨站及 DNS 重绑定攻击；密码保存后接口仅返回脱敏状态。
