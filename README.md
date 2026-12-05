# macOS Proxy Kill Switch（指纹浏览器断线保护）

零外部依赖（纯 macOS 自带 Python 3.9+ 标准库），专为 **macOS + Shadowrocket（小火箭）+ 指纹浏览器（如 AdsPower / SunBrowser）+ 住宅代理 IP** 设计的防直连断线保护工具集。

提供两种模式，按需选择：

---

## 模式一：零改动看门狗断线保护（`watchdog_killswitch.py`）

**不修改小火箭、指纹浏览器或 macOS 防火墙的任何配置**，后台常驻监控：

1. **0.25 秒高速检测**：监控小火箭隧道进程（`MacPacketTunnel`）与默认路由（`utun*`），一旦断线立刻终止指纹浏览器窗口进程（保留 AdsPower 主控制台）并弹出 macOS 系统通知。
2. **2 秒出口 IP 防漂移**：仅在指纹浏览器窗口打开时每 2 秒校验公网出口 IP，若切错节点或静默断流立刻熔断；浏览器关闭时自动停止轮询，不浪费住宅 IP 流量。
3. **自动清理上次标签页**：浏览器关闭或被强杀后，自动清理 Chromium 会话恢复缓存（`Default/Sessions/`）并重置 `exit_type`，下次打开始终为默认新标签页（**保留 Cookie 与登录状态**）。

### 快速使用
```bash
# 自动锁定当前出口 IP 并启动监控
python3 watchdog_killswitch.py

# 或显式指定要锁定的住宅 IP
python3 watchdog_killswitch.py --ip 1.2.3.4

# 单次自检
python3 watchdog_killswitch.py --ip 1.2.3.4 --once
```

### 配置 macOS 开机自启（LaunchAgent）
将下面的模板保存为 `~/Library/LaunchAgents/com.user.proxy-killswitch.plist`（替换路径与 IP）：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.user.proxy-killswitch</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>/path/to/watchdog_killswitch.py</string>
        <string>--ip</string>
        <string>YOUR_RESIDENTIAL_IP</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>/path/to/watchdog.log</string>
    <key>StandardErrorPath</key>
    <string>/path/to/watchdog.log</string>
</dict>
</plist>
```

加载与停止：
```bash
# 启动
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.user.proxy-killswitch.plist

# 停止
launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.user.proxy-killswitch.plist
```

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
- `config.json` 与 `*.log` 已加入 `.gitignore`，切勿将包含真实住宅 IP、代理账密或本地日志的文件提交到公开仓库。
