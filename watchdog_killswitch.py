#!/usr/bin/env python3
"""
macOS Proxy Kill Switch (watchdog) with a local web settings page.

Zero third-party dependencies (Python 3.9+ standard library only).
Does NOT modify Shadowrocket, the fingerprint browser's proxy settings, or the macOS firewall.

What it does:
  1. Fast local check (default every 0.25s, optional):
       - Shadowrocket's `MacPacketTunnel` process must be alive
       - Default route must be on a `utun*` VPN interface
  2. Exit-IP check (only while the fingerprint browser is open):
       - "system": query exit IP through the normal system network
       - "socks5": query exit IP through your residential SOCKS5 proxy
                   (the same path the fingerprint browser uses)
       - Trips if the IP differs from the locked IP, or probes fail N times in a row
  3. On trip: kills the fingerprint browser window processes (e.g. SunBrowser.app),
     keeps the AdsPower manager alive, and sends a macOS notification.
  4. Optional: clears Chromium "restore last tabs" files after the browser closes
     (cookies / logins are kept).

Settings page: http://127.0.0.1:18899  (localhost only)
"""

from __future__ import annotations

import argparse
import collections
import copy
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

VERSION = "2.0.0"
APP_DIR = Path(__file__).resolve().parent
DEFAULT_SETTINGS_PATH = APP_DIR / "settings.json"
UI_HTML_PATH = APP_DIR / "ui.html"
LOG_FILE_PATH = APP_DIR / "watchdog.log"
DEFAULT_UI_PORT = 18899
LAUNCH_AGENT_LABEL = "com.user.proxy-killswitch"
LAUNCH_AGENT_PATH = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"

DEFAULT_SETTINGS: Dict[str, Any] = {
    "enabled": True,
    "require_tunnel": True,
    "kill_browser": True,
    "target_pattern": "SunBrowser.app",
    "fast_interval": 0.25,
    "ip_check_mode": "off",  # off | system | socks5
    "ip_interval": 2.0,
    "max_ip_failures": 2,
    "expected_exit_ip": "",
    "socks5": {"host": "", "port": 0, "username": "", "password": ""},
    "clear_tabs_on_close": True,
    "notifications": True,
}

TARGET_RE = re.compile(r"^[A-Za-z0-9 _\-]{3,64}\.app$")

LOG_BUFFER: "collections.deque[str]" = collections.deque(maxlen=300)
log = logging.getLogger("watchdog")


class BufferHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            LOG_BUFFER.append(self.format(record))
        except Exception:
            pass


def setup_logging() -> None:
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%m-%d %H:%M:%S")
    log.setLevel(logging.INFO)
    log.handlers.clear()
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(fmt)
    buf = BufferHandler()
    buf.setFormatter(fmt)
    log.addHandler(stream)
    log.addHandler(buf)
    log.propagate = False


# --------------------------------------------------------------------------- settings

def deep_merge(base: Dict[str, Any], override: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge only keys that exist in `base` (unknown keys are ignored)."""
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if k not in out:
            continue
        if isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _num(value: Any, name: str, lo: float, hi: float, cast=float):
    try:
        x = cast(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} 必须是数字")
    if not (lo <= x <= hi):
        raise ValueError(f"{name} 需要在 {lo} ~ {hi} 之间")
    return x


def validate_settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    s = deep_merge(DEFAULT_SETTINGS, raw)
    for key in ("enabled", "require_tunnel", "kill_browser", "clear_tabs_on_close", "notifications"):
        if not isinstance(s[key], bool):
            raise ValueError(f"{key} 必须是开关值")

    s["target_pattern"] = str(s["target_pattern"]).strip()
    if not TARGET_RE.match(s["target_pattern"]):
        raise ValueError("浏览器进程名格式应为 XXX.app（只允许字母、数字、空格、- 和 _）")

    s["fast_interval"] = _num(s["fast_interval"], "断线检测间隔", 0.1, 5.0)
    s["ip_interval"] = _num(s["ip_interval"], "出口 IP 检测间隔", 1.0, 300.0)
    s["max_ip_failures"] = _num(s["max_ip_failures"], "连续失败次数", 1, 20, int)

    s["ip_check_mode"] = str(s["ip_check_mode"])
    if s["ip_check_mode"] not in ("off", "system", "socks5"):
        raise ValueError("出口 IP 检测方式无效")

    exp = str(s["expected_exit_ip"] or "").strip()
    if exp:
        try:
            ipaddress.ip_address(exp)
        except ValueError:
            raise ValueError("锁定出口 IP 的格式不正确")
    s["expected_exit_ip"] = exp

    sk = s["socks5"]
    sk["host"] = str(sk.get("host") or "").strip()
    sk["port"] = _num(sk.get("port") or 0, "SOCKS5 端口", 0, 65535, int)
    sk["username"] = str(sk.get("username") or "")
    sk["password"] = str(sk.get("password") or "")
    if len(sk["username"].encode()) > 255 or len(sk["password"].encode()) > 255:
        raise ValueError("SOCKS5 账号或密码过长")
    if s["ip_check_mode"] == "socks5" and (not sk["host"] or not 1 <= sk["port"] <= 65535):
        raise ValueError("选择「通过住宅 SOCKS5 检测」时，必须填写主机和端口")
    return s


def load_settings(path: Path) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            log.error("读取设置失败，使用默认设置: %s", e)
    try:
        return validate_settings(data)
    except ValueError as e:
        log.error("设置无效，使用默认设置: %s", e)
        return copy.deepcopy(DEFAULT_SETTINGS)


def save_settings(path: Path, s: Dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(s, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)  # contains proxy password
    tmp.replace(path)


def mask_settings(s: Dict[str, Any]) -> Dict[str, Any]:
    m = copy.deepcopy(s)
    m["socks5"]["password_set"] = bool(m["socks5"]["password"])
    m["socks5"]["password"] = ""
    return m


def merge_from_ui(current: Dict[str, Any], body: Dict[str, Any]) -> Dict[str, Any]:
    """Merge UI input; an empty password field means 'keep the saved password'."""
    body = copy.deepcopy(body or {})
    sk = body.get("socks5")
    if isinstance(sk, dict):
        if sk.pop("clear_password", False):
            sk["password"] = ""
        elif not sk.get("password"):
            sk["password"] = current["socks5"]["password"]
    return deep_merge(current, body)


# --------------------------------------------------------------------------- system helpers

def notify_macos(title: str, message: str) -> None:
    if sys.platform != "darwin":
        return
    t = title.replace("\\", "\\\\").replace('"', '\\"')
    m = message.replace("\\", "\\\\").replace('"', '\\"')
    try:
        subprocess.Popen(
            ["osascript", "-e", f'display notification "{m}" with title "{t}" sound name "Basso"'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def get_default_interface() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", "default"], stderr=subprocess.DEVNULL, timeout=1.5, text=True
        )
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("interface:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        return None
    return None


def is_shadowrocket_tunnel_alive() -> bool:
    try:
        return subprocess.call(
            ["pgrep", "-x", "MacPacketTunnel"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        ) == 0
    except Exception:
        return False


def find_target_pids(pattern: str) -> List[int]:
    try:
        out = subprocess.check_output(
            ["pgrep", "-f", pattern], stderr=subprocess.DEVNULL, timeout=1.5, text=True
        )
    except Exception:
        return []
    me = os.getpid()
    return [int(x) for x in out.split() if x.isdigit() and int(x) != me]


def kill_target_browsers(pattern: str) -> int:
    killed = 0
    for pid in find_target_pids(pattern):
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except ProcessLookupError:
            pass
        except Exception as e:
            log.error("结束进程 %d 失败: %s", pid, e)
    return killed


def find_browser_profile_dirs(pattern: str) -> Set[Path]:
    dirs: Set[Path] = set()
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "command"], stderr=subprocess.DEVNULL, timeout=1.5, text=True
        )
    except Exception:
        return dirs
    for line in out.splitlines():
        if pattern not in line:
            continue
        m = re.search(r"--user-data-dir=(.+?)(?:\s+--|$)", line)
        if m:
            p = Path(m.group(1).strip())
            if p.exists():
                dirs.add(p)
    return dirs


def clear_browser_saved_tabs(profile_dirs: Set[Path]) -> None:
    """Remove Chromium session-restore files; keeps cookies, logins, bookmarks."""
    for base in profile_dirs:
        default_dir = base / "Default"
        if not default_dir.exists():
            continue
        removed = 0
        sessions = default_dir / "Sessions"
        if sessions.is_dir():
            for f in sessions.iterdir():
                if f.is_file() and f.name.startswith(("Session_", "Tabs_")):
                    try:
                        f.unlink()
                        removed += 1
                    except Exception:
                        pass
        for legacy in ("Current Session", "Current Tabs", "Last Session", "Last Tabs"):
            lf = default_dir / legacy
            if lf.is_file():
                try:
                    lf.unlink()
                    removed += 1
                except Exception:
                    pass
        prefs = default_dir / "Preferences"
        if prefs.is_file():
            try:
                data = json.loads(prefs.read_text(encoding="utf-8", errors="replace"))
                data.setdefault("profile", {})["exit_type"] = "Normal"
                data["profile"]["exited_cleanly"] = True
                data.setdefault("session", {})["restore_on_startup"] = 5
                tmp = prefs.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                tmp.replace(prefs)
            except Exception as e:
                log.warning("更新浏览器 Preferences 失败: %s", e)
        if removed:
            log.info("🧹 已清理上次的标签页（%d 个会话文件），登录状态保留", removed)


# --------------------------------------------------------------------------- exit-IP probes

IP_TARGETS = [("icanhazip.com", 80), ("checkip.amazonaws.com", 80), ("api.ipify.org", 80)]
SOCKS_REP = {
    1: "代理服务器内部错误",
    2: "代理规则不允许",
    3: "网络不可达",
    4: "目标主机不可达",
    5: "目标拒绝连接",
    6: "连接超时",
    7: "不支持的命令",
    8: "不支持的地址类型",
}


def _extract_ip(text: str) -> Optional[str]:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ip="):
            line = line[3:]
        try:
            ipaddress.ip_address(line)
            return line
        except ValueError:
            continue
    return None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("代理提前断开了连接")
        buf += chunk
    return buf


def probe_ip_system(timeout: float = 3.5) -> Tuple[Optional[str], str]:
    last_err = ""
    for host, port in IP_TARGETS:
        try:
            req = urllib.request.Request(f"http://{host}/", headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ip = _extract_ip(resp.read(4096).decode("utf-8", "replace"))
            if ip:
                return ip, ""
            last_err = "检测服务返回内容无法解析"
        except Exception as e:
            last_err = str(e) or e.__class__.__name__
    return None, last_err


def probe_ip_socks5(
    host: str, port: int, username: str = "", password: str = "", timeout: float = 6.0
) -> Tuple[Optional[str], str]:
    last_err = ""
    for thost, tport in IP_TARGETS:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x02\x00\x02" if (username or password) else b"\x05\x01\x00")
            ver, method = _recv_exact(sock, 2)
            if ver != 5:
                raise ConnectionError("对方不是 SOCKS5 代理")
            if method == 0x02:
                u, p = username.encode(), password.encode()
                sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
                if _recv_exact(sock, 2)[1] != 0:
                    raise PermissionError("代理账号或密码错误")
            elif method == 0xFF:
                raise PermissionError("代理拒绝了认证方式（可能需要填写账号密码）")
            elif method != 0x00:
                raise ConnectionError(f"不支持的认证方式 {method}")

            hb = thost.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", tport))
            _v, rep, _r, atyp = _recv_exact(sock, 4)
            if rep != 0:
                raise ConnectionError(f"代理连接目标失败：{SOCKS_REP.get(rep, rep)}")
            if atyp == 1:
                _recv_exact(sock, 4)
            elif atyp == 4:
                _recv_exact(sock, 16)
            elif atyp == 3:
                _recv_exact(sock, _recv_exact(sock, 1)[0])
            _recv_exact(sock, 2)

            sock.sendall(
                f"GET / HTTP/1.1\r\nHost: {thost}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n".encode()
            )
            data = b""
            ip: Optional[str] = None
            while len(data) < 16384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data:
                    hdr_raw, body_raw = data.split(b"\r\n\r\n", 1)
                    cl_match = re.search(rb"(?im)^content-length:\s*(\d+)", hdr_raw)
                    if cl_match and len(body_raw) >= int(cl_match.group(1)):
                        ip = _extract_ip(body_raw.decode("utf-8", "replace"))
                        break
                    if b"\n" in body_raw:
                        ip = _extract_ip(body_raw.decode("utf-8", "replace"))
                        if ip:
                            break
            if ip is None and b"\r\n\r\n" in data:
                ip = _extract_ip(data.split(b"\r\n\r\n", 1)[1].decode("utf-8", "replace"))
            if ip:
                return ip, ""
            last_err = "检测服务返回内容无法解析"
        except PermissionError as e:
            return None, str(e)  # wrong credentials: retrying other targets is pointless
        except socket.timeout:
            last_err = "连接超时（前置节点或住宅 IP 不通）"
        except ConnectionRefusedError:
            last_err = "连接被拒绝（检查主机和端口）"
        except socket.gaierror:
            last_err = "代理主机名无法解析"
        except Exception as e:
            last_err = str(e) or e.__class__.__name__
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return None, last_err


def run_probe(s: Dict[str, Any]) -> Tuple[Optional[str], str]:
    if s["ip_check_mode"] == "socks5":
        sk = s["socks5"]
        return probe_ip_socks5(sk["host"], sk["port"], sk["username"], sk["password"])
    if s["ip_check_mode"] == "system":
        return probe_ip_system()
    return None, "未开启出口 IP 检测"


# --------------------------------------------------------------------------- autostart

def autostart_enabled() -> bool:
    return LAUNCH_AGENT_PATH.exists()


def set_autostart(enabled: bool) -> None:
    if not enabled:
        if LAUNCH_AGENT_PATH.exists():
            LAUNCH_AGENT_PATH.unlink()
        log.info("已关闭开机自启（本次开机内仍继续运行）")
        return
    python = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    script = str(Path(__file__).resolve())
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python}</string>
        <string>{script}</string>
    </array>
    <key>WorkingDirectory</key>
    <string>{APP_DIR}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>{LOG_FILE_PATH}</string>
    <key>StandardErrorPath</key>
    <string>{LOG_FILE_PATH}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>PYTHONUNBUFFERED</key>
        <string>1</string>
    </dict>
</dict>
</plist>
"""
    LAUNCH_AGENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    LAUNCH_AGENT_PATH.write_text(plist, encoding="utf-8")
    log.info("已开启开机自启")


# --------------------------------------------------------------------------- watchdog

class Watchdog:
    def __init__(self, settings_path: Path):
        self.settings_path = settings_path
        self.settings = load_settings(settings_path)
        if not settings_path.exists():
            save_settings(settings_path, self.settings)
        self.lock = threading.RLock()
        self.trigger_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.wake_ip_event = threading.Event()
        self.started_at = time.time()
        self.generation = 0

        self.tunnel_alive: Optional[bool] = None
        self.default_iface: Optional[str] = None
        self.browser_running = False
        self.ip_ok = True
        self.ip_reason = ""
        self.ip_failures = 0
        self.last_ip: Optional[str] = None
        self.last_ip_at: Optional[float] = None
        self.last_ip_error = ""
        self.tripped = False
        self.trip_reason = ""
        self.trip_at: Optional[float] = None
        self.seen_profile_dirs: Set[Path] = set()

    # ---- settings
    def get_settings(self) -> Dict[str, Any]:
        with self.lock:
            return copy.deepcopy(self.settings)

    def update_settings(self, new: Dict[str, Any]) -> Dict[str, Any]:
        validated = validate_settings(new)
        save_settings(self.settings_path, validated)
        with self.lock:
            self.settings = validated
            self.generation += 1
            self.ip_ok, self.ip_reason, self.ip_failures = True, "", 0
        log.info("⚙️  设置已保存并立即生效")
        self.wake_ip_event.set()
        return validated

    def notify(self, title: str, message: str) -> None:
        if self.get_settings()["notifications"]:
            notify_macos(title, message)

    # ---- trip / recover
    def _trigger(self, reason: str, s: Dict[str, Any], silent_if_idle: bool = False) -> None:
        with self.trigger_lock:
            killed = kill_target_browsers(s["target_pattern"]) if s["kill_browser"] else 0
            with self.lock:
                is_new = (not self.tripped) or reason != self.trip_reason
                if not self.tripped:
                    self.trip_at = time.time()
                self.tripped, self.trip_reason = True, reason
                browser_open = self.browser_running
            action = "已关闭指纹浏览器" if s["kill_browser"] else "（未开启自动关闭浏览器）"
            if is_new:
                if killed or browser_open or not silent_if_idle:
                    log.error("🚨 断线保护触发：%s，%s（结束 %d 个进程）", reason, action, killed)
                    self.notify("断线保护已触发", f"{reason}，{action}")
                else:
                    log.info("⏳ 待命拦截中：%s（当前没有打开指纹浏览器）", reason)
            elif killed:
                log.warning("🚨 保护仍在生效，又关闭了 %d 个新打开的浏览器进程", killed)
                self.notify("断线保护拦截", f"{reason}，已阻止指纹浏览器在无保护状态下运行")

    def _recover(self, quiet: bool = False) -> None:
        with self.trigger_lock, self.lock:
            if not self.tripped:
                return
            self.tripped, self.trip_reason, self.trip_at = False, "", None
        if not quiet:
            log.info("✅ 连接已恢复正常，可以重新打开指纹浏览器")
            self.notify("断线保护已恢复", "代理连接正常，可以重新打开指纹浏览器")

    # ---- exit-IP worker
    def _ip_worker(self) -> None:
        while not self.stop_event.is_set():
            s = self.get_settings()
            with self.lock:
                gen = self.generation
                should = s["enabled"] and s["ip_check_mode"] != "off" and (self.browser_running or self.tripped)
            if should:
                ip, err = run_probe(s)
                reason = ""
                with self.lock:
                    if gen == self.generation:  # discard results from outdated settings
                        self.last_ip_at = time.time()
                        if ip is None:
                            self.last_ip_error = err
                            self.ip_failures += 1
                            log.warning("出口 IP 检测失败 (%d/%d)：%s", self.ip_failures, s["max_ip_failures"], err)
                            if self.ip_failures >= s["max_ip_failures"]:
                                self.ip_ok = False
                                self.ip_reason = f"出口 IP 连续 {self.ip_failures} 次检测失败（{err}）"
                                reason = self.ip_reason
                        else:
                            self.last_ip, self.last_ip_error, self.ip_failures = ip, "", 0
                            exp = s["expected_exit_ip"]
                            if exp and ip != exp:
                                self.ip_ok = False
                                self.ip_reason = f"出口 IP 漂移：当前 {ip}，应为 {exp}"
                                reason = self.ip_reason
                            else:
                                self.ip_ok, self.ip_reason = True, ""
                if reason:
                    self._trigger(reason, s)
            else:
                with self.lock:
                    if s["ip_check_mode"] == "off" or not s["enabled"]:
                        self.ip_ok, self.ip_reason, self.ip_failures = True, "", 0
            self.wake_ip_event.wait(s["ip_interval"])
            self.wake_ip_event.clear()

    # ---- main loop
    def run(self) -> None:
        threading.Thread(target=self._ip_worker, daemon=True, name="ip-worker").start()
        s = self.get_settings()
        log.info("🛡️  断线保护 v%s 已启动 | 设置页面 http://127.0.0.1:%d", VERSION, self.ui_port)
        log.info("   浏览器进程: %s | IP 检测: %s | 锁定 IP: %s",
                 s["target_pattern"], s["ip_check_mode"], s["expected_exit_ip"] or "未锁定")
        had_healthy = False
        tick = 0
        while not self.stop_event.is_set():
            s = self.get_settings()
            tick += 1
            iface = get_default_interface()
            tunnel = is_shadowrocket_tunnel_alive()
            running = bool(find_target_pids(s["target_pattern"]))

            with self.lock:
                just_opened = running and not self.browser_running
                just_closed = (not running) and self.browser_running
                self.browser_running, self.tunnel_alive, self.default_iface = running, tunnel, iface

            if running and (just_opened or tick % 20 == 0):
                self.seen_profile_dirs.update(find_browser_profile_dirs(s["target_pattern"]))
            if just_opened:
                self.wake_ip_event.set()
            if just_closed and s["clear_tabs_on_close"] and self.seen_profile_dirs:
                time.sleep(0.6)
                if not find_target_pids(s["target_pattern"]):
                    clear_browser_saved_tabs(self.seen_profile_dirs)

            if not s["enabled"]:
                self._recover(quiet=True)
                self.stop_event.wait(s["fast_interval"])
                continue

            violation = ""
            if s["require_tunnel"]:
                if not tunnel:
                    violation = "小火箭隧道进程 (MacPacketTunnel) 已退出"
                elif not iface or not iface.startswith("utun"):
                    violation = f"默认路由已离开 VPN 隧道（当前网卡：{iface or '无'}）"
            if not violation:
                with self.lock:
                    if not self.ip_ok:
                        violation = self.ip_reason

            if violation:
                self._trigger(violation, s, silent_if_idle=not had_healthy)
            else:
                had_healthy = True
                self._recover()
            self.stop_event.wait(s["fast_interval"])
        log.info("🛑 断线保护已停止")

    def stop(self) -> None:
        self.stop_event.set()
        self.wake_ip_event.set()

    def snapshot(self) -> Dict[str, Any]:
        s = self.get_settings()
        with self.lock:
            if not s["enabled"]:
                status = "paused"
            elif self.tripped:
                status = "tripped"
            else:
                status = "ok"
            return {
                "version": VERSION,
                "status": status,
                "started_at": self.started_at,
                "now": time.time(),
                "tunnel_alive": self.tunnel_alive,
                "default_iface": self.default_iface,
                "browser_running": self.browser_running,
                "last_ip": self.last_ip,
                "last_ip_at": self.last_ip_at,
                "last_ip_error": self.last_ip_error,
                "ip_failures": self.ip_failures,
                "tripped": self.tripped,
                "trip_reason": self.trip_reason,
                "trip_at": self.trip_at,
                "autostart": autostart_enabled(),
                "settings": mask_settings(s),
                "logs": list(LOG_BUFFER)[-150:],
            }

    ui_port = DEFAULT_UI_PORT


# --------------------------------------------------------------------------- web UI

def make_handler(wd: Watchdog, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "KillSwitchUI"

        def log_message(self, fmt, *args):  # keep log quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _guard(self, is_post: bool) -> bool:
            # Block DNS-rebinding (Host) and cross-site requests (Origin / content type)
            if self.headers.get("Host", "") not in allowed_hosts:
                self._json(403, {"error": "forbidden host"})
                return False
            if is_post:
                origin = self.headers.get("Origin")
                if origin and origin not in allowed_origins:
                    self._json(403, {"error": "forbidden origin"})
                    return False
                if not self.headers.get("Content-Type", "").startswith("application/json"):
                    self._json(415, {"error": "需要 JSON 请求"})
                    return False
            return True

        def _body(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 65536:
                raise ValueError("请求过大")
            data = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("请求格式错误")
            return data

        def do_GET(self):
            if not self._guard(False):
                return
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                try:
                    html = UI_HTML_PATH.read_bytes()
                except Exception:
                    return self._json(500, {"error": "找不到 ui.html"})
                return self._send(200, html, "text/html; charset=utf-8")
            if path == "/api/state":
                return self._json(200, wd.snapshot())
            self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._guard(True):
                return
            path = self.path.split("?", 1)[0]
            try:
                body = self._body()
                if path == "/api/settings":
                    merged = merge_from_ui(wd.get_settings(), body)
                    saved = wd.update_settings(merged)
                    return self._json(200, {"ok": True, "settings": mask_settings(saved)})
                if path == "/api/test":
                    test_s = validate_settings(merge_from_ui(wd.get_settings(), body))
                    if test_s["ip_check_mode"] == "off":
                        raise ValueError("请先选择一种出口 IP 检测方式")
                    t0 = time.time()
                    ip, err = run_probe(test_s)
                    exp = test_s["expected_exit_ip"]
                    return self._json(200, {
                        "ok": ip is not None,
                        "ip": ip,
                        "error": err,
                        "ms": int((time.time() - t0) * 1000),
                        "expected": exp,
                        "matches": (ip == exp) if (ip and exp) else None,
                    })
                if path == "/api/autostart":
                    set_autostart(bool(body.get("enabled")))
                    return self._json(200, {"ok": True, "autostart": autostart_enabled()})
                self._json(404, {"error": "not found"})
            except ValueError as e:
                self._json(400, {"error": str(e)})
            except Exception as e:
                log.exception("设置页面请求出错")
                self._json(500, {"error": f"内部错误：{e}"})

    return Handler


def start_ui_server(wd: Watchdog, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(wd, port))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True, name="ui-server").start()
    return server


# --------------------------------------------------------------------------- main

def main() -> None:
    parser = argparse.ArgumentParser(description="macOS Proxy Kill Switch with web settings page")
    parser.add_argument("--settings", type=Path, default=DEFAULT_SETTINGS_PATH, help="settings.json path")
    parser.add_argument("--ui-port", type=int, default=DEFAULT_UI_PORT, help="settings page port")
    parser.add_argument("--open", action="store_true", help="open the settings page after start")
    parser.add_argument("--once", action="store_true", help="print one status check and exit")
    args = parser.parse_args()

    setup_logging()
    wd = Watchdog(args.settings)
    wd.ui_port = args.ui_port

    if args.once:
        s = wd.get_settings()
        ip, err = run_probe(s) if s["ip_check_mode"] != "off" else (None, "未开启")
        print(json.dumps({
            "default_iface": get_default_interface(),
            "tunnel_alive": is_shadowrocket_tunnel_alive(),
            "browser_running": bool(find_target_pids(s["target_pattern"])),
            "ip_check_mode": s["ip_check_mode"],
            "exit_ip": ip,
            "error": err,
            "expected_exit_ip": s["expected_exit_ip"],
        }, ensure_ascii=False, indent=2))
        return

    try:
        start_ui_server(wd, args.ui_port)
    except OSError as e:
        log.error("设置页面端口 %d 被占用（可能已有一个实例在运行）：%s", args.ui_port, e)
        sys.exit(1)

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: wd.stop())
    if args.open:
        subprocess.Popen(["open", f"http://127.0.0.1:{args.ui_port}"])
    wd.run()


if __name__ == "__main__":
    main()
