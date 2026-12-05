#!/usr/bin/env python3
"""
Zero-Config-Change Watchdog Kill Switch for macOS:
  Shadowrocket (MacPacketTunnel / utun*) + AdsPower Global (SunBrowser)

Does NOT modify Shadowrocket, AdsPower, or macOS firewall settings.
Monitors two signals continuously:
  1. Fast local check (every 0.25s):
     - Default route interface must be a `utun*` VPN interface
     - Shadowrocket's `MacPacketTunnel` process must be alive
  2. Periodic exit IP check (every 10s, background thread):
     - Public exit IP must match `expected_exit_ip` (auto-locked on startup or configured)

On violation:
  - Immediately kills `SunBrowser` browser window processes (leaves AdsPower manager intact)
  - Sends a native macOS desktop notification
  - Continues blocking `SunBrowser` if reopened while proxy is still down/mismatched
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import List, Optional, Set

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("watchdog")

IP_ENDPOINTS = [
    ("http://icanhazip.com", "plain"),
    ("http://checkip.amazonaws.com", "plain"),
    ("http://api.ipify.org", "plain"),
    ("https://1.1.1.1/cdn-cgi/trace", "cf_trace"),
]


def notify_macos(title: str, message: str) -> None:
    if sys.platform != "darwin":
        return
    safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
    try:
        subprocess.Popen(
            [
                "osascript",
                "-e",
                f'display notification "{safe_msg}" with title "{safe_title}" sound name "Basso"',
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def get_default_interface() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", "default"],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("interface:"):
                return s.split(":", 1)[1].strip()
    except Exception:
        return None
    return None


def is_shadowrocket_tunnel_alive() -> bool:
    try:
        rc = subprocess.call(
            ["pgrep", "-x", "MacPacketTunnel"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        )
        return rc == 0
    except Exception:
        return False


def fetch_exit_ip(timeout: float = 5.0) -> Optional[str]:
    for url, mode in IP_ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(2048).decode("utf-8", errors="replace").strip()
            candidate = ""
            if mode == "cf_trace":
                for line in body.splitlines():
                    if line.startswith("ip="):
                        candidate = line.split("=", 1)[1].strip()
                        break
            else:
                candidate = body.splitlines()[0].strip()
            ipaddress.ip_address(candidate)
            return candidate
        except Exception:
            continue
    return None


def find_target_pids(pattern: str) -> List[int]:
    try:
        out = subprocess.check_output(
            ["pgrep", "-f", pattern],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
        my_pid = os.getpid()
        pids = []
        for line in out.splitlines():
            line = line.strip()
            if line.isdigit():
                pid = int(line)
                if pid != my_pid:
                    pids.append(pid)
        return pids
    except subprocess.CalledProcessError:
        return []
    except Exception:
        return []


def find_browser_profile_dirs(pattern: str) -> Set[Path]:
    """Discover --user-data-dir paths from running browser processes."""
    dirs: Set[Path] = set()
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "command"],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
        for line in out.splitlines():
            if pattern not in line:
                continue
            m = re.search(r"--user-data-dir=(.+?)(?:\s+--|$)", line)
            if m:
                p = Path(m.group(1).strip())
                if p.exists():
                    dirs.add(p)
    except Exception:
        pass
    return dirs


def clear_browser_saved_tabs(profile_dirs: Set[Path]) -> None:
    """
    Clear Chromium session/tab restore files and mark clean exit so next launch
    opens the default New Tab page. Does NOT touch Cookies, Local Storage, or logins.
    """
    for base_dir in profile_dirs:
        default_dir = base_dir / "Default"
        if not default_dir.exists():
            continue

        removed = 0
        sessions_dir = default_dir / "Sessions"
        if sessions_dir.is_dir():
            for f in sessions_dir.iterdir():
                if f.is_file() and (f.name.startswith("Session_") or f.name.startswith("Tabs_")):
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

        prefs_path = default_dir / "Preferences"
        if prefs_path.is_file():
            try:
                data = json.loads(prefs_path.read_text(encoding="utf-8", errors="replace"))
                data.setdefault("profile", {})["exit_type"] = "Normal"
                data["profile"]["exited_cleanly"] = True
                data.setdefault("session", {})["restore_on_startup"] = 5
                tmp_path = prefs_path.with_suffix(".tmp")
                tmp_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                tmp_path.replace(prefs_path)
            except Exception as e:
                log.warning("更新 Preferences 失败 (%s): %s", prefs_path, e)

        if removed > 0:
            log.info("🧹 已清理上次标签页缓存（%d 个会话文件），下次打开将是默认标签页（登录状态保留）", removed)


def kill_target_browsers(pattern: str, dry_run: bool = False) -> int:
    pids = find_target_pids(pattern)
    if not pids:
        return 0
    if dry_run:
        log.warning("[DRY-RUN] 将会强杀 %d 个浏览器进程: %s", len(pids), pids)
        return len(pids)
    killed = 0
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except ProcessLookupError:
            pass
        except Exception as e:
            log.error("强杀 PID %d 失败: %s", pid, e)
    return killed


class WatchdogKillSwitch:
    def __init__(
        self,
        expected_ip: str,
        target_pattern: str = "SunBrowser.app",
        fast_interval: float = 0.25,
        ip_interval: float = 2.0,
        max_ip_failures: int = 2,
        dry_run: bool = False,
    ):
        self.expected_ip = expected_ip.strip()
        self.target_pattern = target_pattern
        self.fast_interval = fast_interval
        self.ip_interval = ip_interval
        self.max_ip_failures = max_ip_failures
        self.dry_run = dry_run

        self.stop_event = threading.Event()
        self.wake_ip_event = threading.Event()
        self.lock = threading.Lock()
        self.trigger_lock = threading.Lock()
        self.browser_running = False
        self.seen_profile_dirs: Set[Path] = set()
        self.ip_ok = True
        self.ip_reason = ""
        self.last_seen_ip: Optional[str] = expected_ip or None
        self.tripped = False
        self.last_trip_reason = ""

    def _ip_check_worker(self) -> None:
        consecutive_failures = 0
        while not self.stop_event.is_set():
            # Only poll exit IP when browser is running (or currently tripped waiting to recover)
            # to avoid wasting residential IP traffic when AdsPower browser is closed.
            with self.lock:
                should_check = self.browser_running or self.tripped

            if should_check:
                iface = get_default_interface()
                if iface and iface.startswith("utun") and is_shadowrocket_tunnel_alive():
                    ip = fetch_exit_ip(timeout=3.5)
                    trigger_now_reason = ""
                    with self.lock:
                        if ip is None:
                            consecutive_failures += 1
                            if consecutive_failures >= self.max_ip_failures:
                                self.ip_ok = False
                                self.ip_reason = f"出口 IP 连续 {consecutive_failures} 次探测失败（代理可能已断流）"
                                trigger_now_reason = self.ip_reason
                        elif self.expected_ip and ip != self.expected_ip:
                            consecutive_failures = 0
                            self.last_seen_ip = ip
                            self.ip_ok = False
                            self.ip_reason = f"出口 IP 漂移！当前为 {ip}，预期为 {self.expected_ip}"
                            trigger_now_reason = self.ip_reason
                        else:
                            consecutive_failures = 0
                            self.last_seen_ip = ip
                            self.ip_ok = True
                            self.ip_reason = ""
                    if trigger_now_reason:
                        self._trigger(trigger_now_reason)

            # Wait up to ip_interval, or wake immediately if browser just launched
            self.wake_ip_event.wait(self.ip_interval)
            self.wake_ip_event.clear()

    def _trigger(self, reason: str, silent_if_idle: bool = False) -> None:
        with self.trigger_lock:
            killed = kill_target_browsers(self.target_pattern, dry_run=self.dry_run)
            if not self.tripped or reason != self.last_trip_reason:
                self.tripped = True
                self.last_trip_reason = reason
                if killed > 0 or not silent_if_idle:
                    log.error("🚨 触发断线保护！原因: %s（已终止 %d 个 SunBrowser 进程）", reason, killed)
                    notify_macos("断线保护已触发", f"{reason}，已强制关闭指纹浏览器防止直连")
                else:
                    log.info("⏳ 待命拦截中（%s），当前无运行中的指纹浏览器", reason)
            elif killed > 0:
                log.warning("🚨 断线保护持续生效中，再次拦截并关闭了 %d 个新打开的浏览器进程", killed)
                notify_macos("断线保护拦截", f"{reason}，已阻止指纹浏览器在无代理下运行")

    def run_once_check(self) -> bool:
        iface = get_default_interface()
        tunnel = is_shadowrocket_tunnel_alive()
        ip = fetch_exit_ip(timeout=5.0)
        log.info("当前状态 -> 默认网卡: %s | 小火箭隧道进程: %s | 出口 IP: %s", iface, tunnel, ip)
        if not iface or not iface.startswith("utun"):
            log.error("检查未通过: 默认路由不在 utun 隧道上 (%s)", iface)
            return False
        if not tunnel:
            log.error("检查未通过: MacPacketTunnel 进程未运行")
            return False
        if self.expected_ip and ip != self.expected_ip:
            log.error("检查未通过: 出口 IP (%s) != 预期住宅 IP (%s)", ip, self.expected_ip)
            return False
        log.info("✅ 单次自检全部通过")
        return True

    def run(self) -> None:
        if not self.expected_ip:
            log.info("未指定 --ip，正在自动探测并锁定当前住宅出口 IP...")
            detected = fetch_exit_ip(timeout=6.0)
            if not detected:
                log.error("❌ 启动失败：无法探测当前出口 IP，请确认小火箭已开启且网络连通")
                sys.exit(1)
            self.expected_ip = detected
            self.last_seen_ip = detected

        log.info("🛡️  零改动断线保护已启动（不修改小火箭和 AdsPower 任何配置）")
        log.info("   - 监控目标浏览器: %s", self.target_pattern)
        log.info("   - 锁定住宅出口 IP: %s", self.expected_ip)
        log.info("   - 路由/隧道检测频率: %.2f 秒 | 出口 IP 检测频率: %.0f 秒", self.fast_interval, self.ip_interval)

        ip_thread = threading.Thread(target=self._ip_check_worker, daemon=True)
        ip_thread.start()

        had_healthy_state = False
        try:
            while not self.stop_event.is_set():
                iface = get_default_interface()
                tunnel = is_shadowrocket_tunnel_alive()
                now_browser_running = bool(find_target_pids(self.target_pattern))
                if now_browser_running:
                    self.seen_profile_dirs.update(find_browser_profile_dirs(self.target_pattern))
                with self.lock:
                    just_opened = now_browser_running and not self.browser_running
                    just_closed = (not now_browser_running) and self.browser_running
                    self.browser_running = now_browser_running
                if just_opened:
                    self.wake_ip_event.set()
                if just_closed and self.seen_profile_dirs:
                    time.sleep(0.6)
                    if not find_target_pids(self.target_pattern):
                        clear_browser_saved_tabs(self.seen_profile_dirs)

                violation = ""
                if not tunnel:
                    violation = "小火箭隧道进程 (MacPacketTunnel) 已退出"
                elif not iface or not iface.startswith("utun"):
                    violation = f"默认路由已脱离 VPN 隧道（当前网卡: {iface or '无'}）"
                else:
                    with self.lock:
                        if not self.ip_ok:
                            violation = self.ip_reason

                if violation:
                    self._trigger(violation, silent_if_idle=(not had_healthy_state))
                else:
                    had_healthy_state = True
                    with self.trigger_lock:
                        if self.tripped:
                            self.tripped = False
                            self.last_trip_reason = ""
                            log.info("✅ 小火箭隧道与住宅 IP (%s) 已恢复，可以安全重新打开指纹浏览器", self.expected_ip)
                            notify_macos("断线保护已恢复", f"代理与住宅 IP ({self.expected_ip}) 正常，可重新打开浏览器")

                self.stop_event.wait(self.fast_interval)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_event.set()
            log.info("🛑 断线保护监控已停止")


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-config-change Watchdog Kill Switch for Shadowrocket + AdsPower")
    parser.add_argument("--ip", default="", help="Expected residential exit IP (empty = auto-detect on start)")
    parser.add_argument("--target", default="SunBrowser.app", help="Browser process pattern to kill on disconnect")
    parser.add_argument("--fast-interval", type=float, default=0.25, help="Route/tunnel check interval in seconds")
    parser.add_argument("--ip-interval", type=float, default=2.0, help="Exit IP verification interval in seconds")
    parser.add_argument("--dry-run", action="store_true", help="Do not actually kill browser processes")
    parser.add_argument("--once", action="store_true", help="Run a single status check and exit")
    args = parser.parse_args()

    wd = WatchdogKillSwitch(
        expected_ip=args.ip,
        target_pattern=args.target,
        fast_interval=args.fast_interval,
        ip_interval=args.ip_interval,
        dry_run=args.dry_run,
    )

    if args.once:
        sys.exit(0 if wd.run_once_check() else 1)

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: wd.stop_event.set())

    wd.run()


if __name__ == "__main__":
    main()
