#!/usr/bin/env python3
"""
Local Fail-Closed Chained Proxy & Kill Switch (macOS / Python 3.9+, zero dependencies).

Traffic flow (NO direct-connect fallback anywhere in code):
  Fingerprint Browser
    -> Local Listener (127.0.0.1:18888, supports SOCKS5 and HTTP CONNECT)
    -> Hop 1: Front Proxy (e.g. Shadowrocket Proxy Share 127.0.0.1:1082, SOCKS5 or HTTP CONNECT)
    -> Hop 2: Remote Residential SOCKS5 Proxy (with optional RFC 1929 username/password)
    -> Target (remote DNS resolution via ATYP=0x03, zero local DNS leak)

Features:
  - Fail-closed by architecture: if Hop 1, Hop 2, or this script stops, browser immediately loses network.
  - Rejects UDP ASSOCIATE and BIND to prevent UDP/WebRTC proxy bypass.
  - Circuit breaker: periodically verifies exit IP through the exact same 2-hop chain.
    If exit IP does not match `expected_exit_ip` or chain fails consecutively, immediately
    closes ALL active tunnels, blocks new connections, and sends a macOS notification.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# SOCKS5 constants
SOCKS5_VER = 0x05
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_CONN_REFUSED = 0x05
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("killswitch")


def notify_macos(title: str, message: str) -> None:
    """Send a native macOS notification (best-effort, non-blocking)."""
    if sys.platform != "darwin":
        return
    safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
    try:
        subprocess.Popen(
            [
                "osascript",
                "-e",
                f'display notification "{safe_msg}" with title "{safe_title}"',
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def encode_socks5_address(host: str, port: int) -> bytes:
    """Encode host:port into SOCKS5 ATYP + ADDR + PORT without local DNS resolution."""
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv4Address):
            return bytes([ATYP_IPV4]) + ip.packed + struct.pack("!H", port)
        return bytes([ATYP_IPV6]) + ip.packed + struct.pack("!H", port)
    except ValueError:
        host_bytes = host.encode("idna")
        if len(host_bytes) > 255:
            raise ValueError(f"Domain name too long: {host}")
        return (
            bytes([ATYP_DOMAIN, len(host_bytes)])
            + host_bytes
            + struct.pack("!H", port)
        )


async def read_socks5_address(reader: asyncio.StreamReader) -> Tuple[int, str, int, bytes]:
    """Read ATYP + ADDR + PORT from a SOCKS5 stream. Returns (atyp, host_str, port, raw_bytes)."""
    atyp_b = await reader.readexactly(1)
    atyp = atyp_b[0]
    if atyp == ATYP_IPV4:
        addr_b = await reader.readexactly(4)
        host = socket.inet_ntop(socket.AF_INET, addr_b)
        raw_addr = atyp_b + addr_b
    elif atyp == ATYP_DOMAIN:
        len_b = await reader.readexactly(1)
        addr_b = await reader.readexactly(len_b[0])
        host = addr_b.decode("utf-8", errors="replace")
        raw_addr = atyp_b + len_b + addr_b
    elif atyp == ATYP_IPV6:
        addr_b = await reader.readexactly(16)
        host = socket.inet_ntop(socket.AF_INET6, addr_b)
        raw_addr = atyp_b + addr_b
    else:
        raise ValueError(f"Unsupported SOCKS5 ATYP: {atyp}")

    port_b = await reader.readexactly(2)
    port = struct.unpack("!H", port_b)[0]
    return atyp, host, port, raw_addr + port_b


async def socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    username: str = "",
    password: str = "",
) -> None:
    """Perform SOCKS5 greeting and optional RFC 1929 username/password auth."""
    if username or password:
        writer.write(bytes([SOCKS5_VER, 2, AUTH_NONE, AUTH_USERPASS]))
    else:
        writer.write(bytes([SOCKS5_VER, 1, AUTH_NONE]))
    await writer.drain()

    ver, method = await reader.readexactly(2)
    if ver != SOCKS5_VER:
        raise RuntimeError(f"Invalid SOCKS5 version from upstream: {ver}")

    if method == AUTH_NONE:
        return
    if method == AUTH_USERPASS:
        u_b = username.encode("utf-8")
        p_b = password.encode("utf-8")
        if len(u_b) > 255 or len(p_b) > 255:
            raise ValueError("SOCKS5 username/password exceeds 255 bytes")
        writer.write(bytes([0x01, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        await writer.drain()
        auth_ver, status = await reader.readexactly(2)
        if auth_ver != 0x01 or status != 0x00:
            raise RuntimeError(f"SOCKS5 username/password auth failed (status={status})")
        return

    raise RuntimeError(f"Upstream SOCKS5 rejected auth methods (method={method})")


async def socks5_connect_raw(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    raw_target: bytes,
) -> None:
    """Send SOCKS5 CONNECT with pre-encoded ATYP+ADDR+PORT and verify reply."""
    writer.write(bytes([SOCKS5_VER, CMD_CONNECT, 0x00]) + raw_target)
    await writer.drain()

    hdr = await reader.readexactly(3)
    if hdr[0] != SOCKS5_VER:
        raise RuntimeError(f"Invalid SOCKS5 reply version: {hdr[0]}")
    if hdr[1] != REP_SUCCEEDED:
        raise RuntimeError(f"Upstream SOCKS5 CONNECT failed (rep={hdr[1]})")
    # Drain BND.ADDR + BND.PORT
    await read_socks5_address(reader)


async def http_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
) -> None:
    """Tunnel through an HTTP proxy using CONNECT."""
    host_hdr = f"[{target_host}]" if ":" in target_host else target_host
    req = (
        f"CONNECT {host_hdr}:{target_port} HTTP/1.1\r\n"
        f"Host: {host_hdr}:{target_port}\r\n"
        f"Proxy-Connection: Keep-Alive\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()

    status_line = await reader.readline()
    if not status_line:
        raise RuntimeError("Front HTTP proxy closed connection during CONNECT")
    parts = status_line.decode("latin-1", errors="replace").split()
    if len(parts) < 2 or not parts[1].startswith("2"):
        raise RuntimeError(f"Front HTTP proxy rejected CONNECT: {status_line.decode('latin-1', errors='replace').strip()}")

    while True:
        line = await reader.readline()
        if not line or line in (b"\r\n", b"\n"):
            break


class KillSwitchProxy:
    def __init__(self, cfg: dict):
        self.listen_host: str = cfg.get("listen_host", "127.0.0.1")
        if self.listen_host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("For safety, listen_host must be localhost/127.0.0.1")
        self.listen_port: int = int(cfg.get("listen_port", 18888))

        front = cfg["front_proxy"]
        self.front_type: str = front.get("type", "socks5").lower()
        if self.front_type not in ("socks5", "http"):
            raise ValueError("front_proxy.type must be 'socks5' or 'http'")
        self.front_host: str = front["host"]
        self.front_port: int = int(front["port"])
        self.front_user: str = front.get("username", "")
        self.front_pass: str = front.get("password", "")

        res = cfg["residential_proxy"]
        self.res_host: str = res["host"]
        self.res_port: int = int(res["port"])
        self.res_user: str = res.get("username", "")
        self.res_pass: str = res.get("password", "")

        ks = cfg.get("killswitch", {})
        self.connect_timeout: float = float(ks.get("connect_timeout_sec", 12))
        self.check_interval: float = float(ks.get("check_interval_sec", 15))
        self.max_failures: int = int(ks.get("max_consecutive_failures", 2))
        self.auto_recover: bool = bool(ks.get("auto_recover", True))
        self.notify: bool = bool(ks.get("macos_notifications", True))

        raw_expected = ks.get("expected_exit_ip", "")
        if isinstance(raw_expected, str):
            self.expected_ips: Set[str] = {raw_expected.strip()} if raw_expected.strip() else set()
        elif isinstance(raw_expected, list):
            self.expected_ips = {str(x).strip() for x in raw_expected if str(x).strip()}
        else:
            self.expected_ips = set()

        self.check_endpoints: List[Tuple[str, int, str]] = [
            ("checkip.amazonaws.com", 80, "/"),
            ("api.ipify.org", 80, "/"),
            ("1.1.1.1", 80, "/cdn-cgi/trace"),
        ]

        # Fail-closed state: if expected_ips is set, start blocked until first check passes!
        self.tripped: bool = bool(self.expected_ips)
        self.trip_reason: str = "等待首次出口 IP 校验..." if self.tripped else ""
        self.consecutive_failures: int = 0
        self.last_exit_ip: Optional[str] = None
        self.active_writers: Set[asyncio.StreamWriter] = set()
        self._stop_event = asyncio.Event()

    async def open_chained_tunnel(self, raw_target: bytes) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """
        Establish the 2-hop tunnel:
          Front Proxy (Shadowrocket) -> Residential SOCKS5 Proxy -> Target.
        There is NO direct-connect code path anywhere in this function.
        """
        # Hop 1: Connect to Front Proxy (Shadowrocket local share port)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.front_host, self.front_port),
            timeout=self.connect_timeout,
        )
        try:
            if self.front_type == "socks5":
                await asyncio.wait_for(
                    socks5_handshake(reader, writer, self.front_user, self.front_pass),
                    timeout=self.connect_timeout,
                )
                res_target = encode_socks5_address(self.res_host, self.res_port)
                await asyncio.wait_for(
                    socks5_connect_raw(reader, writer, res_target),
                    timeout=self.connect_timeout,
                )
            else:
                await asyncio.wait_for(
                    http_connect(reader, writer, self.res_host, self.res_port),
                    timeout=self.connect_timeout,
                )

            # Hop 2: Handshake & CONNECT on Residential SOCKS5 Proxy through Hop 1's stream
            await asyncio.wait_for(
                socks5_handshake(reader, writer, self.res_user, self.res_pass),
                timeout=self.connect_timeout,
            )
            await asyncio.wait_for(
                socks5_connect_raw(reader, writer, raw_target),
                timeout=self.connect_timeout,
            )
            return reader, writer
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

    async def probe_exit_ip(self) -> str:
        """Query public exit IP strictly through the 2-hop chain."""
        last_err: Optional[Exception] = None
        for host, port, path in self.check_endpoints:
            writer: Optional[asyncio.StreamWriter] = None
            try:
                raw_target = encode_socks5_address(host, port)
                reader, writer = await self.open_chained_tunnel(raw_target)
                req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: curl/8.0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()

                data = await asyncio.wait_for(reader.read(4096), timeout=self.connect_timeout)
                text = data.decode("utf-8", errors="replace")
                if "\r\n\r\n" not in text:
                    raise RuntimeError("Malformed HTTP response from IP check endpoint")
                body = text.split("\r\n\r\n", 1)[1].strip()

                ip_candidate = ""
                if path == "/cdn-cgi/trace":
                    for line in body.splitlines():
                        if line.startswith("ip="):
                            ip_candidate = line.split("=", 1)[1].strip()
                            break
                else:
                    ip_candidate = body.splitlines()[0].strip()

                # Validate parsed IP
                ipaddress.ip_address(ip_candidate)
                return ip_candidate
            except Exception as e:
                last_err = e
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

        raise RuntimeError(f"All exit-IP probes failed: {last_err}")

    def _trip(self, reason: str) -> None:
        was_tripped = self.tripped
        self.tripped = True
        self.trip_reason = reason
        killed = 0
        for w in list(self.active_writers):
            try:
                w.close()
                killed += 1
            except Exception:
                pass
        self.active_writers.clear()
        if not was_tripped:
            log.error("🚨 断线保护已熔断！原因: %s（已强制切断 %d 条活跃连接）", reason, killed)
            if self.notify:
                notify_macos("Proxy Kill Switch 已熔断", f"{reason}，已切断浏览器网络防止直连")

    def _recover(self, ip: str) -> None:
        was_tripped = self.tripped
        self.tripped = False
        self.trip_reason = ""
        self.consecutive_failures = 0
        if was_tripped:
            log.info("✅ 链路校验通过（出口 IP: %s），已放行流量", ip)
            if self.notify:
                notify_macos("Proxy Kill Switch 已恢复", f"出口 IP 校验正常: {ip}")

    async def health_check_loop(self) -> None:
        """Background loop verifying chain liveness and expected exit IP."""
        while not self._stop_event.is_set():
            try:
                ip = await self.probe_exit_ip()
                self.last_exit_ip = ip

                if self.expected_ips and ip not in self.expected_ips:
                    # Immediate trip on IP mismatch — do not wait for max_failures!
                    self._trip(f"出口 IP 异常: 检测到 {ip}，不在白名单 {sorted(self.expected_ips)} 中")
                else:
                    if self.tripped:
                        if self.auto_recover or self.trip_reason.startswith("等待首次"):
                            self._recover(ip)
                    else:
                        self.consecutive_failures = 0
                        log.debug("健康检查正常，出口 IP: %s", ip)
            except Exception as e:
                self.consecutive_failures += 1
                log.warning(
                    "链路探测失败 (%d/%d): %s",
                    self.consecutive_failures,
                    self.max_failures,
                    e,
                )
                if self.consecutive_failures >= self.max_failures:
                    self._trip(f"链路连续 {self.consecutive_failures} 次探测失败")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.check_interval)
            except asyncio.TimeoutError:
                pass

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            first = await asyncio.wait_for(client_reader.readexactly(1), timeout=10)
            if first[0] == SOCKS5_VER:
                await self._handle_socks5_client(client_reader, client_writer)
            else:
                await self._handle_http_connect_client(first, client_reader, client_writer)
        except Exception:
            pass
        finally:
            self.active_writers.discard(client_writer)
            if upstream_writer is not None:
                self.active_writers.discard(upstream_writer)
            try:
                client_writer.close()
            except Exception:
                pass

    async def _handle_socks5_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        nmethods_b = await asyncio.wait_for(client_reader.readexactly(1), timeout=10)
        methods = await asyncio.wait_for(client_reader.readexactly(nmethods_b[0]), timeout=10)
        if AUTH_NONE not in methods:
            client_writer.write(bytes([SOCKS5_VER, AUTH_NO_ACCEPTABLE]))
            await client_writer.drain()
            return

        client_writer.write(bytes([SOCKS5_VER, AUTH_NONE]))
        await client_writer.drain()

        req_hdr = await asyncio.wait_for(client_reader.readexactly(3), timeout=10)
        ver, cmd, _rsv = req_hdr[0], req_hdr[1], req_hdr[2]
        if ver != SOCKS5_VER:
            return

        try:
            _atyp, target_host, target_port, raw_target = await asyncio.wait_for(
                read_socks5_address(client_reader), timeout=10
            )
        except ValueError:
            client_writer.write(bytes([SOCKS5_VER, REP_ATYP_NOT_SUPPORTED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
            await client_writer.drain()
            return

        # Block UDP ASSOCIATE and BIND to prevent UDP/WebRTC leaks
        if cmd != CMD_CONNECT:
            log.debug("拒绝非 TCP CONNECT 请求 (cmd=%d) -> %s:%d", cmd, target_host, target_port)
            client_writer.write(bytes([SOCKS5_VER, REP_CMD_NOT_SUPPORTED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
            await client_writer.drain()
            return

        if self.tripped:
            log.warning("拦截连接 %s:%d（断线保护熔断中: %s）", target_host, target_port, self.trip_reason)
            client_writer.write(bytes([SOCKS5_VER, REP_NOT_ALLOWED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
            await client_writer.drain()
            return

        try:
            up_reader, up_writer = await self.open_chained_tunnel(raw_target)
        except Exception as e:
            log.warning("链式连接失败 %s:%d -> %s", target_host, target_port, e)
            client_writer.write(bytes([SOCKS5_VER, REP_CONN_REFUSED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
            await client_writer.drain()
            return

        self.active_writers.add(client_writer)
        self.active_writers.add(up_writer)
        try:
            client_writer.write(bytes([SOCKS5_VER, REP_SUCCEEDED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
            await client_writer.drain()
            await asyncio.gather(
                self._pipe(client_reader, up_writer),
                self._pipe(up_reader, client_writer),
            )
        finally:
            self.active_writers.discard(client_writer)
            self.active_writers.discard(up_writer)
            try:
                up_writer.close()
            except Exception:
                pass

    async def _handle_http_connect_client(
        self,
        first_byte: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        rest = await asyncio.wait_for(client_reader.readline(), timeout=10)
        request_line = (first_byte + rest).decode("latin-1", errors="replace").strip()
        parts = request_line.split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            client_writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            await client_writer.drain()
            return

        # Drain HTTP headers
        while True:
            line = await asyncio.wait_for(client_reader.readline(), timeout=10)
            if not line or line in (b"\r\n", b"\n"):
                break

        target = parts[1]
        if target.startswith("["):
            # IPv6 literal [addr]:port
            host_part, _, port_part = target[1:].partition("]:")
            target_host, target_port = host_part, int(port_part)
        else:
            host_part, _, port_part = target.rpartition(":")
            target_host, target_port = host_part, int(port_part or "443")

        if self.tripped:
            log.warning("拦截 HTTP CONNECT %s:%d（断线保护熔断中: %s）", target_host, target_port, self.trip_reason)
            client_writer.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            await client_writer.drain()
            return

        try:
            raw_target = encode_socks5_address(target_host, target_port)
            up_reader, up_writer = await self.open_chained_tunnel(raw_target)
        except Exception as e:
            log.warning("链式连接失败 %s:%d -> %s", target_host, target_port, e)
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            await client_writer.drain()
            return

        self.active_writers.add(client_writer)
        self.active_writers.add(up_writer)
        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            await asyncio.gather(
                self._pipe(client_reader, up_writer),
                self._pipe(up_reader, client_writer),
            )
        finally:
            self.active_writers.discard(client_writer)
            self.active_writers.discard(up_writer)
            try:
                up_writer.close()
            except Exception:
                pass

    async def run_self_test(self) -> int:
        """Step-by-step diagnostic test for Hop 1, Hop 2, and Exit IP."""
        print("=" * 56)
        print("🔍 开始诊断 2 跳链式断线保护代理")
        print("=" * 56)

        # Step 1: Test Hop 1 (Shadowrocket local share port)
        print(f"[1/3] 检查前置代理 ({self.front_type.upper()} {self.front_host}:{self.front_port})...")
        try:
            r, w = await asyncio.wait_for(
                asyncio.open_connection(self.front_host, self.front_port),
                timeout=5,
            )
            w.close()
            await w.wait_closed()
            print("  ✅ 前置代理端口连通正常")
        except Exception as e:
            print(f"  ❌ 无法连接前置代理 {self.front_host}:{self.front_port}: {e}")
            print("  👉 请检查小火箭是否已开启，且『设置 -> 代理 -> 代理共享』已打开并核对端口号。")
            return 1

        # Step 2 & 3: Test full chain & exit IP
        print(f"[2/3] 通过前置代理连接住宅 SOCKS5 ({self.res_host}:{self.res_port}) 并探测出口 IP...")
        try:
            ip = await self.probe_exit_ip()
            print(f"  ✅ 链式代理连通成功！当前真实出口 IP: {ip}")
        except Exception as e:
            print(f"  ❌ 链式代理失败: {e}")
            print("  👉 排查建议：")
            print("     1) 核对 config.json 中住宅 IP、端口、账号、密码是否正确；")
            print("     2) 确认小火箭里已为该住宅 IP 添加代理规则（确保通过前置机场节点转发，而不是直连）；")
            print("     3) 如果 front_proxy.type 是 socks5 报握手失败，可改为 http 再试。")
            return 2

        print("[3/3] 检查出口 IP 白名单配置...")
        if not self.expected_ips:
            print(f"  ⚠️  expected_exit_ip 当前为空。建议把 \"{ip}\" 填进 config.json 的 expected_exit_ip 以启用严格 IP 校验。")
        elif ip in self.expected_ips:
            print(f"  ✅ 出口 IP ({ip}) 匹配白名单！")
        else:
            print(f"  ❌ 出口 IP ({ip}) 不在白名单 {sorted(self.expected_ips)} 中！运行时会触发熔断。")
            return 3

        print("=" * 56)
        print("🎉 诊断全部通过！现在可以运行代理并在指纹浏览器中填入:")
        print(f"   SOCKS5 -> {self.listen_host}:{self.listen_port} (无账号密码)")
        print("=" * 56)
        return 0

    async def serve(self) -> None:
        server = await asyncio.start_server(
            self.handle_client,
            host=self.listen_host,
            port=self.listen_port,
        )
        log.info(
            "🚀 断线保护代理已启动: %s:%d (支持 SOCKS5 / HTTP CONNECT)",
            self.listen_host,
            self.listen_port,
        )
        log.info(
            "🔗 强制链路: %s:%d (%s) -> 住宅 SOCKS5 %s:%d（无直连分支）",
            self.front_host,
            self.front_port,
            self.front_type,
            self.res_host,
            self.res_port,
        )
        if self.expected_ips:
            log.info("🛡️  严格出口 IP 白名单: %s（启动先校验，通过后放行）", sorted(self.expected_ips))
        else:
            log.warning("⚠️  未设置 expected_exit_ip：仍保持 100% 强制双跳防直连，但建议填入住宅 IP 启用白名单校验")

        checker_task = asyncio.create_task(self.health_check_loop())
        try:
            async with server:
                await self._stop_event.wait()
        finally:
            checker_task.cancel()
            try:
                await checker_task
            except asyncio.CancelledError:
                pass
            for w in list(self.active_writers):
                try:
                    w.close()
                except Exception:
                    pass
            log.info("🛑 断线保护代理已停止（所有连接已切断）")

    def request_stop(self) -> None:
        self._stop_event.set()


def load_config(path: Path) -> dict:
    if not path.exists():
        log.error("找不到配置文件: %s", path)
        sys.exit(1)
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    default_cfg = Path(__file__).resolve().parent / "config.json"
    parser = argparse.ArgumentParser(description="Fail-Closed Chained Proxy & Kill Switch")
    parser.add_argument("-c", "--config", type=Path, default=default_cfg, help="Path to config.json")
    parser.add_argument("--test", action="store_true", help="Run diagnostic test and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    if args.verbose:
        log.setLevel(logging.DEBUG)

    cfg = load_config(args.config)
    proxy = KillSwitchProxy(cfg)

    if args.test:
        rc = asyncio.run(proxy.run_self_test())
        sys.exit(rc)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, proxy.request_stop)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(proxy.serve())
    finally:
        loop.close()


if __name__ == "__main__":
    main()
