#!/usr/bin/env python3
"""agy-proxy — Linux 版 Antigravity / agy CLI 免 TUN 独立代理启动与检测工具。

参考 WhiteBr1ck/agy-powertools 的免 TUN 代理与直启架构，专为 Linux 设计（零外部依赖，仅使用 Python 3 标准库）：
  - 支持 HTTP / HTTPS / SOCKS5 / SOCKS5H 代理（含可选用户名密码与 IPv6）
  - 自动检测本机代理：GNOME / Deepin (DDE) / KDE 系统代理、WSL2 宿主代理、环境变量、常见本地代理端口
  - 端到端连通性测试：TCP 端口 + HTTP CONNECT / HTTPS CONNECT / SOCKS5 协议握手 + TLS/HTTP 目标探测
  - 强制 HTTP/1.1（注入 GODEBUG=http2client=0，缓解 Go 后端经代理停顿后的 Post: EOF 断连）
  - agy CLI 自动带代理运行（直跑 / env 导出 / ~/.local/bin/agy -> agy.real 无感 wrapper）
  - Linux 桌面直启：自动发现 Antigravity 桌面端，清洗 Electron 环境，注入代理环境变量与 Chromium --proxy-server 参数，
    并支持生成/移除 .desktop 应用菜单与桌面直启快捷方式

用法:
    ./agy-proxy.py [status]                         # 查看当前代理配置、环境与安装状态
    ./agy-proxy.py detect [--save] [--json]         # 自动检测本机代理并测试连通性
    ./agy-proxy.py test [PROXY_URL] [--json]        # 测试指定或已配置代理的连通性
    ./agy-proxy.py config [--proxy URL] [选项...]    # 配置并持久化代理设置
    ./agy-proxy.py env [--auto] [--unset]           # 输出 eval 可用的 shell 代理环境变量
    ./agy-proxy.py agy [-- <agy 参数...>]            # 带独立代理直接启动 agy CLI
    ./agy-proxy.py desktop [--restart] [--dry-run]  # 带独立代理直启 Linux Antigravity 桌面端
    ./agy-proxy.py install-desktop [--desktop-shortcut]
    ./agy-proxy.py uninstall-desktop
    ./agy-proxy.py install-wrapper [--bin-dir DIR]
    ./agy-proxy.py uninstall-wrapper [--bin-dir DIR]
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import configparser
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote, urlsplit

TOOL_VERSION = "1.0.0"

DEFAULT_VERIFY_URL = "https://daily-cloudcode-pa.googleapis.com/"
DEFAULT_PROXY_BYPASS = "localhost,127.0.0.1,::1"
REQUIRED_LOOPBACK = ("localhost", "127.0.0.1", "::1")
COMMON_PROXY_PORTS = (7897, 7890, 10808, 10809, 1080, 20171)

ALLOWED_PROTOCOLS = frozenset(("http", "https", "socks5", "socks5h"))
ENV_PROXY_KEYS = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
)
PROXY_ENV_ALL_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)
SOURCE_RANK = {"system": 0, "env": 1, "port": 2}
# 同一来源/混合端口同时支持 HTTP 与 SOCKS5 时优先推荐 http://：
# Go grpc-go 与 websocket httpProxyDialer 仅原生支持 HTTP CONNECT，且由代理解析远程 DNS。
PROTOCOL_RANK = {"http": 0, "https": 1, "socks5h": 2, "socks5": 3}
WIN_INET_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

UNSAFE_URL_RE = re.compile(r"[\x00-\x1f\x7f\s'\"`\\;$|&<>]")
UNSAFE_BYPASS_RE = re.compile(r"[\x00-\x1f\x7f'\"`\\$|&<>]")

SCRUB_GUI_ENV_EXACT = frozenset((
    "ELECTRON_RUN_AS_NODE",
    "NODE_OPTIONS",
    "NODE_USE_ENV_PROXY",
    "ANTIGRAVITY_LS_ADDRESS",
    "ANTIGRAVITY_CSRF_TOKEN",
    "ANTIGRAVITY_AGENTAPI_EXE",
))
SCRUB_GUI_ENV_PREFIXES = (
    "ANTIGRAVITY_SIDECAR_",
    "AGY_PROXY_",
    "AGY_RELAUNCH_",
    "AGY_ONBOARDING_",
)

MANAGED_SPEC_ENV = "HAKIMI_PROXY_SPEC"
DESKTOP_ENTRY_NAME = "antigravity-proxy.desktop"
DESKTOP_SHORTCUT_NAME = "Antigravity (Proxy).desktop"
DESKTOP_MANAGED_MARKER = "X-Agy-Proxy-Managed=true"
WRAPPER_MARKER = "# agy-proxy-wrapper"
DEBUG_FLAG = "--remote-debugging-port=0"


# ---------------------------------------------------------------------------
# URL / Bypass 校验与规范化
# ---------------------------------------------------------------------------


def default_port_for_scheme(scheme):
    if scheme == "https":
        return 443
    if scheme in ("socks5", "socks5h"):
        return 1080
    return 80


def format_host(host):
    clean = str(host or "").strip("[]")
    return f"[{clean}]" if ":" in clean else clean


def canonical_host(host):
    clean = str(host or "").strip("[]").lower()
    return "127.0.0.1" if clean == "localhost" else clean


def normalize_proxy_url(raw, *, default_protocol="", allow_socks_alias=False):
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or len(val) > 256 or UNSAFE_URL_RE.search(val):
        return None

    if "://" in val:
        if allow_socks_alias and val.lower().startswith("socks://"):
            val = "socks5://" + val[8:]
    else:
        if not default_protocol or "?" in val or "#" in val:
            return None
        proto = default_protocol.rstrip(":/")
        val = f"{proto}://{val}"

    try:
        parsed = urlsplit(val)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_PROTOCOLS:
        return None
    if parsed.path and parsed.path != "/":
        return None
    if parsed.query or parsed.fragment:
        return None

    host = (parsed.hostname or "").lower()
    if not host or host in ("0.0.0.0", "::"):
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    auth = ""
    if parsed.username is not None or parsed.password is not None:
        user = parsed.username or ""
        if parsed.password is not None and parsed.password != "":
            auth = f"{user}:{parsed.password}@"
        elif user:
            auth = f"{user}@"

    port_suffix = f":{port}" if port is not None else ""
    return f"{scheme}://{auth}{format_host(host)}{port_suffix}"


def parse_normalized_proxy(normalized_url):
    parsed = urlsplit(normalized_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else default_port_for_scheme(scheme)
    return {
        "url": normalized_url,
        "protocol": scheme,
        "host": host,
        "port": port,
        "username": unquote(parsed.username) if parsed.username else "",
        "password": unquote(parsed.password) if parsed.password else "",
    }


def mask_proxy_url(raw):
    val = str(raw or "").strip()
    if not val:
        return ""
    norm = normalize_proxy_url(val)
    candidate = norm or val
    try:
        parsed = urlsplit(candidate)
        if parsed.username is None and parsed.password is None:
            return norm or val
        host = format_host(parsed.hostname or "")
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        if norm:
            return f"{parsed.scheme.lower()}://***@{host}{port_suffix}"
        path = "" if parsed.path in ("", "/") else parsed.path
        query = f"?{parsed.query}" if parsed.query else ""
        frag = f"#{parsed.fragment}" if parsed.fragment else ""
        return f"{parsed.scheme.lower()}://***@{host}{port_suffix}{path}{query}{frag}"
    except ValueError:
        return re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/?#]+@", r"\1***@", val)


def normalize_proxy_bypass(raw):
    if raw is None:
        raw = ""
    if not isinstance(raw, str) or len(raw) > 512 or UNSAFE_BYPASS_RE.search(raw):
        return None
    seen = set()
    ordered = []

    def push(item):
        clean = "::1" if item == "[::1]" else item
        key = clean.lower()
        if not clean or key in seen:
            return
        seen.add(key)
        ordered.append(clean)

    for req in REQUIRED_LOOPBACK:
        push(req)
    for token in re.split(r"[,;\s]+", raw):
        token = token.strip()
        if token:
            push(token)

    combined = ",".join(ordered)
    if len(combined) > 480:
        return None
    return combined


def build_proxy_spec(url, *, bypass=DEFAULT_PROXY_BYPASS, force_http1=True, enabled=True):
    norm_url = normalize_proxy_url(url) if url else None
    norm_bypass = normalize_proxy_bypass(bypass) or DEFAULT_PROXY_BYPASS
    is_enabled = bool(enabled and norm_url)
    final_url = norm_url or ""
    h1 = bool(force_http1)
    spec_key = f"{final_url}|{norm_bypass}|{'h1' if h1 else 'auto'}" if is_enabled else ""
    return {
        "enabled": is_enabled,
        "url": final_url,
        "display_url": mask_proxy_url(final_url),
        "bypass": norm_bypass,
        "force_http1": h1,
        "spec_key": spec_key,
    }


def chromium_proxy_args(spec):
    if not spec or not spec.get("enabled") or not spec.get("url"):
        return []
    parsed = urlsplit(spec["url"])
    # Chromium 不识别 socks5h://，其 socks5:// 默认通过代理解析远程 DNS；
    # 同时剥离凭据，避免明文密码暴露在命令行参数中（Go 后端仍从环境变量读取完整凭据）。
    scheme = "socks5" if parsed.scheme.lower() == "socks5h" else parsed.scheme.lower()
    host = format_host((parsed.hostname or "").lower())
    port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    server = f"{scheme}://{host}{port_suffix}"
    bypass_items = [
        "[::1]" if item == "::1" else item
        for item in (spec.get("bypass") or DEFAULT_PROXY_BYPASS).split(",")
        if item.strip()
    ]
    return [
        f"--proxy-server={server}",
        f"--proxy-bypass-list={';'.join(bypass_items)}",
    ]


def merge_godebug_http1(existing, enable):
    tokens = [t.strip() for t in str(existing or "").split(",") if t.strip()]
    if enable:
        if "http2client=0" not in tokens:
            tokens.append("http2client=0")
        return ",".join(tokens)
    remaining = [t for t in tokens if t != "http2client=0"]
    return ",".join(remaining)


def build_proxy_env_updates(spec, base_godebug=""):
    if not spec or not spec.get("enabled") or not spec.get("url"):
        return {}
    updates = {
        "HTTP_PROXY": spec["url"],
        "HTTPS_PROXY": spec["url"],
        "ALL_PROXY": spec["url"],
        "http_proxy": spec["url"],
        "https_proxy": spec["url"],
        "all_proxy": spec["url"],
        "NO_PROXY": spec["bypass"],
        "no_proxy": spec["bypass"],
        MANAGED_SPEC_ENV: spec["spec_key"],
    }
    if spec.get("force_http1"):
        updates["GODEBUG"] = merge_godebug_http1(base_godebug, True)
    return updates


def build_target_env(base_env, spec, *, for_desktop=False):
    env = dict(base_env or {})
    if for_desktop:
        for key in list(env.keys()):
            upper = key.upper()
            if upper in SCRUB_GUI_ENV_EXACT or any(upper.startswith(p) for p in SCRUB_GUI_ENV_PREFIXES):
                env.pop(key, None)

    if spec and spec.get("enabled") and spec.get("url"):
        existing_godebug = env.get("GODEBUG", "")
        updates = build_proxy_env_updates(spec, existing_godebug)
        env.update(updates)
        if not spec.get("force_http1") and existing_godebug:
            cleaned = merge_godebug_http1(existing_godebug, False)
            if cleaned:
                env["GODEBUG"] = cleaned
            else:
                env.pop("GODEBUG", None)
        return env

    if env.get(MANAGED_SPEC_ENV):
        for key in PROXY_ENV_ALL_KEYS:
            env.pop(key, None)
        env.pop(MANAGED_SPEC_ENV, None)
        cleaned = merge_godebug_http1(env.get("GODEBUG", ""), False)
        if cleaned:
            env["GODEBUG"] = cleaned
        else:
            env.pop("GODEBUG", None)
    return env


def sanitize_proxy_env_for_display(env_map, raw_url="", display_url=""):
    out = {}
    for k, v in (env_map or {}).items():
        if k in ENV_PROXY_KEYS:
            out[k] = mask_proxy_url(v)
        elif k == MANAGED_SPEC_ENV and raw_url and display_url and raw_url != display_url:
            out[k] = str(v).replace(raw_url, display_url)
        else:
            out[k] = v
    return out


# ---------------------------------------------------------------------------
# 协议级连通性测试（HTTP / HTTPS / SOCKS5 / SOCKS5H + 端到端 TLS HEAD）
# ---------------------------------------------------------------------------


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("代理提前断开了连接")
        buf.extend(chunk)
    return bytes(buf)


def _recv_http_headers(sock, max_bytes=8192):
    # 逐字节读至 \r\n\r\n，避免把后续 TLS 握手字节预读走导致隧道错位。
    buf = bytearray()
    while len(buf) < max_bytes:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("代理提前断开了连接")
        buf.extend(ch)
        if len(buf) >= 4 and buf[-4:] == b"\r\n\r\n":
            return bytes(buf)
    raise ValueError("代理响应头过大")


def _build_socks5_connect_packet(target_host, target_port):
    clean = str(target_host or "").strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        ip = None

    if isinstance(ip, ipaddress.IPv4Address):
        return b"\x05\x01\x00\x01" + ip.packed + struct.pack("!H", target_port)
    if isinstance(ip, ipaddress.IPv6Address):
        return b"\x05\x01\x00\x04" + ip.packed + struct.pack("!H", target_port)

    host_bytes = clean.encode("ascii")
    if len(host_bytes) > 255:
        raise ValueError("目标域名过长")
    return bytes((0x05, 0x01, 0x00, 0x03, len(host_bytes))) + host_bytes + struct.pack("!H", target_port)


def _make_ssl_context(ca_file=None):
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _open_http_connect_tunnel(proxy_info, target_host, target_port, timeout_s, ca_file=None):
    host, port = proxy_info["host"], proxy_info["port"]
    sock = socket.create_connection((host, port), timeout=timeout_s)
    sock.settimeout(timeout_s)
    try:
        if proxy_info["protocol"] == "https":
            ctx = _make_ssl_context(ca_file)
            sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.settimeout(timeout_s)

        target_authority = f"{format_host(target_host)}:{target_port}"
        lines = [
            f"CONNECT {target_authority} HTTP/1.1",
            f"Host: {target_authority}",
            "Proxy-Connection: keep-alive",
        ]
        if proxy_info["username"] or proxy_info["password"]:
            creds = f"{proxy_info['username']}:{proxy_info['password']}".encode("utf-8")
            lines.append("Proxy-Authorization: Basic " + base64.b64encode(creds).decode("ascii"))
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))

        raw_headers = _recv_http_headers(sock)
        status_line = raw_headers.split(b"\r\n", 1)[0].decode("latin1", "replace").strip()
        m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line, re.IGNORECASE)
        if not m:
            raise ValueError(f"代理响应异常：{status_line[:64]}")
        code = int(m.group(1))
        if 200 <= code < 300:
            return sock, code
        if code == 407:
            err = PermissionError("代理需要身份验证（HTTP 407）")
            err.status_code = 407
            err.needs_auth = True
            raise err
        err = ConnectionError(f"代理拒绝转发目标地址（HTTP {code}）")
        err.status_code = code
        raise err
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _open_socks5_tunnel(proxy_info, target_host, target_port, timeout_s):
    host, port = proxy_info["host"], proxy_info["port"]
    has_auth = bool(proxy_info["username"] or proxy_info["password"])
    sock = socket.create_connection((host, port), timeout=timeout_s)
    sock.settimeout(timeout_s)
    try:
        greeting = b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"
        sock.sendall(greeting)
        ver, method = _recv_exact(sock, 2)
        if ver != 0x05:
            raise ValueError("目标端口不是有效的 SOCKS5 代理")
        if method == 0x02:
            if not has_auth:
                err = PermissionError("SOCKS5 代理需要用户名密码认证")
                err.needs_auth = True
                raise err
            u = proxy_info["username"].encode("utf-8")
            p = proxy_info["password"].encode("utf-8")
            if len(u) > 255 or len(p) > 255:
                raise ValueError("SOCKS5 认证凭据过长")
            sock.sendall(bytes((0x01, len(u))) + u + bytes((len(p),)) + p)
            _aver, auth_status = _recv_exact(sock, 2)
            if auth_status != 0x00:
                err = PermissionError("SOCKS5 代理认证失败")
                err.needs_auth = True
                raise err
        elif method != 0x00:
            err = PermissionError("SOCKS5 代理需要认证或不支持当前认证方式")
            err.needs_auth = True
            raise err

        sock.sendall(_build_socks5_connect_packet(target_host, target_port))
        rver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if rver != 0x05:
            raise ValueError("SOCKS5 代理返回格式异常")
        if rep != 0x00:
            raise ConnectionError(f"SOCKS5 转发失败（错误码 0x{rep:02x}）")
        if atyp == 0x01:
            _recv_exact(sock, 6)
        elif atyp == 0x04:
            _recv_exact(sock, 18)
        elif atyp == 0x03:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        else:
            raise ValueError(f"SOCKS5 返回未知地址类型 0x{atyp:02x}")
        return sock, 200
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _tls_over_tls_head(outer_ssl_sock, target_host, target_port, target_path, ctx, deadline):
    """通过 ssl.MemoryBIO 在 HTTPS 代理的 TLS 隧道内执行目标站点的 TLS 握手与 HEAD 请求。"""
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=target_host)

    def flush_out():
        data = out_bio.read()
        if data:
            outer_ssl_sock.sendall(data)

    def pump_in():
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise socket.timeout("TLS 握手超时")
        outer_ssl_sock.settimeout(rem)
        chunk = outer_ssl_sock.recv(4096)
        if not chunk:
            in_bio.write_eof()
        else:
            in_bio.write(chunk)

    while True:
        try:
            ssl_obj.do_handshake()
            flush_out()
            break
        except ssl.SSLWantReadError:
            flush_out()
            pump_in()
        except ssl.SSLWantWriteError:
            flush_out()

    host_header = target_host if target_port == 443 else f"{format_host(target_host)}:{target_port}"
    req = (
        f"HEAD {target_path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: agy-proxy/{TOOL_VERSION}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin1")
    view = memoryview(req)
    sent = 0
    while sent < len(req):
        try:
            n = ssl_obj.write(view[sent:])
            sent += n
            flush_out()
        except ssl.SSLWantReadError:
            flush_out()
            pump_in()
        except ssl.SSLWantWriteError:
            flush_out()

    resp = bytearray()
    while b"\r\n" not in resp and len(resp) < 4096:
        try:
            chunk = ssl_obj.read(1024)
            if not chunk:
                break
            resp.extend(chunk)
        except ssl.SSLWantReadError:
            flush_out()
            pump_in()
        except ssl.SSLWantWriteError:
            flush_out()
    return bytes(resp)


def _send_https_head_on_tunnel(tunnel_sock, target_host, target_port, target_path, deadline, ca_file=None):
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise socket.timeout("连接超时")
    ctx = _make_ssl_context(ca_file)
    if isinstance(tunnel_sock, ssl.SSLSocket):
        raw_resp = _tls_over_tls_head(tunnel_sock, target_host, target_port, target_path, ctx, deadline)
    else:
        tunnel_sock.settimeout(rem)
        tls_sock = ctx.wrap_socket(tunnel_sock, server_hostname=target_host)
        try:
            rem = max(0.05, deadline - time.monotonic())
            tls_sock.settimeout(rem)
            host_header = target_host if target_port == 443 else f"{format_host(target_host)}:{target_port}"
            req = (
                f"HEAD {target_path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"User-Agent: agy-proxy/{TOOL_VERSION}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("latin1")
            tls_sock.sendall(req)
            raw_resp = bytearray()
            while b"\r\n" not in raw_resp and len(raw_resp) < 4096:
                chunk = tls_sock.recv(1024)
                if not chunk:
                    break
                raw_resp.extend(chunk)
            raw_resp = bytes(raw_resp)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

    status_line = raw_resp.split(b"\r\n", 1)[0].decode("latin1", "replace").strip()
    m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line, re.IGNORECASE)
    if not m:
        raise ValueError(f"目标响应异常：{status_line[:64]}")
    return int(m.group(1))


def is_tcp_port_open(host, port, timeout_s=0.25):
    try:
        with socket.create_connection((host, port), timeout=max(0.05, timeout_s)):
            return True
    except OSError:
        return False


def probe_proxy(raw_url, *, verify_url=DEFAULT_VERIFY_URL, timeout_ms=4500, tunnel_only=False, ca_file=None):
    norm = normalize_proxy_url(raw_url)
    if not norm:
        return {
            "ok": False,
            "verified": False,
            "reachable": False,
            "tunnel_ok": False,
            "needs_auth": False,
            "latency_ms": 0,
            "url": "",
            "target_url": verify_url,
            "error": "代理地址无效，请使用 http://、https://、socks5:// 或 socks5h:// 开头",
        }

    target = urlsplit(verify_url)
    if target.scheme.lower() != "https" or not target.hostname:
        return {
            "ok": False,
            "verified": False,
            "reachable": False,
            "tunnel_ok": False,
            "needs_auth": False,
            "latency_ms": 0,
            "url": mask_proxy_url(norm),
            "target_url": verify_url,
            "error": "验证目标必须是有效的 https:// 地址",
        }

    proxy_info = parse_normalized_proxy(norm)
    target_host = target.hostname.lower()
    target_port = target.port or 443
    target_path = (target.path or "/") + (f"?{target.query}" if target.query else "")

    started = time.monotonic()
    timeout_s = max(0.2, timeout_ms / 1000.0)
    deadline = started + timeout_s
    tunnel_sock = None
    reachable = False
    tunnel_ok = False
    status_code = None

    try:
        if proxy_info["protocol"] in ("socks5", "socks5h"):
            tunnel_sock, status_code = _open_socks5_tunnel(proxy_info, target_host, target_port, timeout_s)
        else:
            tunnel_sock, status_code = _open_http_connect_tunnel(
                proxy_info, target_host, target_port, timeout_s, ca_file=ca_file
            )
        reachable = True
        tunnel_ok = True

        http_status = None
        if not tunnel_only:
            http_status = _send_https_head_on_tunnel(
                tunnel_sock, target_host, target_port, target_path, deadline, ca_file=ca_file
            )
            verified = 100 <= http_status < 600
        else:
            verified = True

        return {
            "ok": verified,
            "verified": verified,
            "reachable": True,
            "tunnel_ok": True,
            "needs_auth": False,
            "status_code": status_code,
            "http_status": http_status,
            "latency_ms": max(0, int(round((time.monotonic() - started) * 1000))),
            "url": mask_proxy_url(norm),
            "target_url": verify_url,
        }
    except Exception as exc:
        needs_auth = bool(getattr(exc, "needs_auth", False))
        exc_status = getattr(exc, "status_code", None)
        if isinstance(exc, (PermissionError, ValueError)) or tunnel_ok or exc_status is not None:
            reachable = True
        if isinstance(exc, socket.timeout):
            msg = f"代理连接超时（{proxy_info['host']}:{proxy_info['port']}）"
        elif isinstance(exc, ConnectionRefusedError):
            msg = f"代理端口 {proxy_info['host']}:{proxy_info['port']} 无法连接（连接被拒绝）"
        else:
            msg = str(exc) or exc.__class__.__name__
        return {
            "ok": False,
            "verified": False,
            "reachable": reachable,
            "tunnel_ok": tunnel_ok,
            "needs_auth": needs_auth,
            "status_code": exc_status or status_code,
            "http_status": None,
            "latency_ms": max(0, int(round((time.monotonic() - started) * 1000))),
            "url": mask_proxy_url(norm),
            "target_url": verify_url,
            "error": msg,
        }
    finally:
        if tunnel_sock is not None:
            try:
                tunnel_sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 本机代理自动检测（GNOME / DDE / KDE / WSL2 系统代理 + 环境变量 + 常见端口）
# ---------------------------------------------------------------------------


def _candidate_from_url(raw, source, *, default_protocol="", allow_socks_alias=False):
    norm = normalize_proxy_url(raw, default_protocol=default_protocol, allow_socks_alias=allow_socks_alias)
    if not norm:
        return None
    info = parse_normalized_proxy(norm)
    return {
        "url": info["url"],
        "display_url": mask_proxy_url(info["url"]),
        "protocol": info["protocol"],
        "host": info["host"],
        "port": info["port"],
        "source": source,
    }


def _dedup_key(cand):
    proto = "socks5" if cand["protocol"] == "socks5h" else cand["protocol"]
    return f"{proto}://{format_host(canonical_host(cand['host']))}:{cand['port']}"


def _host_port_key(host, port):
    return f"{canonical_host(host)}:{port}"


def _dedupe_candidates(items):
    seen = set()
    out = []
    for item in items:
        if not item:
            continue
        key = _dedup_key(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _unquote_gvariant(raw):
    s = str(raw or "").strip()
    if len(s) >= 2 and ((s[0] == "'" and s[-1] == "'") or (s[0] == '"' and s[-1] == '"')):
        return s[1:-1].strip()
    return s


def _run_quiet(cmd, timeout_s=1.2):
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=max(0.2, timeout_s),
            check=False,
        )
        return res.stdout if res.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_gsettings_proxy(values):
    if _unquote_gvariant(values.get("mode")).lower() != "manual":
        return []
    specs = (
        (values.get("https_host"), values.get("https_port"), "http"),
        (values.get("http_host"), values.get("http_port"), "http"),
        (values.get("socks_host"), values.get("socks_port"), "socks5"),
    )
    out = []
    for raw_host, raw_port, proto in specs:
        host = _unquote_gvariant(raw_host)
        port_str = re.sub(r"^(?:u?int(?:16|32|64))\s+", "", _unquote_gvariant(raw_port), flags=re.IGNORECASE).strip()
        if not host or not re.fullmatch(r"\d{1,5}", port_str):
            continue
        port = int(port_str)
        if not (1 <= port <= 65535):
            continue
        cand = _candidate_from_url(
            f"{host}:{port}" if "://" not in host else host,
            "system",
            default_protocol=proto,
            allow_socks_alias=True,
        )
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def _read_gsettings_schema(schema, timeout_s=1.2):
    mode = _run_quiet(["gsettings", "get", schema, "mode"], timeout_s=timeout_s)
    if _unquote_gvariant(mode).lower() != "manual":
        return []
    values = {"mode": mode}
    for sub in ("https", "http", "socks"):
        values[f"{sub}_host"] = _run_quiet(["gsettings", "get", f"{schema}.{sub}", "host"], timeout_s=timeout_s)
        values[f"{sub}_port"] = _run_quiet(["gsettings", "get", f"{schema}.{sub}", "port"], timeout_s=timeout_s)
    return parse_gsettings_proxy(values)


def parse_kde_kioslaverc(text):
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    if not parser.has_section("Proxy Settings"):
        return []
    sec = parser["Proxy Settings"]
    if str(sec.get("ProxyType", "")).strip() != "1":
        return []
    out = []
    for key, proto in (("httpsProxy", "http"), ("httpProxy", "http"), ("socksProxy", "socks5")):
        raw = str(sec.get(key, "")).strip()
        if not raw:
            continue
        # KDE kioslaverc 常见格式为 "http://127.0.0.1 7897"（空格分隔主机和端口）
        parts = raw.split()
        if len(parts) == 2 and parts[1].isdigit():
            val = f"{parts[0]}:{parts[1]}"
        else:
            val = raw
        cand = _candidate_from_url(val, "system", default_protocol=proto, allow_socks_alias=True)
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def _read_kde_proxy(home_path, env):
    cfg_base = env.get("XDG_CONFIG_HOME") or os.path.join(home_path, ".config")
    kio_path = os.path.join(cfg_base, "kioslaverc")
    if not os.path.isfile(kio_path):
        return []
    try:
        with open(kio_path, "r", encoding="utf-8", errors="replace") as fh:
            return parse_kde_kioslaverc(fh.read())
    except OSError:
        return []


def is_wsl_environment(env=None):
    env = env if env is not None else os.environ
    if env.get("WSL_DISTRO_NAME") or env.get("WSL_INTEROP"):
        return True
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="replace") as fh:
            ver = fh.read().lower()
        return "microsoft" in ver or "wsl" in ver
    except OSError:
        return False


def read_wsl_host_ip():
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh.read().splitlines()[1:]:
                cols = line.strip().split()
                if len(cols) < 4 or cols[1] != "00000000" or cols[2] == "00000000":
                    continue
                if not re.fullmatch(r"[0-9a-fA-F]{8}", cols[2]):
                    continue
                if (int(cols[3], 16) & 0x2) == 0:
                    continue
                ip = ".".join(str(int(cols[2][i:i + 2], 16)) for i in (6, 4, 2, 0))
                if not ip.startswith("127.") and ip != "0.0.0.0":
                    return ip
    except (OSError, ValueError):
        pass
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                clean = line.split("#", 1)[0].strip()
                m = re.match(r"^nameserver\s+(\d{1,3}(?:\.\d{1,3}){3})$", clean)
                if not m:
                    continue
                ip = m.group(1)
                if not ip.startswith("127.") and ip != "0.0.0.0":
                    return ip
    except OSError:
        pass
    return ""


def parse_windows_reg_proxy(output):
    text = str(output or "")
    en = re.search(r"^[ \t]+ProxyEnable[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$", text, re.IGNORECASE | re.MULTILINE)
    if not en:
        return []
    raw_en = en.group(1).strip()
    try:
        enabled = int(raw_en, 16) if raw_en.lower().startswith("0x") else int(raw_en, 10)
    except ValueError:
        return []
    if enabled != 1:
        return []
    srv = re.search(r"^[ \t]+ProxyServer[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$", text, re.IGNORECASE | re.MULTILINE)
    if not srv:
        return []
    server = srv.group(1).strip()
    if not server:
        return []
    if "=" not in server:
        cand = _candidate_from_url(server, "system", default_protocol="http", allow_socks_alias=True)
        return [cand] if cand else []

    buckets = {"https": [], "http": [], "socks": []}
    for part in server.split(";"):
        m = re.match(r"^([a-z0-9]+)\s*=\s*(.+)$", part.strip(), re.IGNORECASE)
        if not m:
            continue
        scheme = m.group(1).lower()
        if scheme in ("https", "http"):
            bucket, proto = scheme, "http"
        elif re.fullmatch(r"socks(?:5h?)?", scheme):
            bucket, proto = "socks", ("socks5h" if scheme == "socks5h" else "socks5")
        else:
            continue
        cand = _candidate_from_url(m.group(2).strip(), "system", default_protocol=proto, allow_socks_alias=True)
        if cand:
            buckets[bucket].append(cand)
    return _dedupe_candidates(buckets["https"] + buckets["http"] + buckets["socks"])


def read_system_proxy_candidates(*, env=None, home_path=None, timeout_s=1.2, wsl=None, wsl_host_ip=None):
    env = env if env is not None else os.environ
    home_path = home_path or os.path.expanduser("~")
    if env.get("AGY_PROXY_NO_SYSTEM") == "1":
        return []
    is_wsl = is_wsl_environment(env) if wsl is None else bool(wsl)
    found = []

    if is_wsl:
        host_ip = read_wsl_host_ip() if wsl_host_ip is None else wsl_host_ip
        reg_out = _run_quiet(["reg.exe", "query", WIN_INET_KEY], timeout_s=timeout_s)
        if not reg_out and os.path.isfile("/mnt/c/Windows/System32/reg.exe"):
            reg_out = _run_quiet(["/mnt/c/Windows/System32/reg.exe", "query", WIN_INET_KEY], timeout_s=timeout_s)
        for item in parse_windows_reg_proxy(reg_out):
            found.append(item)
            if host_ip and canonical_host(item["host"]) == "127.0.0.1":
                mapped = _candidate_from_url(f"{item['protocol']}://{host_ip}:{item['port']}", "system")
                if mapped:
                    found.append(mapped)
        return _dedupe_candidates(found)

    if shutil.which("gsettings"):
        # Deepin/DDE 使用 com.deepin.wrap.gnome.system.proxy，GNOME/Ubuntu 使用 org.gnome.system.proxy
        schemas = ["org.gnome.system.proxy"]
        desktop = (env.get("XDG_CURRENT_DESKTOP") or env.get("DESKTOP_SESSION") or "").lower()
        if "dde" in desktop or "deepin" in desktop:
            schemas.insert(0, "com.deepin.wrap.gnome.system.proxy")
        else:
            schemas.append("com.deepin.wrap.gnome.system.proxy")
        for schema in schemas:
            found.extend(_read_gsettings_schema(schema, timeout_s=timeout_s))

    found.extend(_read_kde_proxy(home_path, env))
    return _dedupe_candidates(found)


def read_env_proxy_candidates(env=None):
    env = env if env is not None else os.environ
    out = []
    for key in ENV_PROXY_KEYS:
        raw = env.get(key)
        if not raw or not raw.strip():
            continue
        cand = _candidate_from_url(raw, "env")
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def _compare_candidate_key(item):
    return (
        0 if item.get("verified") else 1,
        SOURCE_RANK.get(item.get("source"), 9),
        PROTOCOL_RANK.get(item.get("protocol"), 9),
        item.get("latency_ms", 999999),
        item.get("url", ""),
    )


def detect_local_proxies(
    *,
    env=None,
    home_path=None,
    verify_url=DEFAULT_VERIFY_URL,
    ports=COMMON_PROXY_PORTS,
    timeout_ms=4500,
    tcp_timeout_ms=250,
    probe_timeout_ms=3000,
    tunnel_only=False,
    ca_file=None,
):
    env = env if env is not None else os.environ
    home_path = home_path or os.path.expanduser("~")
    deadline = time.monotonic() + max(0.5, timeout_ms / 1000.0)
    wsl = is_wsl_environment(env)
    wsl_host_ip = read_wsl_host_ip() if wsl else ""
    scan_hosts = ["127.0.0.1", wsl_host_ip] if (wsl and wsl_host_ip) else ["127.0.0.1"]
    valid_ports = []
    for p in ports:
        try:
            pn = int(p)
            if 1 <= pn <= 65535 and pn not in valid_ports:
                valid_ports.append(pn)
        except (TypeError, ValueError):
            continue

    def remaining_ms():
        return max(0, int((deadline - time.monotonic()) * 1000))

    env_cands = read_env_proxy_candidates(env)
    open_endpoints = []

    with ThreadPoolExecutor(max_workers=12) as pool:
        sys_fut = pool.submit(
            read_system_proxy_candidates,
            env=env,
            home_path=home_path,
            timeout_s=min(1.5, max(0.2, remaining_ms() / 1000.0)),
            wsl=wsl,
            wsl_host_ip=wsl_host_ip,
        )
        port_futs = {
            pool.submit(is_tcp_port_open, host, port, min(tcp_timeout_ms, max(50, remaining_ms())) / 1000.0): (host, port)
            for host in scan_hosts
            for port in valid_ports
        }
        for fut in as_completed(port_futs):
            if fut.result():
                open_endpoints.append(port_futs[fut])
        system_cands = sys_fut.result()

        known_cands = _dedupe_candidates(system_cands + env_cands)
        known_keys = {_dedup_key(c) for c in known_cands}
        known_host_ports = {_host_port_key(c["host"], c["port"]) for c in known_cands}

        def run_probe(cand):
            rem = remaining_ms()
            if rem <= 0:
                return None
            res = probe_proxy(
                cand["url"],
                verify_url=verify_url,
                timeout_ms=min(probe_timeout_ms, rem),
                tunnel_only=tunnel_only,
                ca_file=ca_file,
            )
            verified = bool(res.get("verified"))
            needs_auth = (not verified) and bool(res.get("needs_auth"))
            if not verified and not needs_auth:
                return None
            return {
                "url": cand["url"],
                "display_url": cand["display_url"],
                "protocol": cand["protocol"],
                "host": cand["host"],
                "port": cand["port"],
                "source": cand["source"],
                "verified": verified,
                "needs_auth": needs_auth,
                "latency_ms": res.get("latency_ms", 0),
                "http_status": res.get("http_status"),
            }

        def probe_port_endpoint(host, port):
            for proto in ("http", "socks5"):
                cand = _candidate_from_url(f"{proto}://{format_host(host)}:{port}", "port")
                if not cand or _dedup_key(cand) in known_keys:
                    continue
                hit = run_probe(cand)
                if hit:
                    return hit
            return None

        unmapped_open = [ep for ep in open_endpoints if _host_port_key(*ep) not in known_host_ports]
        known_futs = [pool.submit(run_probe, c) for c in known_cands]
        port_futs2 = [pool.submit(probe_port_endpoint, h, p) for h, p in unmapped_open]
        results = [f.result() for f in known_futs + port_futs2]

        hit_host_ports = {_host_port_key(r["host"], r["port"]) for r in results if r}
        fallback_open = [
            ep for ep in open_endpoints
            if _host_port_key(*ep) in known_host_ports and _host_port_key(*ep) not in hit_host_ports
        ]
        if fallback_open and remaining_ms() > 0:
            fb_futs = [pool.submit(probe_port_endpoint, h, p) for h, p in fallback_open]
            results.extend(f.result() for f in fb_futs)

    best_by_key = {}
    for item in results:
        if not item:
            continue
        key = _dedup_key(item)
        existing = best_by_key.get(key)
        if existing is None or _compare_candidate_key(item) < _compare_candidate_key(existing):
            best_by_key[key] = item

    candidates = sorted(best_by_key.values(), key=_compare_candidate_key)
    recommended = next((c for c in candidates if c["verified"]), None)
    return {
        "ok": True,
        "verify_url": verify_url,
        "candidates": candidates,
        "recommended": recommended,
    }


# ---------------------------------------------------------------------------
# 持久化配置（0600 原子写入，保护可选代理凭据）
# ---------------------------------------------------------------------------


def home_dir():
    return os.path.expanduser("~")


def config_path():
    override = os.environ.get("HAKIMI_PROXY_CONFIG")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home_dir(), ".config")
    return os.path.join(base, "hakimi-linux", "proxy.json")


def default_config():
    return {
        "version": 1,
        "enabled": True,
        "url": "",
        "bypass": DEFAULT_PROXY_BYPASS,
        "force_http1": True,
        "auto_detect": True,
        "debug_port": False,
        "verify_url": DEFAULT_VERIFY_URL,
    }


def load_config():
    cfg = default_config()
    path = config_path()
    if not os.path.isfile(path):
        return cfg
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            return cfg
    except (OSError, ValueError):
        return cfg

    if isinstance(raw.get("enabled"), bool):
        cfg["enabled"] = raw["enabled"]
    if isinstance(raw.get("url"), str) and raw["url"].strip():
        norm = normalize_proxy_url(raw["url"])
        if norm:
            cfg["url"] = norm
    if isinstance(raw.get("bypass"), str):
        norm_bp = normalize_proxy_bypass(raw["bypass"])
        if norm_bp:
            cfg["bypass"] = norm_bp
    if isinstance(raw.get("force_http1"), bool):
        cfg["force_http1"] = raw["force_http1"]
    if isinstance(raw.get("auto_detect"), bool):
        cfg["auto_detect"] = raw["auto_detect"]
    if isinstance(raw.get("debug_port"), bool):
        cfg["debug_port"] = raw["debug_port"]
    if isinstance(raw.get("verify_url"), str) and raw["verify_url"].startswith("https://"):
        cfg["verify_url"] = raw["verify_url"].strip()
    return cfg


def save_config(cfg):
    path = config_path()
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".proxy.json.", dir=directory)
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return path


def resolve_effective_proxy(args, cfg):
    """按优先级解析本次运行的代理配置：显式 CLI 参数 > 已保存配置 > 自动检测本机代理。"""
    bypass = cfg["bypass"]
    if getattr(args, "bypass", None) is not None:
        norm_bp = normalize_proxy_bypass(args.bypass)
        if not norm_bp:
            raise ValueError(f"无效的 bypass 规则：{args.bypass}")
        bypass = norm_bp

    force_http1 = cfg["force_http1"]
    if getattr(args, "force_http1", None) is True:
        force_http1 = True
    elif getattr(args, "force_http1", None) is False:
        force_http1 = False

    if getattr(args, "no_proxy", False):
        return build_proxy_spec("", bypass=bypass, force_http1=force_http1, enabled=False), "disabled"

    explicit_url = getattr(args, "proxy", None)
    if explicit_url:
        norm = normalize_proxy_url(explicit_url)
        if not norm:
            raise ValueError(f"无效的代理地址：{explicit_url}")
        return build_proxy_spec(norm, bypass=bypass, force_http1=force_http1, enabled=True), "cli"

    force_auto = bool(getattr(args, "auto", False))
    verify_url = getattr(args, "verify_url", None) or cfg.get("verify_url") or DEFAULT_VERIFY_URL
    ca_file = getattr(args, "ca_file", None)

    if not force_auto and not cfg["enabled"]:
        return build_proxy_spec("", bypass=bypass, force_http1=force_http1, enabled=False), "config-disabled"

    if not force_auto and cfg["url"]:
        info = parse_normalized_proxy(cfg["url"])
        # 若已配置代理端口可达，直接复用（零探测开销）；仅在端口不可达且开启 auto_detect 时尝试自动回退
        if is_tcp_port_open(info["host"], info["port"], timeout_s=0.35):
            return build_proxy_spec(cfg["url"], bypass=bypass, force_http1=force_http1, enabled=True), "config"
        if not cfg.get("auto_detect", True):
            return build_proxy_spec(cfg["url"], bypass=bypass, force_http1=force_http1, enabled=True), "config-unreachable"

    if force_auto or cfg.get("auto_detect", True):
        detected = detect_local_proxies(verify_url=verify_url, ca_file=ca_file)
        rec = detected.get("recommended")
        if rec:
            return build_proxy_spec(rec["url"], bypass=bypass, force_http1=force_http1, enabled=True), f"auto:{rec['source']}"

    if cfg["url"]:
        return build_proxy_spec(cfg["url"], bypass=bypass, force_http1=force_http1, enabled=True), "config-fallback"
    return build_proxy_spec("", bypass=bypass, force_http1=force_http1, enabled=False), "none"


# ---------------------------------------------------------------------------
# agy CLI 与 Linux 桌面端 Antigravity 发现
# ---------------------------------------------------------------------------


def is_our_wrapper(path):
    if not path or not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
        return WRAPPER_MARKER.encode("utf-8") in head
    except OSError:
        return False


def is_executable_file(path):
    return bool(path and os.path.isfile(path) and os.access(path, os.X_OK))


def discover_agy_binary(explicit=None):
    if explicit:
        abs_p = os.path.abspath(os.path.expanduser(explicit))
        if not is_executable_file(abs_p):
            raise FileNotFoundError(f"找不到可执行的 agy 二进制：{abs_p}")
        if is_our_wrapper(abs_p):
            raise ValueError(f"不能指向 agy-proxy 自身 wrapper（防递归死循环）：{abs_p}")
        return abs_p

    home = home_dir()
    candidates = []
    env_bin = os.environ.get("AGY_CLI_BIN")
    if env_bin:
        candidates.append(env_bin)

    local_agy = os.path.join(home, ".local", "bin", "agy")
    local_real = os.path.join(home, ".local", "bin", "agy.real")
    if is_our_wrapper(local_agy) and is_executable_file(local_real):
        candidates.append(local_real)
    candidates.extend([
        local_agy,
        local_real,
        os.path.join(home, ".antigravity", "antigravity", "bin", "agy"),
        os.path.join(home, ".antigravity", "bin", "agy"),
        os.path.join(home, "bin", "agy"),
    ])

    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d:
            candidates.append(os.path.join(d, "agy"))
    candidates.extend(["/usr/local/bin/agy", "/usr/bin/agy"])

    seen = set()
    for raw in candidates:
        if not raw:
            continue
        p = os.path.abspath(os.path.expanduser(raw))
        real = os.path.realpath(p)
        if real in seen:
            continue
        seen.add(real)
        if not is_executable_file(p):
            continue
        if is_our_wrapper(p):
            sibling_real = os.path.join(os.path.dirname(p), "agy.real")
            if is_executable_file(sibling_real) and not is_our_wrapper(sibling_real):
                return sibling_real
            continue
        return p
    return ""


def _parse_desktop_exec_and_icon(desktop_file):
    try:
        with open(desktop_file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return "", ""
    if DESKTOP_MANAGED_MARKER in text:
        return "", ""
    exec_bin = ""
    icon = ""
    for line in text.splitlines():
        s = line.strip()
        if not exec_bin and s.startswith("Exec="):
            cmd = s[5:].strip()
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()
            for tok in tokens:
                if tok in ("env", "/usr/bin/env") or ("=" in tok and not tok.startswith("/")):
                    continue
                exec_bin = tok
                break
        elif not icon and s.startswith("Icon="):
            icon = s[5:].strip()
    return exec_bin, icon


def _desktop_candidates_from_xdg(home):
    dirs = [
        os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share"), "applications"),
        "/usr/local/share/applications",
        "/usr/share/applications",
    ]
    bins = []
    icons = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".desktop") or "antigravity" not in name.lower():
                continue
            if name == DESKTOP_ENTRY_NAME:
                continue
            exec_bin, icon = _parse_desktop_exec_and_icon(os.path.join(d, name))
            if exec_bin:
                bins.append(exec_bin)
            if icon:
                icons.append(icon)
    return bins, icons


def _desktop_candidates_from_logs(home):
    out = []
    for log_path in (
        os.path.join(home, ".config", "Antigravity", "logs", "main.log"),
        os.path.join(home, ".config", "antigravity", "logs", "main.log"),
    ):
        if not os.path.isfile(log_path):
            continue
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[-400:]
        except OSError:
            continue
        for line in reversed(lines):
            idx = line.find("Spawning:")
            if idx < 0:
                continue
            parts = line[idx + len("Spawning:"):].strip().split()
            if not parts:
                continue
            ls_bin = parts[0]
            if "/resources/bin/" in ls_bin:
                root = ls_bin.split("/resources/bin/", 1)[0]
                out.append(os.path.join(root, "antigravity"))
    return out


def _desktop_candidates_from_proc():
    if os.environ.get("AGY_PROXY_NO_PROC") == "1" or not os.path.isdir("/proc"):
        return []
    out = []
    my_uid = os.getuid()
    try:
        pids = os.listdir("/proc")
    except OSError:
        return out
    for pid in pids:
        if not pid.isdigit():
            continue
        pdir = f"/proc/{pid}"
        try:
            if os.stat(pdir).st_uid != my_uid:
                continue
            with open(f"{pdir}/stat", "r", encoding="utf-8", errors="replace") as fh:
                stat_tail = fh.read().rsplit(")", 1)[-1].lstrip()
            if stat_tail.startswith("Z"):
                continue
            exe = os.readlink(f"{pdir}/exe")
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[:-10]
        if os.path.basename(exe).lower() == "antigravity" and is_executable_file(exe):
            out.append(exe)
    return out


def discover_desktop_binary(explicit=None):
    if explicit:
        abs_p = os.path.abspath(os.path.expanduser(explicit))
        if os.path.isdir(abs_p):
            for name in ("antigravity", "Antigravity"):
                cand = os.path.join(abs_p, name)
                if is_executable_file(cand):
                    return cand
        if is_executable_file(abs_p):
            return abs_p
        raise FileNotFoundError(f"找不到可执行的 Antigravity 桌面程序：{abs_p}")

    home = home_dir()
    candidates = [
        os.environ.get("ANTIGRAVITY_DESKTOP_BIN"),
        os.environ.get("ANTIGRAVITY_BIN"),
        os.environ.get("APPIMAGE"),
        shutil.which("antigravity"),
        "/usr/share/antigravity/antigravity",
        "/opt/Antigravity/antigravity",
        "/opt/antigravity/antigravity",
        "/usr/bin/antigravity",
        os.path.join(home, ".local", "share", "antigravity", "antigravity"),
        os.path.join(home, ".local", "opt", "antigravity", "antigravity"),
        os.path.join(home, "Applications", "Antigravity", "antigravity"),
    ]
    xdg_bins, _ = _desktop_candidates_from_xdg(home)
    candidates.extend(xdg_bins)
    candidates.extend(_desktop_candidates_from_logs(home))
    candidates.extend(_desktop_candidates_from_proc())

    seen = set()
    for raw in candidates:
        if not raw:
            continue
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isdir(p):
            p = os.path.join(p, "antigravity")
        real = os.path.realpath(p)
        if real in seen:
            continue
        seen.add(real)
        if is_executable_file(p) and not is_our_wrapper(p):
            return p
    return ""


def discover_desktop_icon(desktop_bin=""):
    home = home_dir()
    _, xdg_icons = _desktop_candidates_from_xdg(home)
    for icon in xdg_icons:
        if icon:
            return icon
    if desktop_bin:
        root = os.path.dirname(os.path.realpath(desktop_bin))
        for rel in (
            "resources/app/icon.png",
            "resources/icon.png",
            "icon.png",
            "antigravity.png",
        ):
            cand = os.path.join(root, rel)
            if os.path.isfile(cand):
                return cand
    return "antigravity"


def find_running_desktop_pids(target_bin):
    if os.environ.get("AGY_PROXY_NO_PROC") == "1" or not os.path.isdir("/proc"):
        return [], []
    target_real = os.path.realpath(target_bin)
    my_uid = os.getuid()
    my_pid = os.getpid()
    main_pids = []
    all_pids = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return [], []
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        pdir = f"/proc/{name}"
        try:
            if os.stat(pdir).st_uid != my_uid:
                continue
            with open(f"{pdir}/stat", "r", encoding="utf-8", errors="replace") as fh:
                stat_tail = fh.read().rsplit(")", 1)[-1].lstrip()
            if stat_tail.startswith("Z"):
                continue
            exe = os.readlink(f"{pdir}/exe")
            if exe.endswith(" (deleted)"):
                exe = exe[:-10]
            if os.path.realpath(exe) != target_real:
                continue
            with open(f"{pdir}/cmdline", "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\x00") if a]
        except OSError:
            continue
        all_pids.append(pid)
        if not any(a.startswith("--type=") or a.startswith("--import=") for a in argv):
            main_pids.append(pid)
    return main_pids, all_pids


def stop_running_desktop(target_bin):
    main_pids, all_pids = find_running_desktop_pids(target_bin)
    if not all_pids:
        return 0
    targets = main_pids or all_pids
    for pid in targets:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + 7.5
    while time.monotonic() < deadline:
        _, rem = find_running_desktop_pids(target_bin)
        if not rem:
            time.sleep(0.4)
            return len(all_pids)
        time.sleep(0.25)

    _, rem = find_running_desktop_pids(target_bin)
    for pid in rem:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(0.8)
    _, rem = find_running_desktop_pids(target_bin)
    for pid in rem:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        _, rem = find_running_desktop_pids(target_bin)
        if not rem:
            break
        time.sleep(0.2)
    time.sleep(0.4)
    return len(all_pids)


# ---------------------------------------------------------------------------
# Linux .desktop 直启快捷方式与 agy CLI wrapper 管理
# ---------------------------------------------------------------------------


def xdg_applications_dir():
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(home_dir(), ".local", "share")
    return os.path.join(base, "applications")


def xdg_desktop_dir():
    home = home_dir()
    cfg_base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    user_dirs = os.path.join(cfg_base, "user-dirs.dirs")
    if os.path.isfile(user_dirs):
        try:
            with open(user_dirs, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = re.match(r'^XDG_DESKTOP_DIR\s*=\s*"([^"]+)"', line.strip())
                    if m:
                        path = m.group(1).replace("$HOME", home)
                        return os.path.abspath(os.path.expanduser(path))
        except OSError:
            pass
    return os.path.join(home, "Desktop")


def build_desktop_entry_content(*, script_path, icon="antigravity", debug_port=False, desktop_bin=""):
    py_cmd = "/usr/bin/env python3"
    cmd_parts = [py_cmd, shlex.quote(os.path.abspath(script_path)), "desktop"]
    if debug_port:
        cmd_parts.append("--debug-port")
    if desktop_bin:
        cmd_parts.extend(["--app", shlex.quote(os.path.abspath(desktop_bin))])
    cmd_parts.extend(["--", "%U"])
    return "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        "Name=Antigravity (Proxy)",
        "Name[zh_CN]=Antigravity（独立代理直启）",
        "GenericName=Antigravity Direct Proxy Launcher",
        "Comment=Launch Antigravity with non-TUN HTTP/HTTPS/SOCKS5 proxy and optional HTTP/1.1",
        "Comment[zh_CN]=免 TUN 独立代理直启 Antigravity（支持 HTTP/HTTPS/SOCKS5 与强制 HTTP/1.1）",
        f"Exec={' '.join(cmd_parts)}",
        f"Icon={icon or 'antigravity'}",
        "Terminal=false",
        "Categories=Development;IDE;",
        "StartupWMClass=Antigravity",
        DESKTOP_MANAGED_MARKER,
        "",
    ])


def _is_managed_desktop_file(path):
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return DESKTOP_MANAGED_MARKER in fh.read()
    except OSError:
        return False


def build_agy_wrapper_script(script_path, real_bin):
    return "\n".join([
        "#!/bin/sh",
        WRAPPER_MARKER,
        f"PROXY_SCRIPT={shlex.quote(os.path.abspath(script_path))}",
        f"REAL_AGY={shlex.quote(os.path.abspath(real_bin))}",
        'if [ ! -f "$PROXY_SCRIPT" ]; then',
        '  exec "$REAL_AGY" "$@"',
        "fi",
        'exec /usr/bin/env python3 "$PROXY_SCRIPT" agy --binary "$REAL_AGY" -- "$@"',
        "",
    ])


# ---------------------------------------------------------------------------
# 子命令实现
# ---------------------------------------------------------------------------


def _emit(data, as_json, human_fn):
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        human_fn(data)


def cmd_status(args):
    cfg = load_config()
    active_env_url = ""
    for key in ENV_PROXY_KEYS:
        val = os.environ.get(key)
        if val and val.strip():
            active_env_url = val.strip()
            break

    agy_bin = ""
    try:
        agy_bin = discover_agy_binary()
    except (FileNotFoundError, ValueError):
        pass
    desktop_bin = ""
    try:
        desktop_bin = discover_desktop_binary()
    except FileNotFoundError:
        pass

    app_desktop = os.path.join(xdg_applications_dir(), DESKTOP_ENTRY_NAME)
    shortcut_desktop = os.path.join(xdg_desktop_dir(), DESKTOP_SHORTCUT_NAME)
    local_agy = os.path.join(home_dir(), ".local", "bin", "agy")

    data = {
        "version": TOOL_VERSION,
        "config_path": config_path(),
        "config_exists": os.path.isfile(config_path()),
        "config": {
            "enabled": cfg["enabled"],
            "url": mask_proxy_url(cfg["url"]),
            "bypass": cfg["bypass"],
            "force_http1": cfg["force_http1"],
            "auto_detect": cfg["auto_detect"],
            "debug_port": cfg["debug_port"],
            "verify_url": cfg["verify_url"],
        },
        "env": {
            "active_proxy": mask_proxy_url(active_env_url),
            "no_proxy": os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "",
            "godebug": os.environ.get("GODEBUG", ""),
            "managed": bool(os.environ.get(MANAGED_SPEC_ENV)),
        },
        "binaries": {
            "agy": agy_bin,
            "desktop": desktop_bin,
        },
        "integrations": {
            "desktop_entry": app_desktop if _is_managed_desktop_file(app_desktop) else "",
            "desktop_shortcut": shortcut_desktop if _is_managed_desktop_file(shortcut_desktop) else "",
            "agy_wrapper": local_agy if is_our_wrapper(local_agy) else "",
        },
    }

    def show(d):
        c = d["config"]
        print(f"agy-proxy v{d['version']}")
        print(f"配置文件: {d['config_path']} ({'已保存' if d['config_exists'] else '默认'})")
        print(f"  启用状态  : {'开启' if c['enabled'] else '关闭'}")
        print(f"  代理地址  : {c['url'] or '(未固定，按自动检测)'}")
        print(f"  绕过列表  : {c['bypass']}")
        print(f"  强制 H1.1 : {'是 (GODEBUG=http2client=0)' if c['force_http1'] else '否'}")
        print(f"  自动检测  : {'开启' if c['auto_detect'] else '关闭'}")
        print(f"当前环境变量:")
        print(f"  代理      : {d['env']['active_proxy'] or '(无)'}")
        print(f"  GODEBUG   : {d['env']['godebug'] or '(无)'}")
        print(f"已发现目标:")
        print(f"  agy CLI   : {d['binaries']['agy'] or '(未找到)'}")
        print(f"  桌面客户端: {d['binaries']['desktop'] or '(未找到)'}")
        print(f"桌面直启 / 包装器:")
        print(f"  菜单直启  : {d['integrations']['desktop_entry'] or '(未安装)'}")
        print(f"  桌面图标  : {d['integrations']['desktop_shortcut'] or '(未安装)'}")
        print(f"  agy 包装器: {d['integrations']['agy_wrapper'] or '(未安装)'}")

    _emit(data, args.json, show)
    return 0


def cmd_detect(args):
    cfg = load_config()
    ports = COMMON_PROXY_PORTS
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()]
    verify_url = args.verify_url or cfg["verify_url"]
    res = detect_local_proxies(
        verify_url=verify_url,
        ports=ports,
        timeout_ms=args.timeout,
        tunnel_only=args.tunnel_only,
        ca_file=args.ca_file,
    )

    saved_path = ""
    if args.save and res["recommended"]:
        cfg["enabled"] = True
        cfg["url"] = res["recommended"]["url"]
        saved_path = save_config(cfg)

    safe_cands = [
        {k: (mask_proxy_url(v) if k == "url" else v) for k, v in item.items()}
        for item in res["candidates"]
    ]
    safe_rec = (
        {k: (mask_proxy_url(v) if k == "url" else v) for k, v in res["recommended"].items()}
        if res["recommended"]
        else None
    )
    out = {
        "ok": True,
        "verify_url": verify_url,
        "candidates": safe_cands,
        "recommended": safe_rec,
        **({"saved_to": saved_path} if saved_path else {}),
    }

    def show(d):
        if not d["candidates"]:
            print("未检测到可用的本机代理（已检查系统代理、环境变量及常见本地端口）。")
            return
        print(f"检测到 {len(d['candidates'])} 个候选代理（验证目标: {d['verify_url']}）：")
        for idx, c in enumerate(d["candidates"], 1):
            tag = "✓ 可用" if c["verified"] else ("! 需认证" if c["needs_auth"] else "✗ 失败")
            rec_mark = "  [推荐]" if d["recommended"] and c["url"] == d["recommended"]["url"] else ""
            status_part = f" HTTP {c['http_status']}" if c.get("http_status") else ""
            print(f"  {idx}. {c['display_url']:<32} [{c['source']:<6}] {tag:<6} {c['latency_ms']}ms{status_part}{rec_mark}")
        if d.get("saved_to"):
            print(f"已保存推荐代理到: {d['saved_to']}")

    _emit(out, args.json, show)
    return 0 if out["recommended"] else 1


def cmd_test(args):
    cfg = load_config()
    verify_url = args.verify_url or cfg["verify_url"]
    target_proxy = args.proxy_url or ""
    if not target_proxy:
        spec, source = resolve_effective_proxy(args, cfg)
        if not spec["enabled"]:
            out = {"ok": False, "error": "未指定代理且未检测到可用本机代理", "source": source}
            _emit(out, args.json, lambda d: print(d["error"], file=sys.stderr))
            return 1
        target_proxy = spec["url"]

    res = probe_proxy(
        target_proxy,
        verify_url=verify_url,
        timeout_ms=args.timeout,
        tunnel_only=args.tunnel_only,
        ca_file=args.ca_file,
    )

    def show(d):
        if d["ok"]:
            extra = f" (HTTP {d['http_status']})" if d.get("http_status") else " (隧道已建立)"
            print(f"✓ 代理连通正常: {d['url']} -> {d['target_url']} {d['latency_ms']}ms{extra}")
        else:
            print(f"✗ 代理连通失败: {d['url'] or '(无效地址)'} — {d.get('error', '未知错误')}", file=sys.stderr)

    _emit(res, args.json, show)
    return 0 if res["ok"] else 1


def cmd_config(args):
    cfg = load_config()
    if args.clear:
        path = config_path()
        removed = False
        if os.path.isfile(path):
            os.unlink(path)
            removed = True
        out = {"ok": True, "cleared": removed, "config_path": path}
        _emit(out, args.json, lambda d: print(f"已清除配置: {d['config_path']}" if d["cleared"] else "配置文件不存在，无需清除"))
        return 0

    changed = False
    if args.proxy is not None:
        if args.proxy == "":
            cfg["url"] = ""
            changed = True
        else:
            norm = normalize_proxy_url(args.proxy)
            if not norm:
                print(f"无效的代理地址：{args.proxy}", file=sys.stderr)
                return 2
            cfg["url"] = norm
            cfg["enabled"] = True
            changed = True
    if args.bypass is not None:
        norm_bp = normalize_proxy_bypass(args.bypass)
        if not norm_bp:
            print(f"无效的 bypass 规则：{args.bypass}", file=sys.stderr)
            return 2
        cfg["bypass"] = norm_bp
        changed = True
    if args.force_http1 is not None:
        cfg["force_http1"] = args.force_http1
        changed = True
    if args.auto_detect is not None:
        cfg["auto_detect"] = args.auto_detect
        changed = True
    if args.debug_port is not None:
        cfg["debug_port"] = args.debug_port
        changed = True
    if args.enabled is not None:
        cfg["enabled"] = args.enabled
        changed = True
    if args.verify_url is not None:
        if not args.verify_url.startswith("https://"):
            print("verify-url 必须是 https:// 地址", file=sys.stderr)
            return 2
        cfg["verify_url"] = args.verify_url.strip()
        changed = True

    if changed:
        save_config(cfg)

    safe_cfg = {**cfg, "url": mask_proxy_url(cfg["url"])}
    out = {"ok": True, "saved": changed, "config_path": config_path(), "config": safe_cfg}

    def show(d):
        prefix = "已保存配置" if d["saved"] else "当前配置"
        print(f"{prefix} ({d['config_path']}):")
        for k, v in d["config"].items():
            print(f"  {k}: {v}")

    _emit(out, args.json, show)
    return 0


def cmd_env(args):
    shell = args.shell
    if args.unset:
        keys = list(PROXY_ENV_ALL_KEYS) + [MANAGED_SPEC_ENV]
        if shell == "fish":
            for k in keys:
                print(f"set -e {k};")
            cleaned = merge_godebug_http1(os.environ.get("GODEBUG", ""), False)
            if cleaned:
                print(f"set -gx GODEBUG {shlex.quote(cleaned)};")
            else:
                print("set -e GODEBUG;")
        else:
            print("unset " + " ".join(keys))
            cleaned = merge_godebug_http1(os.environ.get("GODEBUG", ""), False)
            if cleaned:
                print(f"export GODEBUG={shlex.quote(cleaned)}")
            elif os.environ.get("GODEBUG") == "http2client=0":
                print("unset GODEBUG")
        return 0

    cfg = load_config()
    try:
        spec, _source = resolve_effective_proxy(args, cfg)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not spec["enabled"]:
        print("# 未启用或未检测到可用代理", file=sys.stderr)
        return 1

    updates = build_proxy_env_updates(spec, os.environ.get("GODEBUG", ""))
    if shell == "fish":
        for k, v in updates.items():
            print(f"set -gx {k} {shlex.quote(v)};")
    else:
        for k, v in updates.items():
            print(f"export {k}={shlex.quote(v)}")
    return 0


def cmd_agy(args):
    cfg = load_config()
    try:
        agy_bin = discover_agy_binary(args.binary)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if not agy_bin:
        print("未找到 agy CLI 二进制（可通过 --binary 或 AGY_CLI_BIN 指定）。", file=sys.stderr)
        return 1

    try:
        spec, source = resolve_effective_proxy(args, cfg)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    extra_args = list(args.extra_args or [])
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]

    target_env = build_target_env(os.environ, spec, for_desktop=False)
    proxy_updates = build_proxy_env_updates(spec, os.environ.get("GODEBUG", ""))

    if args.dry_run:
        plan = {
            "ok": True,
            "dry_run": True,
            "command": agy_bin,
            "args": extra_args,
            "source": source,
            "proxy": {
                "enabled": spec["enabled"],
                "display_url": spec["display_url"],
                "bypass": spec["bypass"],
                "force_http1": spec["force_http1"],
            },
            "proxy_env": sanitize_proxy_env_for_display(proxy_updates, spec["url"], spec["display_url"]),
        }
        _emit(
            plan,
            args.json,
            lambda d: print(
                f"命令: {d['command']} {' '.join(shlex.quote(a) for a in d['args'])}\n"
                f"代理: {d['proxy']['display_url'] or '直连'} (来源: {d['source']}, HTTP/1.1: {d['proxy']['force_http1']})"
            ),
        )
        return 0

    os.execvpe(agy_bin, [agy_bin, *extra_args], target_env)
    return 0


def cmd_desktop(args):
    cfg = load_config()
    try:
        desktop_bin = discover_desktop_binary(args.app)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if not desktop_bin:
        print("未找到 Linux Antigravity 桌面客户端（可通过 --app 或 ANTIGRAVITY_DESKTOP_BIN 指定）。", file=sys.stderr)
        return 1

    try:
        spec, source = resolve_effective_proxy(args, cfg)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    use_debug_port = cfg["debug_port"] if args.debug_port is None else bool(args.debug_port)
    extra_args = list(args.extra_args or [])
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]

    launch_args = []
    if use_debug_port and not any(a.startswith("--remote-debugging-port") for a in extra_args):
        launch_args.append(DEBUG_FLAG)
    launch_args.extend(chromium_proxy_args(spec))
    launch_args.extend(extra_args)

    target_env = build_target_env(os.environ, spec, for_desktop=True)
    proxy_updates = build_proxy_env_updates(spec, target_env.get("GODEBUG", ""))

    plan = {
        "ok": True,
        "dry_run": bool(args.dry_run),
        "command": desktop_bin,
        "args": launch_args,
        "source": source,
        "restart": bool(args.restart),
        "proxy": {
            "enabled": spec["enabled"],
            "display_url": spec["display_url"],
            "bypass": spec["bypass"],
            "force_http1": spec["force_http1"],
        },
        "proxy_env": sanitize_proxy_env_for_display(proxy_updates, spec["url"], spec["display_url"]),
    }

    if args.dry_run:
        _emit(
            plan,
            args.json,
            lambda d: print(
                f"桌面程序: {d['command']}\n"
                f"启动参数: {' '.join(shlex.quote(a) for a in d['args']) or '(无)'}\n"
                f"代理设置: {d['proxy']['display_url'] or '直连'} (来源: {d['source']}, 强制 HTTP/1.1: {d['proxy']['force_http1']})"
            ),
        )
        return 0

    stopped_count = 0
    if args.restart:
        stopped_count = stop_running_desktop(desktop_bin)
    else:
        _, running = find_running_desktop_pids(desktop_bin)
        if running:
            print(
                f"提示：检测到 Antigravity 桌面端已在运行（PID: {', '.join(map(str, running[:4]))}），"
                "单实例模式下新代理环境变量不会覆盖旧进程；如需立即切换代理请加 --restart。",
                file=sys.stderr,
            )

    proc = subprocess.Popen(
        [desktop_bin, *launch_args],
        cwd=os.path.dirname(desktop_bin) or None,
        env=target_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    out = {**plan, "launched": True, "pid": proc.pid, "stopped_previous": stopped_count}
    _emit(
        out,
        args.json,
        lambda d: print(
            f"已直启 Antigravity (PID {d['pid']}) — 代理: {d['proxy']['display_url'] or '直连'}"
            f" (来源: {d['source']}, 强制 HTTP/1.1: {'开启' if d['proxy']['force_http1'] else '关闭'})"
        ),
    )
    return 0


def cmd_install_desktop(args):
    cfg = load_config()
    script_path = os.path.abspath(__file__)
    desktop_bin = ""
    if args.app:
        try:
            desktop_bin = discover_desktop_binary(args.app)
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    else:
        try:
            desktop_bin = discover_desktop_binary()
        except FileNotFoundError:
            desktop_bin = ""

    icon = args.icon or discover_desktop_icon(desktop_bin)
    use_debug_port = cfg["debug_port"] if args.debug_port is None else bool(args.debug_port)
    content = build_desktop_entry_content(
        script_path=script_path,
        icon=icon,
        debug_port=use_debug_port,
        desktop_bin=args.app or "",
    )

    apps_dir = xdg_applications_dir()
    os.makedirs(apps_dir, exist_ok=True)
    app_entry = os.path.join(apps_dir, DESKTOP_ENTRY_NAME)
    with open(app_entry, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(app_entry, 0o644)

    created = [app_entry]
    if args.desktop_shortcut:
        desk_dir = xdg_desktop_dir()
        os.makedirs(desk_dir, exist_ok=True)
        shortcut = os.path.join(desk_dir, DESKTOP_SHORTCUT_NAME)
        with open(shortcut, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(shortcut, 0o755)
        created.append(shortcut)

    if shutil.which("update-desktop-database"):
        _run_quiet(["update-desktop-database", apps_dir], timeout_s=3.0)

    out = {"ok": True, "created": created, "icon": icon, "desktop_bin": desktop_bin}
    _emit(
        out,
        args.json,
        lambda d: print("已安装 Linux 桌面直启入口：\n" + "\n".join(f"  - {p}" for p in d["created"])),
    )
    return 0


def cmd_uninstall_desktop(args):
    targets = [
        os.path.join(xdg_applications_dir(), DESKTOP_ENTRY_NAME),
        os.path.join(xdg_desktop_dir(), DESKTOP_SHORTCUT_NAME),
    ]
    removed = []
    for path in targets:
        if _is_managed_desktop_file(path):
            os.unlink(path)
            removed.append(path)
    if removed and shutil.which("update-desktop-database"):
        _run_quiet(["update-desktop-database", xdg_applications_dir()], timeout_s=3.0)

    out = {"ok": True, "removed": removed}
    _emit(
        out,
        args.json,
        lambda d: print(
            "已移除桌面直启入口：\n" + "\n".join(f"  - {p}" for p in d["removed"])
            if d["removed"]
            else "未发现由 agy-proxy 创建的桌面直启入口。"
        ),
    )
    return 0


def cmd_install_wrapper(args):
    bin_dir = os.path.abspath(os.path.expanduser(args.bin_dir or os.path.join(home_dir(), ".local", "bin")))
    agy_path = os.path.join(bin_dir, "agy")
    real_path = os.path.join(bin_dir, "agy.real")
    script_path = os.path.abspath(__file__)

    if not os.path.exists(agy_path) and not os.path.exists(real_path):
        print(f"未在 {bin_dir} 找到 agy，请先确认 agy 安装路径或通过 --bin-dir 指定。", file=sys.stderr)
        return 1

    if is_our_wrapper(agy_path):
        if not is_executable_file(real_path):
            print(f"检测到包装器但缺少真实二进制：{real_path}", file=sys.stderr)
            return 1
    else:
        if os.path.exists(real_path) and not args.force:
            print(f"{real_path} 已存在（可能是 agy 更新后的旧备份），确认覆盖请加 --force。", file=sys.stderr)
            return 1
        if not is_executable_file(agy_path):
            print(f"目标不可执行：{agy_path}", file=sys.stderr)
            return 1
        os.replace(agy_path, real_path)

    wrapper_content = build_agy_wrapper_script(script_path, real_path)
    fd, tmp = tempfile.mkstemp(prefix=".agy.wrapper.", dir=bin_dir)
    try:
        os.chmod(tmp, 0o755)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(wrapper_content)
        os.replace(tmp, agy_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass

    out = {"ok": True, "wrapper": agy_path, "real_binary": real_path}
    _emit(
        out,
        args.json,
        lambda d: print(
            f"已安装 agy 代理包装器：{d['wrapper']} -> {d['real_binary']}\n"
            "现在直接运行 agy 即可自动启用免 TUN 代理（与 hakimi-linux.py 的 agy.real 补丁扫描兼容）。"
        ),
    )
    return 0


def cmd_uninstall_wrapper(args):
    bin_dir = os.path.abspath(os.path.expanduser(args.bin_dir or os.path.join(home_dir(), ".local", "bin")))
    agy_path = os.path.join(bin_dir, "agy")
    real_path = os.path.join(bin_dir, "agy.real")

    if not is_our_wrapper(agy_path):
        msg = "当前 agy 不是 agy-proxy 包装器（可能已卸载或已被 agy update 替换为新版二进制），未做修改。"
        _emit({"ok": False, "restored": False, "message": msg}, args.json, lambda d: print(d["message"], file=sys.stderr))
        return 1
    if not is_executable_file(real_path):
        msg = f"缺少原始二进制 {real_path}，拒绝删除包装器。"
        _emit({"ok": False, "restored": False, "message": msg}, args.json, lambda d: print(d["message"], file=sys.stderr))
        return 1

    os.replace(real_path, agy_path)
    out = {"ok": True, "restored": True, "binary": agy_path}
    _emit(out, args.json, lambda d: print(f"已还原原始 agy 二进制：{d['binary']}"))
    return 0


# ---------------------------------------------------------------------------
# CLI 参数解析入口
# ---------------------------------------------------------------------------


def _add_proxy_override_args(parser):
    parser.add_argument("--proxy", help="临时指定代理地址（支持 http:// https:// socks5:// socks5h://）")
    parser.add_argument("--bypass", help="绕过代理的主机/网段列表（逗号分隔，自动保留 localhost,127.0.0.1,::1）")
    parser.add_argument("--auto", action="store_true", help="强制重新自动检测本机可用代理")
    parser.add_argument("--no-proxy", action="store_true", help="本次禁用代理，强制直连")
    parser.add_argument(
        "--force-http1",
        dest="force_http1",
        action="store_true",
        default=None,
        help="强制 Go 后端使用 HTTP/1.1（注入 GODEBUG=http2client=0，缓解 EOF 断连）",
    )
    parser.add_argument(
        "--no-force-http1",
        dest="force_http1",
        action="store_false",
        default=None,
        help="不注入 GODEBUG=http2client=0",
    )
    parser.add_argument("--verify-url", help=f"自动检测验证目标（默认 {DEFAULT_VERIFY_URL}）")
    parser.add_argument("--ca-file", help=argparse.SUPPRESS)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="agy-proxy",
        description="Linux 版 Antigravity / agy CLI 免 TUN 独立代理与桌面直启工具",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="查看当前代理配置、环境变量与安装状态（默认）")
    p_status.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_detect = sub.add_parser("detect", help="自动检测本机代理（系统代理/环境变量/常见端口）并测试连通性")
    p_detect.add_argument("--save", action="store_true", help="自动将推荐的可用代理保存到配置文件")
    p_detect.add_argument("--ports", help="自定义扫描端口列表（逗号分隔，默认 7897,7890,10808,10809,1080,20171）")
    p_detect.add_argument("--verify-url", help=f"连通性验证目标（默认 {DEFAULT_VERIFY_URL}）")
    p_detect.add_argument("--timeout", type=int, default=4500, help="总超时毫秒数（默认 4500）")
    p_detect.add_argument("--tunnel-only", action="store_true", help="仅测试代理 CONNECT/SOCKS5 隧道握手，跳过目标 TLS HEAD")
    p_detect.add_argument("--ca-file", help=argparse.SUPPRESS)
    p_detect.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_test = sub.add_parser("test", help="测试指定或已配置代理的连通性")
    p_test.add_argument("proxy_url", nargs="?", help="待测试代理地址（省略时使用已保存配置或自动检测）")
    p_test.add_argument("--verify-url", help=f"连通性验证目标（默认 {DEFAULT_VERIFY_URL}）")
    p_test.add_argument("--timeout", type=int, default=4500, help="超时毫秒数（默认 4500）")
    p_test.add_argument("--tunnel-only", action="store_true", help="仅测试代理隧道握手")
    p_test.add_argument("--auto", action="store_true", help="忽略已保存配置，自动检测并测试")
    p_test.add_argument("--ca-file", help=argparse.SUPPRESS)
    p_test.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_cfg = sub.add_parser("config", help="查看、修改或清除持久化代理配置")
    p_cfg.add_argument("--proxy", help="设置代理地址（传空字符串清空固定地址）")
    p_cfg.add_argument("--bypass", help="设置绕过代理列表（逗号分隔）")
    p_cfg.add_argument("--enable", dest="enabled", action="store_true", default=None, help="启用代理")
    p_cfg.add_argument("--disable", dest="enabled", action="store_false", default=None, help="禁用代理")
    p_cfg.add_argument("--force-http1", dest="force_http1", action="store_true", default=None, help="开启强制 HTTP/1.1")
    p_cfg.add_argument("--no-force-http1", dest="force_http1", action="store_false", default=None, help="关闭强制 HTTP/1.1")
    p_cfg.add_argument("--auto-detect", dest="auto_detect", action="store_true", default=None, help="允许自动检测本机代理")
    p_cfg.add_argument("--no-auto-detect", dest="auto_detect", action="store_false", default=None, help="关闭自动检测")
    p_cfg.add_argument("--debug-port", dest="debug_port", action="store_true", default=None, help="桌面直启时附加 --remote-debugging-port=0")
    p_cfg.add_argument("--no-debug-port", dest="debug_port", action="store_false", default=None, help="桌面直启时不附加调试端口参数")
    p_cfg.add_argument("--verify-url", help="自定义连通性验证地址")
    p_cfg.add_argument("--clear", action="store_true", help="删除配置文件恢复默认")
    p_cfg.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_env = sub.add_parser("env", help="输出可用于 eval 的 shell 环境变量（export / unset）")
    _add_proxy_override_args(p_env)
    p_env.add_argument("--shell", choices=("sh", "fish"), default="sh", help="输出 shell 语法（默认 sh）")
    p_env.add_argument("--unset", action="store_true", help="输出清除代理环境变量的命令")

    p_agy = sub.add_parser("agy", help="带独立代理直接运行 agy CLI")
    _add_proxy_override_args(p_agy)
    p_agy.add_argument("--binary", help="显式指定 agy 二进制路径")
    p_agy.add_argument("--dry-run", action="store_true", help="仅预览启动计划，不实际执行")
    p_agy.add_argument("--json", action="store_true", help="以 JSON 格式输出 dry-run 计划")
    p_agy.add_argument("extra_args", nargs=argparse.REMAINDER, help="透传给 agy 的参数（建议用 -- 分隔）")

    p_desk = sub.add_parser("desktop", help="带独立代理直启 Linux Antigravity 桌面客户端")
    _add_proxy_override_args(p_desk)
    p_desk.add_argument("--app", help="显式指定 Antigravity 桌面可执行文件或安装目录")
    p_desk.add_argument("--debug-port", dest="debug_port", action="store_true", default=None, help="附加 --remote-debugging-port=0")
    p_desk.add_argument("--no-debug-port", dest="debug_port", action="store_false", default=None, help="不附加调试端口参数")
    p_desk.add_argument("--restart", action="store_true", help="若桌面端已在运行，先优雅关闭再带代理重启")
    p_desk.add_argument("--dry-run", action="store_true", help="仅预览桌面启动计划，不实际启动")
    p_desk.add_argument("--json", action="store_true", help="以 JSON 格式输出启动计划/结果")
    p_desk.add_argument("extra_args", nargs=argparse.REMAINDER, help="透传给桌面端的额外参数")

    p_id = sub.add_parser("install-desktop", help="安装 Linux 应用菜单与可选桌面直启 .desktop 快捷方式")
    p_id.add_argument("--app", help="绑定指定桌面端路径（省略则每次动态自动发现）")
    p_id.add_argument("--icon", help="指定图标名称或绝对路径")
    p_id.add_argument("--debug-port", dest="debug_port", action="store_true", default=None, help="写入 --debug-port 启动参数")
    p_id.add_argument("--desktop-shortcut", action="store_true", help="同时在桌面目录创建快捷方式")
    p_id.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_ud = sub.add_parser("uninstall-desktop", help="卸载由 agy-proxy 安装的 .desktop 直启快捷方式")
    p_ud.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_iw = sub.add_parser("install-wrapper", help="将 ~/.local/bin/agy 包装为自动启用代理的入口（原文件备份为 agy.real）")
    p_iw.add_argument("--bin-dir", help="agy 所在目录（默认 ~/.local/bin）")
    p_iw.add_argument("--force", action="store_true", help="若 agy.real 已存在则覆盖")
    p_iw.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_uw = sub.add_parser("uninstall-wrapper", help="卸载 agy 包装器并还原 agy.real -> agy")
    p_uw.add_argument("--bin-dir", help="agy 所在目录（默认 ~/.local/bin）")
    p_uw.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    return parser


def main(argv=None):
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv or raw_argv[0] in ("--json",):
        raw_argv = ["status"] + raw_argv
    args = parser.parse_args(raw_argv)

    handlers = {
        "status": cmd_status,
        "detect": cmd_detect,
        "test": cmd_test,
        "config": cmd_config,
        "env": cmd_env,
        "agy": cmd_agy,
        "desktop": cmd_desktop,
        "install-desktop": cmd_install_desktop,
        "uninstall-desktop": cmd_uninstall_desktop,
        "install-wrapper": cmd_install_wrapper,
        "uninstall-wrapper": cmd_uninstall_wrapper,
    }
    handler = handlers.get(args.command or "status")
    if handler is None:
        parser.print_help()
        return 2
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
