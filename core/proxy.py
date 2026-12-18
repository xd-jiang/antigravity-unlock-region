"""三平台免 TUN 独立代理与桌面直启引擎。

设计目标:不改系统路由、不需要管理员权限,只给 Antigravity / agy 注入
应用级代理环境,并在必要时强制 HTTP/1.1 规避 Go 后端的 ``Post: EOF`` 断连。

核心能力:

* URL / Bypass 规范化与**全链路凭据脱敏**(终端输出、JSON 报告、Chromium 参数)
* **回环绕过强锁定**:``localhost,127.0.0.1,::1`` 永不被移除,
  规避 Antigravity 2.40+ 明文回环请求被代理劫持导致的白屏
* 三平台系统代理采集:GNOME/DDE、KDE、WSL2 宿主、macOS ``scutil``、Windows 注册表
* 纯标准库四协议端到端探针:HTTP / HTTPS(TLS-in-TLS) / SOCKS5 / SOCKS5H
* 直连 / 全局 TUN 可用性探测
* 幂等的 ``GODEBUG=http2client=0`` 注入与 Electron 环境清洗
* 三平台脱离式桌面直启
"""

import base64
import configparser
import hashlib
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import unquote, urlsplit

DEFAULT_VERIFY_URL = "https://daily-cloudcode-pa.googleapis.com/"
DEFAULT_PROXY_BYPASS = "localhost,127.0.0.1,::1"
REQUIRED_LOOPBACK = ("localhost", "127.0.0.1", "::1")
COMMON_PROXY_PORTS = (7897, 7890, 10808, 10809, 1080, 20171, 7891, 6152)

ALLOWED_PROTOCOLS = frozenset(("http", "https", "socks5", "socks5h"))
ENV_PROXY_KEYS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
PROXY_ENV_ALL_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
    "NO_PROXY", "no_proxy",
)
# 来源优先级:系统代理 > 环境变量 > 常见端口扫描
SOURCE_RANK = {"system": 0, "env": 1, "port": 2}
# 协议优先级:混合端口优先 http://,兼容 Go grpc-go 与 WebSocket
PROTOCOL_RANK = {"http": 0, "https": 1, "socks5h": 2, "socks5": 3}
WIN_INET_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

UNSAFE_URL_RE = re.compile(r"[\x00-\x1f\x7f\s'\"`\\;$|&<>]")
UNSAFE_BYPASS_RE = re.compile(r"[\x00-\x1f\x7f'\"`\\$|&<>]")

# Electron 环境污染变量:启动桌面端前必须清除
SCRUB_GUI_ENV_EXACT = frozenset((
    "ELECTRON_RUN_AS_NODE",
    "NODE_OPTIONS",
    "NODE_USE_ENV_PROXY",
    "ANTIGRAVITY_LS_ADDRESS",
    "ANTIGRAVITY_CSRF_TOKEN",
    "ANTIGRAVITY_AGENTAPI_EXE",
))
SCRUB_GUI_ENV_PREFIXES = ("ANTIGRAVITY_SIDECAR_", "AGY_PROXY_", "AGY_RELAUNCH_", "AGY_ONBOARDING_")

MANAGED_SPEC_ENV = "HAKIMI_PROXY_SPEC"


class ProxyError(Exception):
    """代理配置或连通性问题。"""


# --------------------------------------------------------------------------
# URL / Bypass 规范化与脱敏
# --------------------------------------------------------------------------


def default_port_for_scheme(scheme):
    """按协议取默认端口。"""
    if scheme == "https":
        return 443
    if scheme in ("socks5", "socks5h"):
        return 1080
    return 80


def format_host(host):
    """IPv6 地址加方括号。"""
    clean = str(host or "").strip("[]")
    return f"[{clean}]" if ":" in clean else clean


def canonical_host(host):
    """归一化主机名:localhost 视作 127.0.0.1。"""
    clean = str(host or "").strip("[]").lower()
    return "127.0.0.1" if clean == "localhost" else clean


def normalize_proxy_url(raw, default_protocol="", allow_socks_alias=False):
    """规范化代理地址,非法输入返回 None。

    支持 ``http://`` / ``https://`` / ``socks5://`` / ``socks5h://``,
    校验端口范围,拒绝换行、控制字符、空格等注入字符。

    注意:危险字符校验针对**原始输入**,不做任何静默清洗 ——
    尾随换行属于注入风险,必须直接拒绝而不是被 strip 吃掉。
    首尾的空格与制表符是用户手误,容忍后规范化。
    """
    if not isinstance(raw, str):
        return None
    val = raw.strip(" \t")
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
    """拆分规范化代理地址。"""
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
    """脱敏代理地址 —— 凭据绝不出现在终端输出与 JSON 报告中。"""
    val = str(raw or "").strip()
    if not val:
        return ""
    norm = normalize_proxy_url(val)
    candidate = norm or val
    try:
        parsed = urlsplit(candidate)
        has_creds = parsed.username is not None or parsed.password is not None
        if not has_creds:
            # 非法 URL 可能仍带 user:password@ 形态,统一按脱敏规则处理
            return _redact_userinfo(candidate) or (norm or val)
        host = format_host(parsed.hostname or "")
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        if norm:
            return f"{parsed.scheme.lower()}://***@{host}{port_suffix}"
        path = "" if parsed.path in ("", "/") else parsed.path
        query = f"?{parsed.query}" if parsed.query else ""
        frag = f"#{parsed.fragment}" if parsed.fragment else ""
        return f"{parsed.scheme.lower()}://***@{host}{port_suffix}{path}{query}{frag}"
    except ValueError:
        return _redact_userinfo(val) or re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/?#]+@", r"\1***@", val)


def _redact_userinfo(value):
    """把 ``user:password@`` 形态的凭据段替换为 ``***@``。"""
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/?#@]*@)([^/?#]*)(.*)$", value)
    if match and ":" in match.group(2)[:-1]:
        return f"{match.group(1)}***@{match.group(3)}{match.group(4)}"
    if "@" in value:
        redacted = re.sub(r"([^/\s@:]+):([^/\s@]+)@", r"***@", value)
        if redacted != value:
            return redacted
    return None


def normalize_proxy_bypass(raw):
    """规范化绕过规则 —— **始终**强制保留本地回环。

    Antigravity 2.40+ 会使用明文 ``http://127.0.0.1`` 回环请求本地语言服务,
    若被代理拦截会导致白屏,因此回环项永不被移除。
    """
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


def build_proxy_spec(url, bypass=DEFAULT_PROXY_BYPASS, force_http1=True, enabled=True):
    """构造代理规格。

    ``spec_key`` 用于识别"本工具托管的代理设置",必须能在不泄露凭据的前提下
    区分不同配置,因此用摘要而非原文。
    """
    norm_url = normalize_proxy_url(url) if url else None
    norm_bypass = normalize_proxy_bypass(bypass) or DEFAULT_PROXY_BYPASS
    is_enabled = bool(enabled and norm_url)
    final_url = norm_url or ""
    h1 = bool(force_http1)
    if is_enabled:
        digest = hashlib.sha256(f"{final_url}|{norm_bypass}|{int(h1)}".encode("utf-8")).hexdigest()
        spec_key = digest[:16]
    else:
        spec_key = ""
    return {
        "enabled": is_enabled,
        "url": final_url,
        "display_url": mask_proxy_url(final_url),
        "bypass": norm_bypass,
        "force_http1": h1,
        "spec_key": spec_key,
    }


def chromium_proxy_args(spec):
    """生成 Chromium 的 ``--proxy-server`` 参数(剥离凭据)。"""
    if not spec or not spec.get("enabled") or not spec.get("url"):
        return []
    parsed = urlsplit(spec["url"])
    # Chromium 不识别 socks5h://,其 socks5:// 默认由代理解析远程 DNS;
    # 同时剥离凭据,避免明文密码出现在命令行参数中。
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
    """幂等地增删 ``GODEBUG=http2client=0``。"""
    tokens = [t.strip() for t in str(existing or "").split(",") if t.strip()]
    if enable:
        if "http2client=0" not in tokens:
            tokens.append("http2client=0")
        return ",".join(tokens)
    remaining = [t for t in tokens if t != "http2client=0"]
    return ",".join(remaining)


def build_proxy_env_updates(spec, base_godebug=""):
    """生成需要写入目标进程的环境变量。"""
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


def build_target_env(base_env, spec, for_desktop=False):
    """构造目标进程环境,清洗 Electron 污染变量。"""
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
        if os.name == "nt":
            # Windows 环境块键名大小写不敏感,统一只写大写规范键
            env = _dedupe_env_keys(env)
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


def _dedupe_env_keys(env):
    """Windows 环境块去重:同名键只保留大写规范形式。"""
    out = {}
    for key, value in env.items():
        upper = key.upper()
        if upper in out and key != upper:
            continue
        out[upper] = value
    return out


def sanitize_proxy_env_for_display(env_map, raw_url="", display_url=""):
    """把环境变量里的代理地址替换为脱敏形式,供展示。"""
    out = {}
    for key, value in (env_map or {}).items():
        if key in ENV_PROXY_KEYS and raw_url:
            out[key] = display_url or mask_proxy_url(raw_url)
        else:
            out[key] = value
    return out


# --------------------------------------------------------------------------
# 协议探针
# --------------------------------------------------------------------------


def _recv_exact(sock, n):
    """精确读取 n 字节。"""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("代理提前断开了连接")
        buf.extend(chunk)
    return bytes(buf)


def _recv_http_headers(sock, max_bytes=8192):
    """逐字节读至 ``\\r\\n\\r\\n``,避免预读走 TLS 握手字节导致隧道错位。"""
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
    """构造 SOCKS5 CONNECT 请求包。"""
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
    """构造 TLS 上下文。"""
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _open_http_connect_tunnel(proxy_info, target_host, target_port, timeout_s, ca_file=None):
    """建立 HTTP/HTTPS CONNECT 隧道。"""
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
        match = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line, re.IGNORECASE)
        if not match:
            raise ValueError(f"代理响应异常:{status_line[:64]}")
        code = int(match.group(1))
        if 200 <= code < 300:
            return sock, code
        if code == 407:
            err = PermissionError("代理需要身份验证(HTTP 407)")
            err.status_code = 407
            err.needs_auth = True
            raise err
        err = ConnectionError(f"代理拒绝转发目标地址(HTTP {code})")
        err.status_code = code
        raise err
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _open_socks5_tunnel(proxy_info, target_host, target_port, timeout_s):
    """建立 SOCKS5 隧道。"""
    host, port = proxy_info["host"], proxy_info["port"]
    has_auth = bool(proxy_info["username"] or proxy_info["password"])
    sock = socket.create_connection((host, port), timeout=timeout_s)
    sock.settimeout(timeout_s)
    try:
        greeting = b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"
        sock.sendall(greeting)
        version, method = _recv_exact(sock, 2)
        if version != 0x05:
            raise ValueError("目标端口不是有效的 SOCKS5 代理")
        if method == 0x02:
            if not has_auth:
                err = PermissionError("SOCKS5 代理需要用户名密码认证")
                err.needs_auth = True
                raise err
            user = proxy_info["username"].encode("utf-8")
            password = proxy_info["password"].encode("utf-8")
            if len(user) > 255 or len(password) > 255:
                raise ValueError("SOCKS5 认证凭据过长")
            sock.sendall(bytes((0x01, len(user))) + user + bytes((len(password),)) + password)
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
            raise ConnectionError(f"SOCKS5 转发失败(错误码 0x{rep:02x})")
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
    """在 HTTPS 代理的 TLS 隧道内用 ``ssl.MemoryBIO`` 完成 TLS-in-TLS 握手与 HEAD。"""
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=target_host)

    def flush_out():
        data = out_bio.read()
        if data:
            outer_ssl_sock.sendall(data)

    def pump_in():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("TLS 握手超时")
        outer_ssl_sock.settimeout(remaining)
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
    request = (
        f"HEAD {target_path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: hakimi-proxy\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin1")
    view = memoryview(request)
    sent = 0
    while sent < len(request):
        try:
            sent += ssl_obj.write(view[sent:])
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
    """在隧道内对目标站点发起 TLS + HEAD,返回 HTTP 状态码。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("连接超时")
    ctx = _make_ssl_context(ca_file)
    if isinstance(tunnel_sock, ssl.SSLSocket):
        raw_resp = _tls_over_tls_head(tunnel_sock, target_host, target_port, target_path, ctx, deadline)
    else:
        tunnel_sock.settimeout(remaining)
        tls_sock = ctx.wrap_socket(tunnel_sock, server_hostname=target_host)
        try:
            remaining = max(0.05, deadline - time.monotonic())
            tls_sock.settimeout(remaining)
            host_header = target_host if target_port == 443 else f"{format_host(target_host)}:{target_port}"
            request = (
                f"HEAD {target_path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"User-Agent: hakimi-proxy\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("latin1")
            tls_sock.sendall(request)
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
    match = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line, re.IGNORECASE)
    if not match:
        raise ValueError(f"目标响应异常:{status_line[:64]}")
    return int(match.group(1))


def is_tcp_port_open(host, port, timeout_s=0.25):
    """检测 TCP 端口是否开放。"""
    try:
        with socket.create_connection((host, port), timeout=max(0.05, timeout_s)):
            return True
    except OSError:
        return False


def probe_proxy(raw_url, verify_url=DEFAULT_VERIFY_URL, timeout_ms=4500, tunnel_only=False, ca_file=None):
    """端到端探测代理:协议握手 + 隧道 + 目标 TLS/HEAD。"""
    norm = normalize_proxy_url(raw_url)
    if not norm:
        return {
            "ok": False, "verified": False, "reachable": False, "tunnel_ok": False,
            "needs_auth": False, "latency_ms": 0, "url": "", "target_url": verify_url,
            "error": "代理地址无效,请使用 http://、https://、socks5:// 或 socks5h:// 开头",
        }

    target = urlsplit(verify_url)
    if target.scheme.lower() != "https" or not target.hostname:
        return {
            "ok": False, "verified": False, "reachable": False, "tunnel_ok": False,
            "needs_auth": False, "latency_ms": 0, "url": mask_proxy_url(norm),
            "target_url": verify_url, "error": "验证目标必须是有效的 https:// 地址",
        }

    proxy_info = parse_normalized_proxy(norm)
    target_host = target.hostname.lower()
    target_port = target.port or 443
    target_path = (target.path or "/") + (f"?{target.query}" if target.query else "")

    started = time.monotonic()
    timeout_s = max(0.2, timeout_ms / 1000.0)
    deadline = started + timeout_s
    tunnel_sock = None
    tunnel_ok = False
    status_code = None

    try:
        if proxy_info["protocol"] in ("socks5", "socks5h"):
            tunnel_sock, status_code = _open_socks5_tunnel(proxy_info, target_host, target_port, timeout_s)
        else:
            tunnel_sock, status_code = _open_http_connect_tunnel(
                proxy_info, target_host, target_port, timeout_s, ca_file=ca_file
            )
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
            "ok": verified, "verified": verified, "reachable": True, "tunnel_ok": True,
            "needs_auth": False, "status_code": status_code, "http_status": http_status,
            "latency_ms": max(0, int(round((time.monotonic() - started) * 1000))),
            "url": mask_proxy_url(norm), "target_url": verify_url,
        }
    except Exception as exc:
        needs_auth = bool(getattr(exc, "needs_auth", False))
        exc_status = getattr(exc, "status_code", None)
        reachable = bool(isinstance(exc, (PermissionError, ValueError)) or tunnel_ok or exc_status is not None)
        if isinstance(exc, socket.timeout):
            msg = f"代理连接超时({proxy_info['host']}:{proxy_info['port']})"
        elif isinstance(exc, ConnectionRefusedError):
            msg = f"代理端口 {proxy_info['host']}:{proxy_info['port']} 无法连接(连接被拒绝)"
        else:
            msg = str(exc) or exc.__class__.__name__
        return {
            "ok": False, "verified": False, "reachable": reachable, "tunnel_ok": tunnel_ok,
            "needs_auth": needs_auth, "status_code": exc_status or status_code, "http_status": None,
            "latency_ms": max(0, int(round((time.monotonic() - started) * 1000))),
            "url": mask_proxy_url(norm), "target_url": verify_url, "error": msg,
        }
    finally:
        if tunnel_sock is not None:
            try:
                tunnel_sock.close()
            except OSError:
                pass


def probe_direct(verify_url=DEFAULT_VERIFY_URL, timeout_ms=4500, ca_file=None):
    """探测直连 / 全局 TUN 可用性。"""
    target = urlsplit(verify_url)
    if target.scheme.lower() != "https" or not target.hostname:
        return {"ok": False, "reachable": False, "status_code": None, "error": "验证目标必须是有效的 https:// 地址"}
    host = target.hostname.lower()
    port = target.port or 443
    deadline = time.monotonic() + max(0.2, timeout_ms / 1000.0)
    sock = None
    try:
        remaining = max(0.05, deadline - time.monotonic())
        sock = socket.create_connection((host, port), timeout=remaining)
        ctx = _make_ssl_context(ca_file)
        tls_sock = ctx.wrap_socket(sock, server_hostname=host)
        try:
            remaining = max(0.05, deadline - time.monotonic())
            tls_sock.settimeout(remaining)
            host_header = host if port == 443 else f"{format_host(host)}:{port}"
            path = target.path or "/"
            tls_sock.sendall(
                (f"HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\n"
                 f"User-Agent: hakimi-proxy\r\nConnection: close\r\n\r\n").encode("latin1")
            )
            raw = bytearray()
            while b"\r\n" not in raw and len(raw) < 4096:
                chunk = tls_sock.recv(1024)
                if not chunk:
                    break
                raw.extend(chunk)
            status_line = bytes(raw).split(b"\r\n", 1)[0].decode("latin1", "replace").strip()
            match = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line, re.IGNORECASE)
            if not match:
                raise ValueError(f"目标响应异常:{status_line[:64]}")
            code = int(match.group(1))
            return {"ok": 100 <= code < 600, "reachable": True, "status_code": code}
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass
    except Exception as exc:
        return {"ok": False, "reachable": False, "status_code": None, "error": str(exc)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# --------------------------------------------------------------------------
# 系统代理采集(三平台)
# --------------------------------------------------------------------------


def _candidate_from_url(raw, source, default_protocol="", allow_socks_alias=False):
    """把原始地址转成候选。"""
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
    """候选去重键( socks5h 与 socks5 视为同一端点)。"""
    proto = "socks5" if cand["protocol"] == "socks5h" else cand["protocol"]
    return f"{proto}://{format_host(canonical_host(cand['host']))}:{cand['port']}"


def _host_port_key(host, port):
    """主机端口键。"""
    return f"{canonical_host(host)}:{port}"


def _dedupe_candidates(items):
    """候选去重。"""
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
    """去掉 gsettings/variant 的引号。"""
    text = str(raw or "").strip()
    if len(text) >= 2 and ((text[0] == "'" and text[-1] == "'") or (text[0] == '"' and text[-1] == '"')):
        return text[1:-1].strip()
    return text


def _run_quiet(cmd, timeout_s=1.2):
    """静默执行只读命令,返回 stdout(失败返回空串)。"""
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=max(0.2, timeout_s),
            check=False,
        )
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_gsettings_proxy(values):
    """解析 GNOME/DDE 的 gsettings 代理值。"""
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
            "system", default_protocol=proto, allow_socks_alias=True,
        )
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def _read_gsettings_schema(schema, timeout_s=1.2):
    """读取 gsettings 代理 schema。"""
    mode = _run_quiet(["gsettings", "get", schema, "mode"], timeout_s=timeout_s)
    if _unquote_gvariant(mode).lower() != "manual":
        return []
    values = {"mode": mode}
    for sub in ("https", "http", "socks"):
        values[f"{sub}_host"] = _run_quiet(["gsettings", "get", f"{schema}.{sub}", "host"], timeout_s=timeout_s)
        values[f"{sub}_port"] = _run_quiet(["gsettings", "get", f"{schema}.{sub}", "port"], timeout_s=timeout_s)
    return parse_gsettings_proxy(values)


def parse_kde_kioslaverc(text):
    """解析 KDE 的 kioslaverc 代理配置。"""
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    if not parser.has_section("Proxy Settings"):
        return []
    section = parser["Proxy Settings"]
    if str(section.get("ProxyType", "")).strip() != "1":
        return []
    out = []
    for key, proto in (("httpsProxy", "http"), ("httpProxy", "http"), ("socksProxy", "socks5")):
        raw = str(section.get(key, "")).strip()
        if not raw:
            continue
        parts = raw.split()
        if len(parts) == 2 and parts[1].isdigit():
            value = f"{parts[0]}:{parts[1]}"
        else:
            value = raw
        cand = _candidate_from_url(value, "system", default_protocol=proto, allow_socks_alias=True)
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def _read_kde_proxy(home_path, env):
    """读取 KDE kioslaverc。"""
    cfg_base = env.get("XDG_CONFIG_HOME") or os.path.join(home_path, ".config")
    kio_path = os.path.join(cfg_base, "kioslaverc")
    if not os.path.isfile(kio_path):
        return []
    try:
        with open(kio_path, "r", encoding="utf-8", errors="replace") as fh:
            return parse_kde_kioslaverc(fh.read())
    except OSError:
        return []


def parse_scutil_proxy(text):
    """解析 macOS ``scutil --proxy`` 输出。

    形如 ``HTTPEnable : 1`` / ``HTTPProxy : 127.0.0.1`` / ``HTTPPort : 7897``。
    """
    values = {}
    for line in str(text or "").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if key:
            values[key] = value
    out = []
    for host_key, port_key, proto in (
        ("HTTPSProxy", "HTTPSPort", "http"),
        ("HTTPProxy", "HTTPPort", "http"),
        ("SOCKSProxy", "SOCKSPort", "socks5"),
    ):
        enable_key = host_key.replace("Proxy", "Enable")
        if values.get(enable_key) != "1":
            continue
        host = values.get(host_key, "")
        port = values.get(port_key, "")
        if not host or not port.isdigit():
            continue
        cand = _candidate_from_url(f"{host}:{port}", "system", default_protocol=proto, allow_socks_alias=True)
        if cand:
            out.append(cand)
    return _dedupe_candidates(out)


def read_macos_system_proxy(timeout_s=1.5):
    """macOS:通过 ``scutil --proxy`` 读取系统代理。"""
    output = _run_quiet(["scutil", "--proxy"], timeout_s=timeout_s)
    if not output:
        return []
    return parse_scutil_proxy(output)


def parse_windows_reg_proxy(output):
    """解析 ``reg query`` 输出的 Windows IE 系统代理。"""
    text = str(output or "")
    enable = re.search(
        r"^[ \t]+ProxyEnable[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$",
        text, re.IGNORECASE | re.MULTILINE,
    )
    if not enable:
        return []
    raw_enable = enable.group(1).strip()
    try:
        enabled = int(raw_enable, 16) if raw_enable.lower().startswith("0x") else int(raw_enable, 10)
    except ValueError:
        return []
    if enabled != 1:
        return []
    server = re.search(
        r"^[ \t]+ProxyServer[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$",
        text, re.IGNORECASE | re.MULTILINE,
    )
    if not server:
        return []
    value = server.group(1).strip()
    if not value:
        return []
    if "=" not in value:
        cand = _candidate_from_url(value, "system", default_protocol="http", allow_socks_alias=True)
        return [cand] if cand else []

    buckets = {"https": [], "http": [], "socks": []}
    for part in value.split(";"):
        match = re.match(r"^([a-z0-9]+)\s*=\s*(.+)$", part.strip(), re.IGNORECASE)
        if not match:
            continue
        scheme = match.group(1).lower()
        if scheme in ("https", "http"):
            bucket, proto = scheme, "http"
        elif re.fullmatch(r"socks(?:5h?)?", scheme):
            bucket, proto = "socks", ("socks5h" if scheme == "socks5h" else "socks5")
        else:
            continue
        cand = _candidate_from_url(match.group(2).strip(), "system", default_protocol=proto, allow_socks_alias=True)
        if cand:
            buckets[bucket].append(cand)
    return _dedupe_candidates(buckets["https"] + buckets["http"] + buckets["socks"])


def read_windows_registry_proxy():
    """Windows:直接读注册表(零子进程、零黑框闪烁)。"""
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_INET_KEY) as key:
            enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
            if int(enable) != 1:
                return []
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
    except (OSError, ImportError):
        return []
    text = f"    ProxyEnable    REG_DWORD    {enable}\n    ProxyServer    REG_SZ    {server}\n"
    return parse_windows_reg_proxy(text)


def is_wsl_environment(env=None):
    """识别 WSL 环境。"""
    env = env if env is not None else os.environ
    if env.get("WSL_DISTRO_NAME") or env.get("WSL_INTEROP"):
        return True
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="replace") as fh:
            version = fh.read().lower()
        return "microsoft" in version or "wsl" in version
    except OSError:
        return False


def read_wsl_host_ip():
    """探测 WSL2 的 Windows 宿主 IP。"""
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
                match = re.match(r"^nameserver\s+(\d{1,3}(?:\.\d{1,3}){3})$", clean)
                if not match:
                    continue
                ip = match.group(1)
                if not ip.startswith("127.") and ip != "0.0.0.0":
                    return ip
    except OSError:
        pass
    return ""


def read_system_proxy_candidates(env=None, home_path=None, timeout_s=1.2, wsl=None, wsl_host_ip=None):
    """按平台采集系统代理候选。"""
    env = env if env is not None else os.environ
    home_path = home_path or os.path.expanduser("~")
    if env.get("AGY_PROXY_NO_SYSTEM") == "1":
        return []
    is_wsl = is_wsl_environment(env) if wsl is None else bool(wsl)
    found = []

    if os.name == "nt":
        found.extend(read_windows_registry_proxy())
        return _dedupe_candidates(found)

    if sys.platform == "darwin":
        found.extend(read_macos_system_proxy(timeout_s=timeout_s))
        return _dedupe_candidates(found)

    if is_wsl:
        host_ip = read_wsl_host_ip() if wsl_host_ip is None else wsl_host_ip
        reg_out = _run_quiet(["reg.exe", "query", WIN_INET_KEY], timeout_s=timeout_s)
        if not reg_out and os.path.isfile("/mnt/c/Windows/System32/reg.exe"):
            reg_out = _run_quiet(["/mnt/c/Windows/System32/reg.exe", "query", WIN_INET_KEY], timeout_s=timeout_s)
        for item in parse_windows_reg_proxy(reg_out):
            found.append(item)
            # WSL2 NAT 模式下 127.0.0.1 指向子系统,需映射为宿主 IP
            if host_ip and canonical_host(item["host"]) == "127.0.0.1":
                mapped = _candidate_from_url(f"{item['protocol']}://{host_ip}:{item['port']}", "system")
                if mapped:
                    found.append(mapped)
        return _dedupe_candidates(found)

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
    """采集环境变量中的代理。"""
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
    """候选排序键:验证通过 > 来源 > 协议 > 延迟。"""
    return (
        0 if item.get("verified") else 1,
        SOURCE_RANK.get(item.get("source"), 9),
        PROTOCOL_RANK.get(item.get("protocol"), 9),
        item.get("latency_ms", 999999),
        item.get("url", ""),
    )


def detect_local_proxies(env=None, home_path=None, verify_url=DEFAULT_VERIFY_URL,
                          ports=COMMON_PROXY_PORTS, timeout_ms=4500, tcp_timeout_ms=250,
                          probe_timeout_ms=3000, tunnel_only=False, ca_file=None):
    """自动检测本机可用代理。

    汇集三层候选(系统代理 / 环境变量 / 常见端口),端到端验证后按最优排序。
    """
    env = env if env is not None else os.environ
    home_path = home_path or os.path.expanduser("~")
    deadline = time.monotonic() + max(0.5, timeout_ms / 1000.0)
    wsl = is_wsl_environment(env)
    wsl_host_ip = read_wsl_host_ip() if wsl else ""
    scan_hosts = ["127.0.0.1", wsl_host_ip] if (wsl and wsl_host_ip) else ["127.0.0.1"]

    valid_ports = []
    for port in ports:
        try:
            number = int(port)
            if 1 <= number <= 65535 and number not in valid_ports:
                valid_ports.append(number)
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
            pool.submit(
                is_tcp_port_open, host, port,
                min(tcp_timeout_ms, max(50, remaining_ms())) / 1000.0,
            ): (host, port)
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
            remaining = remaining_ms()
            if remaining <= 0:
                return None
            res = probe_proxy(
                cand["url"], verify_url=verify_url,
                timeout_ms=min(probe_timeout_ms, remaining),
                tunnel_only=tunnel_only, ca_file=ca_file,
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


# --------------------------------------------------------------------------
# 配置持久化
# --------------------------------------------------------------------------


def config_path():
    """代理配置文件路径。"""
    override = os.environ.get("HAKIMI_PROXY_CONFIG")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    from core import platform_adapter
    return os.path.join(platform_adapter.config_dir(), "proxy.json")


def default_config():
    """默认配置。"""
    return {
        "version": 1,
        "enabled": True,
        "url": "",
        "bypass": DEFAULT_PROXY_BYPASS,
        "force_http1": True,
        "auto_detect": True,
        "verify_url": DEFAULT_VERIFY_URL,
    }


def load_config():
    """读取代理配置(损坏时回退默认值)。"""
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
    if isinstance(raw.get("verify_url"), str) and raw["verify_url"].startswith("https://"):
        cfg["verify_url"] = raw["verify_url"].strip()
    return cfg


def save_config(cfg):
    """原子写入代理配置(POSIX 下权限 0600)。"""
    path = config_path()
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".proxy.json.", dir=directory)
    try:
        if os.name != "nt":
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


def resolve_effective_proxy(proxy=None, bypass=None, force_http1=None, no_proxy=False,
                            auto=False, verify_url=None, ca_file=None, cfg=None):
    """按优先级解析本次运行的代理配置。

    优先级:显式参数 > 已保存配置 > 自动检测。
    返回 ``(spec, 来源描述)``。
    """
    cfg = cfg if cfg is not None else load_config()

    final_bypass = cfg["bypass"]
    if bypass is not None:
        norm_bp = normalize_proxy_bypass(bypass)
        if not norm_bp:
            raise ProxyError(f"无效的 bypass 规则:{bypass}")
        final_bypass = norm_bp

    h1 = cfg["force_http1"]
    if force_http1 is True:
        h1 = True
    elif force_http1 is False:
        h1 = False

    if no_proxy:
        return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "disabled"

    if proxy:
        norm = normalize_proxy_url(proxy)
        if not norm:
            raise ProxyError(f"无效的代理地址:{proxy}")
        return build_proxy_spec(norm, bypass=final_bypass, force_http1=h1, enabled=True), "cli"

    force_auto = bool(auto)
    target_url = verify_url or cfg.get("verify_url") or DEFAULT_VERIFY_URL

    if not force_auto and not cfg["enabled"]:
        return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "config-disabled"

    if not force_auto and cfg["url"]:
        info = parse_normalized_proxy(cfg["url"])
        # 已配置代理端口可达时直接复用(零探测开销)
        if is_tcp_port_open(info["host"], info["port"], timeout_s=0.35):
            return build_proxy_spec(cfg["url"], bypass=final_bypass, force_http1=h1, enabled=True), "config"
        if not cfg.get("auto_detect", True):
            return build_proxy_spec(cfg["url"], bypass=final_bypass, force_http1=h1, enabled=True), "config-unreachable"

    if force_auto or cfg.get("auto_detect", True):
        detected = detect_local_proxies(verify_url=target_url, ca_file=ca_file)
        rec = detected.get("recommended")
        if rec:
            return build_proxy_spec(rec["url"], bypass=final_bypass, force_http1=h1, enabled=True), f"auto:{rec['source']}"

    if cfg["url"]:
        return build_proxy_spec(cfg["url"], bypass=final_bypass, force_http1=h1, enabled=True), "config-fallback"
    return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "none"


# --------------------------------------------------------------------------
# 桌面端发现与直启
# --------------------------------------------------------------------------


def discover_desktop_binary(explicit=None):
    """发现桌面端主可执行文件。"""
    if explicit:
        path = os.path.abspath(os.path.expanduser(explicit))
        if os.path.isfile(path):
            return path
        return None

    from core import platform_adapter

    candidates = []
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        if local:
            candidates.append(os.path.join(local, "Programs", "Antigravity", "Antigravity.exe"))
            candidates.append(os.path.join(local, "Antigravity", "Antigravity.exe"))
        candidates.append(os.path.join(program_files, "Antigravity", "Antigravity.exe"))
    elif sys.platform == "darwin":
        # 直接定位 .app 内的主可执行文件,不用 open -a —— open 由 launchd 拉起,
        # 不继承调用者的 HTTP_PROXY 与 GODEBUG。
        home = os.path.expanduser("~")
        for root in (os.path.join(home, "Applications", "Antigravity.app"), "/Applications/Antigravity.app"):
            candidates.append(os.path.join(root, "Contents", "MacOS", "Antigravity"))
    else:
        home = os.path.expanduser("~")
        candidates.extend([
            os.path.join(home, ".local", "share", "antigravity", "antigravity"),
            os.path.join(home, ".local", "opt", "antigravity", "antigravity"),
            "/opt/antigravity/antigravity",
            "/usr/share/antigravity/antigravity",
        ])
        which = platform_adapter._which("antigravity")
        if which:
            candidates.append(which)

    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def desktop_launch_args(spec, extra_args=None):
    """构造桌面端启动参数。"""
    args = list(chromium_proxy_args(spec))
    args.extend(extra_args or [])
    return args


def launch_desktop(desktop_bin, spec, extra_args=None, dry_run=False):
    """脱离式直启桌面端(注入代理环境 + Chromium 参数)。"""
    launch_args = desktop_launch_args(spec, extra_args)
    target_env = build_target_env(os.environ, spec, for_desktop=True)

    plan = {
        "ok": True,
        "dry_run": bool(dry_run),
        "command": desktop_bin,
        "args": launch_args,
        "proxy": {
            "enabled": spec["enabled"],
            "display_url": spec["display_url"],
            "bypass": spec["bypass"],
            "force_http1": spec["force_http1"],
        },
        "proxy_env": sanitize_proxy_env_for_display(
            build_proxy_env_updates(spec, target_env.get("GODEBUG", "")), spec["url"], spec["display_url"],
        ),
    }
    if dry_run:
        return plan

    kwargs = {
        "cwd": os.path.dirname(desktop_bin) or None,
        "env": target_env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen([desktop_bin, *launch_args], **kwargs)
    return {**plan, "launched": True, "pid": proc.pid}


# --------------------------------------------------------------------------
# 终端环境导出
# --------------------------------------------------------------------------


def detect_shell():
    """推断当前 shell。"""
    if os.name == "nt":
        return "powershell" if os.environ.get("PSModulePath") else "cmd"
    shell = os.environ.get("SHELL", "")
    if shell.endswith("fish"):
        return "fish"
    if shell.endswith("powershell") or shell.endswith("pwsh"):
        return "powershell"
    return "sh"


def render_env_exports(spec, shell, unset=False):
    """渲染 shell 环境导出语句。"""
    if unset:
        keys = list(PROXY_ENV_ALL_KEYS) + [MANAGED_SPEC_ENV]
        if shell == "fish":
            lines = [f"set -e {k};" for k in keys]
        else:
            lines = ["unset " + " ".join(keys)]
        return "\n".join(lines)

    updates = build_proxy_env_updates(spec, os.environ.get("GODEBUG", ""))
    if shell == "fish":
        return "\n".join(f"set -gx {k} {shlex.quote(v)};" for k, v in updates.items())
    return "\n".join(f"export {k}={shlex.quote(v)}" for k, v in updates.items())


def run_with_proxy(binary, spec, extra_args=None):
    """以代理环境运行指定程序(Unix 用 execvpe,Windows 用 subprocess 透传退出码)。"""
    extra_args = list(extra_args or [])
    target_env = build_target_env(os.environ, spec, for_desktop=False)
    if os.name == "nt":
        result = subprocess.run([binary, *extra_args], env=target_env)
        return result.returncode
    os.execvpe(binary, [binary, *extra_args], target_env)
    return 0
