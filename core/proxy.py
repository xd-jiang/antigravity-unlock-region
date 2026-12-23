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
import shutil
import signal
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
WIN_INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
WIN_INET_REG_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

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
DESKTOP_ENTRY_NAME = "antigravity-proxy.desktop"
DESKTOP_SHORTCUT_NAME = "Antigravity (Proxy).desktop"
DESKTOP_MANAGED_MARKER = "X-Agy-Proxy-Managed=true"
WRAPPER_MARKER = "# agy-proxy-wrapper"
DEBUG_FLAG = "--remote-debugging-port=0"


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
    if scheme not in ALLOWED_PROTOCOLS or parsed.netloc.count("@") > 1:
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


def build_proxy_spec(url, bypass=DEFAULT_PROXY_BYPASS, force_http1=True, enabled=True, direct=False):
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
        "direct": bool(direct),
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
    elif base_godebug and "http2client=0" in [t.strip() for t in base_godebug.split(",")]:
        # Explicitly remove a value previously exported by this tool.
        cleaned = merge_godebug_http1(base_godebug, False)
        updates["GODEBUG"] = cleaned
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

    if (spec and spec.get("direct")) or any(
            key.upper() == MANAGED_SPEC_ENV for key in env):
        proxy_keys = {key.upper() for key in PROXY_ENV_ALL_KEYS}
        proxy_keys.add(MANAGED_SPEC_ENV)
        for key in list(env):
            if key.upper() in proxy_keys:
                env.pop(key, None)
        godebug_keys = [key for key in env if key.upper() == "GODEBUG"]
        existing_godebug = next(
            (env[key] for key in godebug_keys if key == "GODEBUG"),
            env[godebug_keys[0]] if godebug_keys else "",
        )
        for key in godebug_keys:
            env.pop(key, None)
        cleaned = merge_godebug_http1(existing_godebug, False)
        if cleaned:
            env["GODEBUG"] = cleaned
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


def _build_socks5_connect_packet(target_host, target_port, remote_dns=True):
    """构造 SOCKS5 CONNECT 请求包; ``remote_dns=False`` 时先在本地解析域名。"""
    clean = str(target_host or "").strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        ip = None

    if ip is None and not remote_dns:
        try:
            infos = socket.getaddrinfo(clean, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ConnectionError("无法在本地解析验证目标域名") from exc
        for family, _socktype, _proto, _canonname, sockaddr in infos:
            candidate = sockaddr[0]
            try:
                ip = ipaddress.ip_address(candidate)
                break
            except ValueError:
                continue
        if ip is None:
            raise ConnectionError("无法在本地解析验证目标域名")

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

        sock.sendall(_build_socks5_connect_packet(target_host, target_port, remote_dns=(proxy_info["protocol"] == "socks5h")))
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


def _parse_https_verify_url(raw_url):
    """安全解析验证地址;非法端口或括号不向调用方抛出 ``ValueError``。"""
    if not isinstance(raw_url, str):
        return None
    value = raw_url.strip()
    if not value or len(value) > 2048 or UNSAFE_URL_RE.search(value):
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None):
            return None
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return parsed


def mask_url_credentials(raw):
    """隐藏文本中 URL authority 的 userinfo,包括格式错误的 URL。"""
    value = str(raw or "")
    redacted = re.sub(
        r"(?i)([a-z][a-z0-9+.-]*://)([^/\s?#@]*@)",
        r"\1***@",
        value,
    )
    return _redact_userinfo(redacted) or redacted


def valid_https_verify_url(raw_url):
    """返回规范化验证地址,非法地址返回 ``None``。"""
    parsed = _parse_https_verify_url(raw_url)
    return str(raw_url).strip() if parsed is not None else None


def probe_proxy(raw_url, verify_url=DEFAULT_VERIFY_URL, timeout_ms=4500, tunnel_only=False, ca_file=None):
    """端到端探测代理:协议握手 + 隧道 + 目标 TLS/HEAD。"""
    display_target = mask_url_credentials(verify_url)
    norm = normalize_proxy_url(raw_url)
    if not norm:
        return {
            "ok": False, "verified": False, "reachable": False, "tunnel_ok": False,
            "needs_auth": False, "latency_ms": 0, "url": "", "target_url": display_target,
            "error": "代理地址无效,请使用 http://、https://、socks5:// 或 socks5h:// 开头",
        }

    target = _parse_https_verify_url(verify_url)
    if target is None:
        return {
            "ok": False, "verified": False, "reachable": False, "tunnel_ok": False,
            "needs_auth": False, "latency_ms": 0, "url": mask_proxy_url(norm),
            "target_url": display_target, "error": "验证目标必须是有效的 https:// 地址",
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
            "url": mask_proxy_url(norm), "target_url": display_target,
        }
    except Exception as exc:
        needs_auth = bool(getattr(exc, "needs_auth", False))
        exc_status = getattr(exc, "status_code", None)
        reachable = bool(isinstance(exc, (PermissionError, ValueError)) or tunnel_ok or exc_status is not None)
        if isinstance(exc, socket.timeout):
            msg = f"代理连接超时({proxy_info['host']}:{proxy_info['port']})"
        elif isinstance(exc, ConnectionRefusedError):
            msg = f"代理端口 {proxy_info['host']}:{proxy_info['port']} 无法连接(连接被拒绝)"
        elif exc_status is not None:
            msg = f"代理拒绝转发目标地址(HTTP {exc_status})"
        elif needs_auth:
            msg = "代理需要身份验证"
        else:
            # 异常文本可能包含代理 URL 或认证头,诊断只输出稳定的错误类型。
            msg = f"代理探测失败({exc.__class__.__name__})"
        return {
            "ok": False, "verified": False, "reachable": reachable, "tunnel_ok": tunnel_ok,
            "needs_auth": needs_auth, "status_code": exc_status or status_code, "http_status": None,
            "latency_ms": max(0, int(round((time.monotonic() - started) * 1000))),
            "url": mask_proxy_url(norm), "target_url": display_target, "error": msg,
        }
    finally:
        if tunnel_sock is not None:
            try:
                tunnel_sock.close()
            except OSError:
                pass


def probe_direct(verify_url=DEFAULT_VERIFY_URL, timeout_ms=4500, ca_file=None):
    """探测直连 / 全局 TUN 可用性。"""
    target = _parse_https_verify_url(verify_url)
    if target is None:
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
        reg_out = _run_quiet(["reg.exe", "query", WIN_INET_REG_KEY], timeout_s=timeout_s)
        if not reg_out and os.path.isfile("/mnt/c/Windows/System32/reg.exe"):
            reg_out = _run_quiet(["/mnt/c/Windows/System32/reg.exe", "query", WIN_INET_REG_KEY], timeout_s=timeout_s)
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
        "verify_url": mask_url_credentials(verify_url),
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
        "debug_port": False,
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
    if isinstance(raw.get("debug_port"), bool):
        cfg["debug_port"] = raw["debug_port"]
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
            raise ProxyError("无效的 bypass 规则")
        final_bypass = norm_bp

    h1 = cfg["force_http1"]
    if force_http1 is True:
        h1 = True
    elif force_http1 is False:
        h1 = False

    if no_proxy:
        return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False, direct=True), "disabled"

    if proxy:
        norm = normalize_proxy_url(proxy)
        if not norm:
            raise ProxyError("无效的代理地址")
        return build_proxy_spec(norm, bypass=final_bypass, force_http1=h1, enabled=True), "cli"

    force_auto = bool(auto)
    target_url = verify_url or cfg.get("verify_url") or DEFAULT_VERIFY_URL
    if valid_https_verify_url(target_url) is None:
        raise ProxyError("验证地址无效,必须是有效的 https:// URL")

    if not force_auto and not cfg["enabled"]:
        return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "config-disabled"

    if not force_auto and cfg["url"]:
        info = parse_normalized_proxy(cfg["url"])
        # 已配置代理端口可达时直接复用(零探测开销)
        if is_tcp_port_open(info["host"], info["port"], timeout_s=0.35):
            return build_proxy_spec(cfg["url"], bypass=final_bypass, force_http1=h1, enabled=True), "config"
        if not cfg.get("auto_detect", True):
            return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "config-unreachable"

    if force_auto or cfg.get("auto_detect", True):
        detected = detect_local_proxies(verify_url=target_url, ca_file=ca_file)
        rec = detected.get("recommended")
        if rec:
            return build_proxy_spec(rec["url"], bypass=final_bypass, force_http1=h1, enabled=True), f"auto:{rec['source']}"

    if cfg["url"]:
        return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "config-unreachable"
    return build_proxy_spec("", bypass=final_bypass, force_http1=h1, enabled=False), "none"


# --------------------------------------------------------------------------
# agy CLI / 桌面端发现、进程控制与 Linux 托管集成
# --------------------------------------------------------------------------


def is_our_wrapper(path):
    """判断路径是否为本工具安装的 agy 代理 wrapper 脚本。"""
    if not path or not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            lines = fh.read(512).splitlines()
        return (len(lines) >= 2 and lines[1].decode("utf-8", "strict") == WRAPPER_MARKER)
    except (OSError, UnicodeError):
        return False


def is_executable_file(path):
    """判断路径是否为可执行文件（Windows 上仅检查非目录文件）。"""
    if not path or not os.path.isfile(path):
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def discover_agy_binary(explicit=None):
    """发现真实 agy CLI 二进制（自动跳过自身 wrapper 并定位 agy.real，防递归死循环）。"""
    if explicit:
        abs_p = os.path.abspath(os.path.expanduser(explicit))
        if not is_executable_file(abs_p):
            raise FileNotFoundError(f"找不到可执行的 agy 二进制：{abs_p}")
        if is_our_wrapper(abs_p):
            raise ValueError(f"不能指向 agy-proxy 自身 wrapper（防递归死循环）：{abs_p}")
        return abs_p

    home = os.path.expanduser("~")
    candidates = []
    env_bin = os.environ.get("AGY_CLI_BIN")
    if env_bin:
        candidates.append(env_bin)

    if os.name == "nt":
        profile = os.environ.get("USERPROFILE", home)
        local = os.environ.get("LOCALAPPDATA", "")
        candidates.extend([
            os.path.join(profile, ".local", "bin", "agy.real.exe"),
            os.path.join(profile, ".local", "bin", "agy.exe"),
            os.path.join(profile, ".antigravity", "bin", "agy.exe"),
        ])
        if local:
            candidates.append(os.path.join(local, "Programs", "antigravity", "bin", "agy.exe"))
        for d in os.environ.get("PATH", "").split(os.pathsep):
            if d:
                candidates.append(os.path.join(d, "agy.exe"))
    else:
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
        if sys.platform == "darwin":
            candidates.append("/opt/homebrew/bin/agy")
        candidates.extend(["/usr/local/bin/agy", "/usr/bin/agy"])

    seen = set()
    for raw in candidates:
        if not raw:
            continue
        p = os.path.abspath(os.path.expanduser(raw))
        real = os.path.normcase(os.path.realpath(p))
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
    if os.environ.get("AGY_PROXY_NO_PROC") == "1" or not os.path.isdir("/proc") or not hasattr(os, "getuid"):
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
    """发现桌面端主可执行文件（支持文件或安装根目录）。"""
    if explicit:
        path = os.path.abspath(os.path.expanduser(explicit))
        if os.path.isdir(path):
            names = ("Antigravity.exe", "antigravity.exe") if os.name == "nt" else ("antigravity", "Antigravity")
            for name in names:
                cand = os.path.join(path, name)
                if is_executable_file(cand):
                    return cand
            mac_bin = os.path.join(path, "Contents", "MacOS", "Antigravity")
            if is_executable_file(mac_bin):
                return mac_bin
            return None
        if is_executable_file(path):
            return path
        return None

    from core import platform_adapter

    candidates = []
    if os.name == "nt":
        env_bin = os.environ.get("ANTIGRAVITY_DESKTOP_BIN") or os.environ.get("ANTIGRAVITY_BIN")
        if env_bin:
            candidates.append(env_bin)
        local = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        if local:
            candidates.append(os.path.join(local, "Programs", "Antigravity", "Antigravity.exe"))
            candidates.append(os.path.join(local, "Antigravity", "Antigravity.exe"))
        candidates.append(os.path.join(program_files, "Antigravity", "Antigravity.exe"))
    elif sys.platform == "darwin":
        # 直接定位 .app 内的主可执行文件,不用 open -a —— open 由 launchd 拉起,
        # 不继承调用者的 HTTP_PROXY 与 GODEBUG。
        env_bin = os.environ.get("ANTIGRAVITY_DESKTOP_BIN") or os.environ.get("ANTIGRAVITY_BIN")
        if env_bin:
            candidates.append(env_bin)
        home = os.path.expanduser("~")
        for root in (os.path.join(home, "Applications", "Antigravity.app"), "/Applications/Antigravity.app"):
            candidates.append(os.path.join(root, "Contents", "MacOS", "Antigravity"))
    else:
        home = os.path.expanduser("~")
        candidates.extend([
            os.environ.get("ANTIGRAVITY_DESKTOP_BIN"),
            os.environ.get("ANTIGRAVITY_BIN"),
            os.environ.get("APPIMAGE"),
            platform_adapter._which("antigravity"),
            "/usr/share/antigravity/antigravity",
            "/opt/Antigravity/antigravity",
            "/opt/antigravity/antigravity",
            "/usr/bin/antigravity",
            os.path.join(home, ".local", "share", "antigravity", "antigravity"),
            os.path.join(home, ".local", "opt", "antigravity", "antigravity"),
            os.path.join(home, "Applications", "Antigravity", "antigravity"),
        ])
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
            p = os.path.join(p, "Antigravity.exe" if os.name == "nt" else "antigravity")
        real = os.path.normcase(os.path.realpath(p))
        if real in seen:
            continue
        seen.add(real)
        if is_executable_file(p) and not is_our_wrapper(p):
            return p
    return None


def discover_desktop_icon(desktop_bin=""):
    """查找 Linux 桌面端图标。"""
    home = os.path.expanduser("~")
    _, xdg_icons = _desktop_candidates_from_xdg(home)
    for icon in xdg_icons:
        if icon:
            return icon
    if desktop_bin:
        root = os.path.dirname(os.path.realpath(desktop_bin))
        for rel in ("resources/app/icon.png", "resources/icon.png", "icon.png", "antigravity.png"):
            cand = os.path.join(root, rel)
            if os.path.isfile(cand):
                return cand
    return "antigravity"


def find_running_desktop_pids(target_bin):
    """查找正在运行的桌面端进程，返回 (main_pids, all_pids)。"""
    if os.environ.get("AGY_PROXY_NO_PROC") == "1":
        return [], []
    if sys.platform == "linux" and os.path.isdir("/proc") and hasattr(os, "getuid"):
        target_real = os.path.realpath(target_bin)
        my_uid = os.getuid()
        my_pid = os.getpid()
        main_pids, all_pids = [], []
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

    from core import platform_adapter
    norm = os.path.normcase(os.path.realpath(target_bin))
    pids = platform_adapter.running_pids_for_paths({norm}).get(norm, [])
    return pids, pids


def stop_running_desktop(target_bin):
    """优雅终止运行中的桌面端进程并返回停止的进程数量。"""
    main_pids, all_pids = find_running_desktop_pids(target_bin)
    if not all_pids:
        return 0
    if sys.platform != "linux" or not hasattr(os, "kill"):
        from core import platform_adapter
        stopped = platform_adapter.stop_processes(main_pids or all_pids)
        return len(stopped)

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
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    time.sleep(0.4)
    return len(all_pids)


def xdg_applications_dir():
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "applications")


def xdg_desktop_dir():
    home = os.path.expanduser("~")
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


def _desktop_exec_arg(value):
    """按 Desktop Entry Exec 语法引用单个参数(不使用 shell quoting)。"""
    text = os.path.abspath(os.path.expanduser(value))
    if any(ord(char) < 0x20 or ord(char) == 0x7f for char in text):
        raise ValueError("桌面 Exec 参数包含控制字符")
    escaped = (text.replace("\\", "\\\\")
               .replace('"', '\\"')
               .replace("`", "\\`")
               .replace("$", "\\$")
               .replace("%", "%%"))
    return '"' + escaped + '"'


def build_desktop_entry_content(*, script_path, icon="antigravity", debug_port=False, desktop_bin=""):
    """生成受托管标记保护的 Linux .desktop 直启文件内容。"""
    icon = str(icon or "antigravity")
    if any(ord(char) < 0x20 or ord(char) == 0x7f for char in icon):
        raise ValueError("桌面图标字段包含控制字符")
    cmd_parts = ["/usr/bin/env", "python3", _desktop_exec_arg(script_path), "proxy", "desktop"]
    if debug_port:
        cmd_parts.append("--debug-port")
    if desktop_bin:
        cmd_parts.extend(["--app", _desktop_exec_arg(desktop_bin)])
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


def is_managed_desktop_file(path):
    """确认 .desktop 文件包含独立托管标记行,防止误删用户自有快捷方式。"""
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return any(line.rstrip("\r\n") == DESKTOP_MANAGED_MARKER for line in fh)
    except OSError:
        return False


def build_agy_wrapper_script(script_path, real_bin):
    """生成 agy CLI 无感代理包装器脚本（指向主入口 unlock-region.py proxy agy）。"""
    return "\n".join([
        "#!/bin/sh",
        WRAPPER_MARKER,
        f"PROXY_SCRIPT={shlex.quote(os.path.abspath(script_path))}",
        f"REAL_AGY={shlex.quote(os.path.abspath(real_bin))}",
        'if [ ! -f "$PROXY_SCRIPT" ]; then',
        '  exec "$REAL_AGY" "$@"',
        "fi",
        'exec /usr/bin/env python3 "$PROXY_SCRIPT" proxy agy --binary "$REAL_AGY" -- "$@"',
        "",
    ])


def desktop_launch_args(spec, extra_args=None, debug_port=False):
    """构造桌面端启动参数。"""
    extra = list(extra_args or [])
    args = []
    if debug_port and not any(a.startswith("--remote-debugging-port") for a in extra):
        args.append(DEBUG_FLAG)
    args.extend(chromium_proxy_args(spec))
    args.extend(extra)
    return args


def launch_desktop(desktop_bin, spec, extra_args=None, dry_run=False, debug_port=False):
    """脱离式直启桌面端(注入代理环境 + Chromium 参数)。"""
    launch_args = desktop_launch_args(spec, extra_args, debug_port=debug_port)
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


def _ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def render_env_exports(spec, shell, unset=False):
    """渲染四类 shell (sh / fish / powershell / cmd) 环境导出或清除语句。"""
    raw_godebug = os.environ.get("GODEBUG", "")
    has_http1_token = "http2client=0" in [t.strip() for t in raw_godebug.split(",") if t.strip()]
    cleaned_godebug = merge_godebug_http1(raw_godebug, False)
    if unset:
        keys = list(PROXY_ENV_ALL_KEYS) + [MANAGED_SPEC_ENV]
        if shell == "fish":
            lines = [f"set -e {k};" for k in keys]
            if cleaned_godebug:
                lines.append(f"set -gx GODEBUG {shlex.quote(cleaned_godebug)};")
            else:
                lines.append("set -e GODEBUG;")
            return "\n".join(lines)
        if shell == "powershell":
            lines = [f"Remove-Item Env:{k} -ErrorAction SilentlyContinue" for k in keys]
            if cleaned_godebug:
                lines.append(f"$env:GODEBUG = {_ps_quote(cleaned_godebug)}")
            else:
                lines.append("Remove-Item Env:GODEBUG -ErrorAction SilentlyContinue")
            return "\n".join(lines)
        if shell == "cmd":
            lines = [f'set "{k}="' for k in keys]
            if cleaned_godebug:
                lines.append(f'set "GODEBUG={cleaned_godebug}"')
            else:
                lines.append('set "GODEBUG="')
            return "\n".join(lines)
        lines = ["unset " + " ".join(keys)]
        if cleaned_godebug:
            lines.append(f"export GODEBUG={shlex.quote(cleaned_godebug)}")
        elif has_http1_token:
            lines.append("unset GODEBUG")
        return "\n".join(lines)

    if spec and spec.get("direct"):
        return render_env_exports(None, shell, unset=True)
    updates = build_proxy_env_updates(spec, raw_godebug)
    if shell == "fish":
        return "\n".join(
            f"set -e {k};" if (k == "GODEBUG" and v == "") else f"set -gx {k} {shlex.quote(v)};"
            for k, v in updates.items()
        )
    if shell == "powershell":
        # Windows 环境变量大小写不敏感，去重写入大写规范键
        deduped = _dedupe_env_keys(updates)
        return "\n".join(
            f"Remove-Item Env:{k} -ErrorAction SilentlyContinue" if (k == "GODEBUG" and v == "") else f"$env:{k} = {_ps_quote(v)}"
            for k, v in deduped.items()
        )
    if shell == "cmd":
        deduped = _dedupe_env_keys(updates)
        return "\n".join(f'set "{k}={v}"' for k, v in deduped.items())
    return "\n".join(
        f"unset {k}" if (k == "GODEBUG" and v == "") else f"export {k}={shlex.quote(v)}"
        for k, v in updates.items()
    )


def run_with_proxy(binary, spec, extra_args=None):
    """以代理环境运行指定程序(Unix 用 execvpe,Windows 用 subprocess 透传退出码)。"""
    extra_args = list(extra_args or [])
    target_env = build_target_env(os.environ, spec, for_desktop=False)
    if os.name == "nt":
        result = subprocess.run([binary, *extra_args], env=target_env)
        return result.returncode
    os.execvpe(binary, [binary, *extra_args], target_env)
    return 0
