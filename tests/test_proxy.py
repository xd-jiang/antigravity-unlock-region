"""三平台独立代理引擎测试。

协议相关用例全部跑**真实的回环网络栈**:测试内启动本地 HTTP CONNECT 代理、
带认证的 407 代理、HTTPS(TLS-in-TLS)代理、SOCKS5 / SOCKS5H 代理,以及一个
自签证书的 HTTPS 目标服务器,走完整握手与 HEAD 请求。

其余用例覆盖 URL 规范化、凭据脱敏、回环绕过强锁定、GODEBUG 幂等注入、
三平台系统代理文本解析与桌面直启环境构造。
"""

import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from core import proxy as proxy_mod


# --------------------------------------------------------------------------
# 本地测试服务器
# --------------------------------------------------------------------------


class _EchoTarget:
    """自签证书的 HTTPS 目标服务器。"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.cert_dir = tempfile.mkdtemp(prefix="hakimi-cert-")
        self.cert = os.path.join(self.cert_dir, "cert.pem")
        self._make_cert()
        if self.cert is None:
            self.sock.close()
            shutil.rmtree(self.cert_dir, ignore_errors=True)
            raise unittest.SkipTest("openssl 不可用,无法生成自签证书")
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(self.cert)
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _make_cert(self):
        """用 openssl 生成自签证书;没有 openssl 时跳过证书测试。"""
        try:
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", self.cert, "-out", self.cert, "-days", "1",
                    "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                ],
                check=True, capture_output=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            self.cert = None

    def _serve(self):
        while not self._stop:
            try:
                self.sock.settimeout(0.5)
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            tls = self.ctx.wrap_socket(conn, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                chunk = tls.recv(1024)
                if not chunk:
                    break
                request += chunk
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            tls.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        if hasattr(self, "thread"):
            self.thread.join(timeout=1)
        shutil.rmtree(self.cert_dir, ignore_errors=True)


class _ConnectProxy:
    """本地 HTTP CONNECT 代理(可选 Basic 认证)。"""

    def __init__(self, require_auth=False, username="user", password="secret"):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.require_auth = require_auth
        self.username = username
        self.password = password
        self.last_connect = None
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                self.sock.settimeout(0.5)
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(10)
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                request += chunk
            if self.require_auth and b"Proxy-Authorization" not in request:
                conn.sendall(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Proxy-Authenticate: Basic realm=\"test\"\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
                return
            first = request.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            self.last_connect = parts[1]
            host, _, port = parts[1].rpartition(":")
            upstream = socket.create_connection((host, int(port)), timeout=10)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._pipe(conn, upstream)
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(a, b):
        def copy(src, dst):
            try:
                while True:
                    data = src.recv(4096)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=copy, args=(a, b), daemon=True)
        t2 = threading.Thread(target=copy, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join(10)
        t2.join(10)
        for sock in (a, b):
            try:
                sock.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


class _Socks5Proxy:
    """本地 SOCKS5 代理(可选用户名密码认证)。"""

    def __init__(self, require_auth=False, username="user", password="secret", force_remote_dns=False):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.require_auth = require_auth
        self.username = username
        self.password = password
        self.force_remote_dns = force_remote_dns
        self.last_atyp = None
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                self.sock.settimeout(0.5)
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(10)
            version, nmethods = struct.unpack("!BB", conn.recv(2))
            methods = conn.recv(nmethods)
            if self.require_auth:
                if 0x02 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x02")
                # RFC 1929: VER(1) ULEN(1) UNAME PLEN(1) PASSWD
                conn.recv(1)
                ulen = conn.recv(1)[0]
                user = conn.recv(ulen).decode("utf-8", "replace")
                plen = conn.recv(1)[0]
                password = conn.recv(plen).decode("utf-8", "replace")
                if user != self.username or password != self.password:
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")

            header = conn.recv(4)
            if len(header) < 4:
                return
            _ver, _rep, _rsv, atyp = header
            self.last_atyp = atyp
            if atyp == 0x01:
                host = socket.inet_ntoa(conn.recv(4))
            elif atyp == 0x03:
                length = conn.recv(1)[0]
                host = conn.recv(length).decode("utf-8", "replace")
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
            else:
                conn.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
                return
            port = struct.unpack("!H", conn.recv(2))[0]
            if host == "localhost":
                host = "127.0.0.1"
            upstream = socket.create_connection((host, port), timeout=10)
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port))
            _ConnectProxy._pipe(conn, upstream)
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


class _TlsConnectProxy(_ConnectProxy):
    """先做 TLS 再做 CONNECT 的代理(模拟 https:// 代理)。"""

    def __init__(self, target, **kwargs):
        super().__init__(**kwargs)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(target.cert)

    def _handle(self, conn):
        try:
            conn.settimeout(10)
            tls = self.ctx.wrap_socket(conn, server_side=True)
        except (OSError, ssl.SSLError):
            return
        try:
            tls.settimeout(10)
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                chunk = tls.recv(1024)
                if not chunk:
                    break
                request += chunk
            if self.require_auth and b"Proxy-Authorization" not in request:
                tls.sendall(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Proxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n"
                )
                return
            first = request.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                tls.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            host, _, port = parts[1].rpartition(":")
            upstream = socket.create_connection((host, int(port)), timeout=10)
            tls.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _ConnectProxy._pipe(tls, upstream)
        except (OSError, ValueError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass


# --------------------------------------------------------------------------
# URL 与脱敏
# --------------------------------------------------------------------------


class UrlNormalizationTests(unittest.TestCase):
    """代理地址规范化与校验。"""

    def test_accepts_all_supported_protocols(self):
        for url in ("http://127.0.0.1:7897", "https://127.0.0.1:7897",
                    "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"):
            self.assertIsNotNone(proxy_mod.normalize_proxy_url(url), url)

    def test_rejects_unknown_protocol(self):
        self.assertIsNone(proxy_mod.normalize_proxy_url("ftp://127.0.0.1:21"))
        self.assertIsNone(proxy_mod.normalize_proxy_url("socks4://127.0.0.1:1080"))

    def test_rejects_injection_characters(self):
        """内嵌空格 / 控制字符 / shell 元字符必须被拒绝。"""
        for url in ("http://127.0.0.1:78 97", "http://127.0.0.1:7897\n",
                    "http://127.0.0.1:7897;rm", "http://127.0.0.1:7897`id`",
                    "http://127.0.0.1:7897|cat", "http://127.0.0.1:7897$x"):
            self.assertIsNone(proxy_mod.normalize_proxy_url(url), url)

    def test_trailing_whitespace_is_stripped(self):
        """首尾空白属于无伤输入,应被规范化而非拒绝。"""
        self.assertEqual(
            proxy_mod.normalize_proxy_url("  http://127.0.0.1:7897  "),
            "http://127.0.0.1:7897",
        )

    def test_rejects_invalid_port(self):
        self.assertIsNone(proxy_mod.normalize_proxy_url("http://127.0.0.1:0"))
        self.assertIsNone(proxy_mod.normalize_proxy_url("http://127.0.0.1:99999"))

    def test_rejects_multiple_raw_userinfo_separators(self):
        self.assertIsNone(proxy_mod.normalize_proxy_url("http://user@shadow@host.example:8080"))

    def test_rejects_empty_host(self):
        self.assertIsNone(proxy_mod.normalize_proxy_url("http://:7897"))
        self.assertIsNone(proxy_mod.normalize_proxy_url("http://0.0.0.0:7897"))

    def test_normalizes_ipv6(self):
        norm = proxy_mod.normalize_proxy_url("http://[::1]:7897")
        self.assertEqual(norm, "http://[::1]:7897")

    def test_default_port_per_scheme(self):
        self.assertEqual(proxy_mod.default_port_for_scheme("http"), 80)
        self.assertEqual(proxy_mod.default_port_for_scheme("https"), 443)
        self.assertEqual(proxy_mod.default_port_for_scheme("socks5"), 1080)

    def test_socks_alias_only_when_allowed(self):
        self.assertIsNone(proxy_mod.normalize_proxy_url("socks://127.0.0.1:1080"))
        self.assertEqual(
            proxy_mod.normalize_proxy_url("socks://127.0.0.1:1080", allow_socks_alias=True),
            "socks5://127.0.0.1:1080",
        )


class CredentialMaskingTests(unittest.TestCase):
    """凭据脱敏 —— 安全红线之一。"""

    def test_mask_removes_credentials(self):
        masked = proxy_mod.mask_proxy_url("http://user:secret@127.0.0.1:7897")
        self.assertNotIn("secret", masked)
        self.assertNotIn("user", masked)
        self.assertIn("***", masked)

    def test_mask_keeps_host_and_port(self):
        masked = proxy_mod.mask_proxy_url("http://user:secret@127.0.0.1:7897")
        self.assertIn("127.0.0.1", masked)
        self.assertIn("7897", masked)

    def test_mask_without_credentials_unchanged(self):
        self.assertEqual(proxy_mod.mask_proxy_url("http://127.0.0.1:7897"), "http://127.0.0.1:7897")

    def test_mask_handles_invalid_input(self):
        masked = proxy_mod.mask_proxy_url("not a url with user:pass@host")
        self.assertNotIn("pass", masked)

    def test_spec_display_url_is_masked(self):
        """对外可见的展示字段必须脱敏(内部 url 字段用于实际下发,允许含凭据)。"""
        spec = proxy_mod.build_proxy_spec("http://user:secret@127.0.0.1:7897")
        self.assertNotIn("secret", spec["display_url"])
        self.assertNotIn("secret", json_dump(spec["display_url"]))
        self.assertNotIn("secret", spec["spec_key"])

    def test_chromium_args_never_contain_credentials(self):
        spec = proxy_mod.build_proxy_spec("http://user:secret@127.0.0.1:7897")
        args = " ".join(proxy_mod.chromium_proxy_args(spec))
        self.assertNotIn("secret", args)
        self.assertNotIn("user", args)
        self.assertIn("--proxy-server=http://127.0.0.1:7897", args)

    def test_env_display_is_masked(self):
        spec = proxy_mod.build_proxy_spec("http://user:secret@127.0.0.1:7897")
        updates = proxy_mod.build_proxy_env_updates(spec)
        display = proxy_mod.sanitize_proxy_env_for_display(updates, spec["url"], spec["display_url"])
        for value in display.values():
            if isinstance(value, str) and value.startswith("http"):
                self.assertNotIn("secret", value)


def json_dump(obj):
    """把对象转成 JSON 字符串,用于泄漏断言。"""
    import json
    return json.dumps(obj, ensure_ascii=False)


# --------------------------------------------------------------------------
# 回环绕过与 GODEBUG
# --------------------------------------------------------------------------


class BypassLockTests(unittest.TestCase):
    """2.40+ 回环绕过强锁定。"""

    def test_loopback_always_present(self):
        bypass = proxy_mod.normalize_proxy_bypass("")
        for item in ("localhost", "127.0.0.1", "::1"):
            self.assertIn(item, bypass)

    def test_user_cannot_remove_loopback(self):
        bypass = proxy_mod.normalize_proxy_bypass("example.com,10.0.0.0/8")
        for item in ("localhost", "127.0.0.1", "::1"):
            self.assertIn(item, bypass)
        self.assertIn("example.com", bypass)

    def test_bypass_rejects_injection(self):
        """bypass 规则里的 shell 元字符与引号必须被拒绝。"""
        self.assertIsNone(proxy_mod.normalize_proxy_bypass("a`id`"))
        self.assertIsNone(proxy_mod.normalize_proxy_bypass('a"b'))
        self.assertIsNone(proxy_mod.normalize_proxy_bypass("a$b"))
        self.assertIsNone(proxy_mod.normalize_proxy_bypass("a&b"))
        self.assertIsNone(proxy_mod.normalize_proxy_bypass("a<b"))

    def test_spec_bypass_always_locked(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897", bypass="only.example.com")
        for item in ("localhost", "127.0.0.1", "::1"):
            self.assertIn(item, spec["bypass"])

    def test_chromium_bypass_list_contains_loopback(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        args = " ".join(proxy_mod.chromium_proxy_args(spec))
        self.assertIn("127.0.0.1", args)
        self.assertIn("localhost", args)
        self.assertIn("[::1]", args)


class GodebugTests(unittest.TestCase):
    """GODEBUG=http2client=0 幂等注入。"""

    def test_adds_when_missing(self):
        self.assertEqual(proxy_mod.merge_godebug_http1("", True), "http2client=0")

    def test_idempotent(self):
        once = proxy_mod.merge_godebug_http1("", True)
        twice = proxy_mod.merge_godebug_http1(once, True)
        self.assertEqual(once, twice)
        self.assertEqual(twice.count("http2client=0"), 1)

    def test_preserves_other_tokens(self):
        result = proxy_mod.merge_godebug_http1("asyncpreemptoff=1", True)
        self.assertIn("asyncpreemptoff=1", result)
        self.assertIn("http2client=0", result)

    def test_removes_when_disabled(self):
        result = proxy_mod.merge_godebug_http1("http2client=0,asyncpreemptoff=1", False)
        self.assertNotIn("http2client=0", result)
        self.assertIn("asyncpreemptoff=1", result)

    def test_env_updates_include_godebug(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897", force_http1=True)
        updates = proxy_mod.build_proxy_env_updates(spec, "")
        self.assertEqual(updates["GODEBUG"], "http2client=0")

    def test_env_updates_preserve_existing_godebug(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897", force_http1=True)
        updates = proxy_mod.build_proxy_env_updates(spec, "asyncpreemptoff=1")
        self.assertIn("asyncpreemptoff=1", updates["GODEBUG"])
        self.assertIn("http2client=0", updates["GODEBUG"])


class TargetEnvTests(unittest.TestCase):
    """目标进程环境构造。"""

    def test_desktop_scrubs_electron_env(self):
        env = {
            "ELECTRON_RUN_AS_NODE": "1",
            "NODE_OPTIONS": "--require x",
            "ANTIGRAVITY_SIDECAR_FOO": "bar",
            "PATH": "/usr/bin",
        }
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.build_target_env(env, spec, for_desktop=True)
        self.assertNotIn("ELECTRON_RUN_AS_NODE", out)
        self.assertNotIn("NODE_OPTIONS", out)
        self.assertNotIn("ANTIGRAVITY_SIDECAR_FOO", out)
        self.assertIn("PATH", out)

    def test_cli_env_keeps_node_options(self):
        env = {"NODE_OPTIONS": "--require x"}
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.build_target_env(env, spec, for_desktop=False)
        self.assertIn("NODE_OPTIONS", out)

    def test_windows_env_dedupes_case(self):
        with mock.patch.object(proxy_mod.os, "name", "nt"):
            env = {"HTTP_PROXY": "http://a:1", "http_proxy": "http://b:2"}
            spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
            out = proxy_mod.build_target_env(env, spec)
            self.assertEqual(out.get("HTTP_PROXY"), "http://127.0.0.1:7897")
            self.assertNotIn("http_proxy", out)


# --------------------------------------------------------------------------
# 真实回环网络测试
# --------------------------------------------------------------------------


class LoopbackProxyTests(unittest.TestCase):
    """真实回环网络栈上的四协议探针。"""

    @classmethod
    def setUpClass(cls):
        cls.target = _EchoTarget()
        cls.has_cert = cls.target.cert is not None

    @classmethod
    def tearDownClass(cls):
        cls.target.close()

    def test_http_connect_proxy_verified(self):
        proxy = _ConnectProxy()
        self.addCleanup(proxy.close)
        result = proxy_mod.probe_proxy(
            f"http://127.0.0.1:{proxy.port}", verify_url=f"https://127.0.0.1:{self.target.port}/",
        )
        self.assertTrue(result["reachable"], result.get("error"))
        self.assertIn("127.0.0.1", proxy.last_connect or "")

    def test_http_connect_with_407_requires_auth(self):
        proxy = _ConnectProxy(require_auth=True)
        result = proxy_mod.probe_proxy(
            f"http://127.0.0.1:{proxy.port}", verify_url=f"https://127.0.0.1:{self.target.port}/",
        )
        self.assertFalse(result["verified"])
        self.assertTrue(result["needs_auth"])
        self.assertEqual(result["status_code"], 407)

    def test_http_connect_with_credentials_succeeds(self):
        proxy = _ConnectProxy(require_auth=True, username="user", password="secret")
        self.addCleanup(proxy.close)
        result = proxy_mod.probe_proxy(
            f"http://user:secret@127.0.0.1:{proxy.port}",
            verify_url=f"https://127.0.0.1:{self.target.port}/",
        )
        self.assertTrue(result["reachable"], result.get("error"))
        self.assertNotIn("secret", result["url"])

    def test_socks5_proxy_verified(self):
        proxy = _Socks5Proxy()
        self.addCleanup(proxy.close)
        original_getaddrinfo = socket.getaddrinfo

        def resolve_localhost_to_ipv4(host, *args, **kwargs):
            # 回环目标夹具仅监听 IPv4;固定解析结果,避免平台把 ::1 排在首位。
            if host == "localhost":
                host = "127.0.0.1"
            return original_getaddrinfo(host, *args, **kwargs)

        with mock.patch.object(socket, "getaddrinfo", side_effect=resolve_localhost_to_ipv4):
            result = proxy_mod.probe_proxy(
                f"socks5://127.0.0.1:{proxy.port}", verify_url=f"https://localhost:{self.target.port}/",
            )
        self.assertTrue(result["reachable"], result.get("error"))
        # socks5:// 同样的 localhost 在代理前解析为 IP。
        self.assertEqual(proxy.last_atyp, 0x01)

    def test_socks5h_forces_remote_dns(self):
        """socks5h 必须以域名方式交给代理解析。"""
        proxy = _Socks5Proxy()
        self.addCleanup(proxy.close)
        result = proxy_mod.probe_proxy(
            f"socks5h://127.0.0.1:{proxy.port}", verify_url=f"https://localhost:{self.target.port}/",
        )
        self.assertTrue(result["reachable"], result.get("error"))
        self.assertEqual(proxy.last_atyp, 0x03)

    def test_socks5_auth_failure_reports_needs_auth(self):
        proxy = _Socks5Proxy(require_auth=True, username="u", password="p")
        self.addCleanup(proxy.close)
        result = proxy_mod.probe_proxy(
            f"socks5://127.0.0.1:{proxy.port}", verify_url=f"https://127.0.0.1:{self.target.port}/",
        )
        self.assertFalse(result["verified"])
        self.assertTrue(result["needs_auth"])

    def test_socks5_auth_success(self):
        proxy = _Socks5Proxy(require_auth=True, username="u", password="p")
        self.addCleanup(proxy.close)
        result = proxy_mod.probe_proxy(
            f"socks5://u:p@127.0.0.1:{proxy.port}", verify_url=f"https://127.0.0.1:{self.target.port}/",
        )
        self.assertTrue(result["reachable"], result.get("error"))

    def test_tls_in_tls_https_proxy(self):
        """HTTPS 代理 = TLS 外层 + TLS 内层(目标站点)。"""
        if not self.has_cert:
            self.skipTest("openssl 不可用,无法生成自签证书")
        proxy = _TlsConnectProxy(self.target)
        self.addCleanup(proxy.close)
        ca_file = self.target.cert
        result = proxy_mod.probe_proxy(
            f"https://127.0.0.1:{proxy.port}", verify_url=f"https://127.0.0.1:{self.target.port}/",
            ca_file=ca_file,
        )
        self.assertTrue(result["reachable"], result.get("error"))
        self.assertTrue(result["tunnel_ok"])

    def test_invalid_proxy_url_reports_error(self):
        result = proxy_mod.probe_proxy("not-a-proxy")
        self.assertFalse(result["ok"])
        self.assertIn("代理地址无效", result["error"])

    def test_verify_url_rejects_userinfo(self):
        self.assertIsNone(proxy_mod.valid_https_verify_url("https://user:secret@example.test/"))

    def test_non_https_verify_url_rejected(self):
        result = proxy_mod.probe_proxy("http://127.0.0.1:1", verify_url="http://example.com/")
        self.assertFalse(result["ok"])
        self.assertIn("https", result["error"])

    def test_refused_connection_reports_clear_error(self):
        # 占用一个端口后立即关闭,确保连接被拒绝
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        result = proxy_mod.probe_proxy(f"http://127.0.0.1:{port}", timeout_ms=1500)
        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["error"])

    def test_probe_direct_reports_unreachable(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        result = proxy_mod.probe_direct(verify_url=f"https://127.0.0.1:{port}/", timeout_ms=1200)
        self.assertFalse(result["ok"])


class DetectLocalProxyTests(unittest.TestCase):
    """自动检测与排序。"""

    def setUp(self):
        self.target = _EchoTarget()

    def tearDown(self):
        self.target.close()

    def test_detect_finds_running_local_proxy(self):
        """本地代理端口被探测到时,必须进入候选列表。"""
        proxy = _ConnectProxy()
        self.addCleanup(proxy.close)
        with mock.patch.dict(os.environ, {"AGY_PROXY_NO_SYSTEM": "1"}, clear=False):
            detected = proxy_mod.detect_local_proxies(
                verify_url=f"https://127.0.0.1:{self.target.port}/",
                timeout_ms=5000, probe_timeout_ms=2500,
                ports=(proxy.port,),
                ca_file=self.target.cert,
            )
        urls = [c["url"] for c in detected["candidates"]]
        self.assertTrue(any(str(proxy.port) in u for u in urls), urls)

    def test_candidate_sorting_prefers_http_over_socks5(self):
        http_cand = {"url": "http://127.0.0.1:7897", "protocol": "http", "host": "127.0.0.1",
                     "port": 7897, "source": "port", "verified": True, "latency_ms": 10}
        socks_cand = {"url": "socks5://127.0.0.1:7897", "protocol": "socks5", "host": "127.0.0.1",
                      "port": 7897, "source": "port", "verified": True, "latency_ms": 10}
        self.assertLess(
            proxy_mod._compare_candidate_key(http_cand),
            proxy_mod._compare_candidate_key(socks_cand),
        )

    def test_verified_beats_unverified(self):
        verified = {"url": "http://a:1", "protocol": "http", "host": "a", "port": 1,
                    "source": "port", "verified": True, "latency_ms": 100}
        unverified = {"url": "http://b:1", "protocol": "http", "host": "b", "port": 1,
                      "source": "system", "verified": False, "latency_ms": 1}
        self.assertLess(
            proxy_mod._compare_candidate_key(verified),
            proxy_mod._compare_candidate_key(unverified),
        )

    def test_source_rank_system_first(self):
        self.assertLess(proxy_mod.SOURCE_RANK["system"], proxy_mod.SOURCE_RANK["env"])
        self.assertLess(proxy_mod.SOURCE_RANK["env"], proxy_mod.SOURCE_RANK["port"])

    def test_env_candidates_detected(self):
        env = {"HTTP_PROXY": "http://127.0.0.1:7897"}
        cands = proxy_mod.read_env_proxy_candidates(env)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["port"], 7897)
        self.assertEqual(cands[0]["source"], "env")


# --------------------------------------------------------------------------
# 三平台系统代理解析
# --------------------------------------------------------------------------


class SystemProxyParsingTests(unittest.TestCase):
    """三平台系统代理文本解析。"""

    def test_gsettings_gnome(self):
        values = {
            "mode": "'manual'",
            "https_host": "'127.0.0.1'", "https_port": "uint16 7897",
            "http_host": "'127.0.0.1'", "http_port": "uint16 7897",
            "socks_host": "'127.0.0.1'", "socks_port": "uint16 1080",
        }
        cands = proxy_mod.parse_gsettings_proxy(values)
        self.assertTrue(cands)
        self.assertIn(7897, [c["port"] for c in cands])

    def test_gsettings_non_manual_returns_empty(self):
        values = {"mode": "'none'"}
        self.assertEqual(proxy_mod.parse_gsettings_proxy(values), [])

    def test_kde_kioslaverc(self):
        text = """
[Proxy Settings]
ProxyType=1
httpsProxy="http://127.0.0.1 7897"
httpProxy=http://127.0.0.1 7897
socksProxy=socks5://127.0.0.1:1080
"""
        cands = proxy_mod.parse_kde_kioslaverc(text)
        self.assertTrue(cands)
        self.assertIn(7897, [c["port"] for c in cands])

    def test_kde_proxy_type_disabled(self):
        text = "[Proxy Settings]\nProxyType=0\n"
        self.assertEqual(proxy_mod.parse_kde_kioslaverc(text), [])

    def test_windows_reg_single_value(self):
        output = """
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:7897
"""
        cands = proxy_mod.parse_windows_reg_proxy(output)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["port"], 7897)

    def test_windows_reg_multi_protocol(self):
        output = """
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:1080
"""
        cands = proxy_mod.parse_windows_reg_proxy(output)
        ports = sorted(c["port"] for c in cands)
        self.assertIn(7897, ports)
        self.assertIn(1080, ports)

    def test_windows_reg_disabled(self):
        output = "    ProxyEnable    REG_DWORD    0x0\n    ProxyServer    REG_SZ    127.0.0.1:7897\n"
        self.assertEqual(proxy_mod.parse_windows_reg_proxy(output), [])

    def test_macos_scutil(self):
        text = """
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
}
"""
        cands = proxy_mod.parse_scutil_proxy(text)
        ports = sorted(c["port"] for c in cands)
        self.assertIn(7897, ports)
        self.assertIn(1080, ports)

    def test_macos_scutil_disabled(self):
        text = "  HTTPEnable : 0\n  HTTPPort : 7897\n  HTTPProxy : 127.0.0.1\n"
        self.assertEqual(proxy_mod.parse_scutil_proxy(text), [])

    def test_wsl_maps_loopback_to_host(self):
        """WSL2 下 127.0.0.1 必须映射为宿主 IP。"""
        reg_out = (
            "    ProxyEnable    REG_DWORD    0x1\n"
            "    ProxyServer    REG_SZ    127.0.0.1:7897\n"
        )
        with mock.patch.object(proxy_mod.os, "name", "posix"), \
             mock.patch.object(proxy_mod.sys, "platform", "linux"), \
             mock.patch.object(proxy_mod, "is_wsl_environment", return_value=True):
            with mock.patch.object(proxy_mod, "read_wsl_host_ip", return_value="172.20.0.1"):
                with mock.patch.object(proxy_mod, "_run_quiet", return_value=reg_out):
                    cands = proxy_mod.read_system_proxy_candidates(
                        env={"WSL_DISTRO_NAME": "Ubuntu"}, wsl=True, wsl_host_ip="172.20.0.1",
                    )
        hosts = {c["host"] for c in cands}
        self.assertIn("172.20.0.1", hosts)

    def test_windows_registry_uses_relative_hkcu_subkey(self):
        opened = []

        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeWinreg:
            HKEY_CURRENT_USER = "HKCU"

            @staticmethod
            def OpenKey(root, subkey):
                opened.append((root, subkey))
                return FakeKey()

            @staticmethod
            def QueryValueEx(_key, name):
                return (1, 4) if name == "ProxyEnable" else ("127.0.0.1:7897", 1)

        with mock.patch.object(proxy_mod.os, "name", "nt"), \
             mock.patch.dict(proxy_mod.sys.modules, {"winreg": FakeWinreg}):
            cands = proxy_mod.read_windows_registry_proxy()

        self.assertEqual(opened, [("HKCU", proxy_mod.WIN_INET_KEY)])
        self.assertFalse(opened[0][1].upper().startswith("HKCU\\"))
        self.assertEqual(cands[0]["url"], "http://127.0.0.1:7897")


# --------------------------------------------------------------------------
# 配置持久化
# --------------------------------------------------------------------------


class ConfigTests(unittest.TestCase):
    """代理配置读写。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hakimi-proxy-cfg-")
        self.path = os.path.join(self.tmp, "proxy.json")
        self._env = mock.patch.dict(os.environ, {"HAKIMI_PROXY_CONFIG": self.path})
        self._env.start()

    def tearDown(self):
        self._env.stop()

    def test_save_and_load_roundtrip(self):
        cfg = proxy_mod.default_config()
        cfg["url"] = "http://127.0.0.1:7897"
        proxy_mod.save_config(cfg)
        loaded = proxy_mod.load_config()
        self.assertEqual(loaded["url"], "http://127.0.0.1:7897")

    def test_config_file_is_0600(self):
        if os.name == "nt":
            self.skipTest("POSIX 权限语义不适用")
        cfg = proxy_mod.default_config()
        cfg["url"] = "http://user:secret@127.0.0.1:7897"
        proxy_mod.save_config(cfg)
        mode = os.stat(self.path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_corrupt_config_falls_back_to_default(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertEqual(proxy_mod.load_config()["url"], "")

    def test_invalid_url_in_config_is_dropped(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write('{"url": "ftp://bad", "bypass": "x"}')
        cfg = proxy_mod.load_config()
        self.assertEqual(cfg["url"], "")
        self.assertIn("127.0.0.1", cfg["bypass"])


class ResolveEffectiveProxyTests(unittest.TestCase):
    """代理解析优先级。"""

    def setUp(self):
        self.cfg = proxy_mod.default_config()

    def test_cli_argument_wins(self):
        spec, source = proxy_mod.resolve_effective_proxy(
            proxy="http://127.0.0.1:9999", cfg=self.cfg,
        )
        self.assertEqual(source, "cli")
        self.assertEqual(spec["url"], "http://127.0.0.1:9999")

    def test_invalid_cli_argument_raises(self):
        with self.assertRaises(proxy_mod.ProxyError):
            proxy_mod.resolve_effective_proxy(proxy="ftp://bad", cfg=self.cfg)

    def test_no_proxy_disables(self):
        spec, source = proxy_mod.resolve_effective_proxy(no_proxy=True, cfg=self.cfg)
        self.assertFalse(spec["enabled"])
        self.assertEqual(source, "disabled")

    def test_config_used_when_reachable(self):
        self.cfg["url"] = "http://127.0.0.1:7897"
        with mock.patch.object(proxy_mod, "is_tcp_port_open", return_value=True):
            spec, source = proxy_mod.resolve_effective_proxy(cfg=self.cfg)
        self.assertEqual(source, "config")
        self.assertTrue(spec["enabled"])

    def test_auto_detect_used_when_config_unreachable(self):
        self.cfg["url"] = "http://127.0.0.1:7897"
        self.cfg["auto_detect"] = True
        detected = {
            "ok": True,
            "candidates": [],
            "recommended": {
                "url": "http://127.0.0.1:10808", "source": "port", "protocol": "http",
                "host": "127.0.0.1", "port": 10808, "verified": True, "latency_ms": 5,
            },
        }
        with mock.patch.object(proxy_mod, "is_tcp_port_open", return_value=False):
            with mock.patch.object(proxy_mod, "detect_local_proxies", return_value=detected):
                spec, source = proxy_mod.resolve_effective_proxy(cfg=self.cfg)
        self.assertEqual(source, "auto:port")
        self.assertEqual(spec["url"], "http://127.0.0.1:10808")


# --------------------------------------------------------------------------
# 桌面直启
# --------------------------------------------------------------------------


class DesktopLaunchTests(unittest.TestCase):
    """桌面直启环境构造。"""

    def test_launch_plan_contains_proxy_args(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        plan = proxy_mod.launch_desktop("/opt/antigravity/antigravity", spec, dry_run=True)
        self.assertTrue(plan["dry_run"])
        args = " ".join(plan["args"])
        self.assertIn("--proxy-server=http://127.0.0.1:7897", args)

    def test_launch_popen_receives_env(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        with mock.patch.object(proxy_mod.subprocess, "Popen") as popen:
            popen.return_value = mock.Mock(pid=1)
            proxy_mod.launch_desktop("/opt/antigravity/antigravity", spec)
        kwargs = popen.call_args.kwargs
        self.assertEqual(kwargs["env"]["HTTP_PROXY"], "http://127.0.0.1:7897")
        self.assertEqual(kwargs["env"]["GODEBUG"], "http2client=0")

    def test_launch_plan_never_leaks_credentials(self):
        spec = proxy_mod.build_proxy_spec("http://user:secret@127.0.0.1:7897")
        with mock.patch.object(proxy_mod.subprocess, "Popen"):
            plan = proxy_mod.launch_desktop("/opt/antigravity/antigravity", spec, dry_run=True)
        self.assertNotIn("secret", json_dump(plan))

    def test_managed_markers_must_be_exact_lines(self):
        with tempfile.TemporaryDirectory(prefix="hakimi-marker-") as td:
            wrapper = os.path.join(td, "agy")
            desktop = os.path.join(td, "app.desktop")
            with open(wrapper, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n# note: # agy-proxy-wrapper\n")
            with open(desktop, "w", encoding="utf-8") as fh:
                fh.write("[Desktop Entry]\nComment=X-Agy-Proxy-Managed=true\n")
            self.assertFalse(proxy_mod.is_our_wrapper(wrapper))
            self.assertFalse(proxy_mod.is_managed_desktop_file(desktop))

            with open(wrapper, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n# agy-proxy-wrapper\n")
            with open(desktop, "w", encoding="utf-8") as fh:
                fh.write("[Desktop Entry]\nX-Agy-Proxy-Managed=true\n")
            self.assertTrue(proxy_mod.is_our_wrapper(wrapper))
            self.assertTrue(proxy_mod.is_managed_desktop_file(desktop))

    def test_desktop_entry_uses_absolute_quoted_paths_and_rejects_control_chars(self):
        script = "/tmp/tool dir/unlock-region.py"
        binary = "/tmp/app dir/Antigravity"
        content = proxy_mod.build_desktop_entry_content(
            script_path=script, desktop_bin=binary,
        )
        self.assertIn(f'"{script}"', content)
        self.assertIn(f'--app "{binary}"', content)
        self.assertIn("X-Agy-Proxy-Managed=true", content)
        with self.assertRaises(ValueError):
            proxy_mod.build_desktop_entry_content(script_path=script, icon="safe\nExec=bad")

    def test_macos_desktop_binary_path(self):
        with mock.patch.object(proxy_mod.os, "name", "posix"), \
             mock.patch.object(proxy_mod.sys, "platform", "darwin"):
            with mock.patch.object(proxy_mod.os.path, "isfile", side_effect=lambda p: p.endswith("Contents/MacOS/Antigravity")), \
                 mock.patch.object(proxy_mod.os, "access", return_value=True):
                found = proxy_mod.discover_desktop_binary()
        self.assertTrue(found.endswith(os.path.join("Contents", "MacOS", "Antigravity")))

    def test_explicit_desktop_binary_requires_executable_permission(self):
        td = tempfile.mkdtemp(prefix="hakimi-desk-perm-")
        try:
            bin_path = os.path.join(td, "antigravity")
            with open(bin_path, "wb") as fh:
                fh.write(b"#!/bin/sh\nexit 0\n")
            os.chmod(bin_path, 0o644)
            with mock.patch.object(proxy_mod.os, "name", "posix"):
                self.assertIsNone(proxy_mod.discover_desktop_binary(bin_path))
                self.assertIsNone(proxy_mod.discover_desktop_binary(td))
                os.chmod(bin_path, 0o755)
                self.assertEqual(proxy_mod.discover_desktop_binary(bin_path), bin_path)
                self.assertEqual(proxy_mod.discover_desktop_binary(td), bin_path)
        finally:
            shutil.rmtree(td, ignore_errors=True)


class ShellExportTests(unittest.TestCase):
    """四类 Shell 的 env 导出。"""

    def test_posix_export(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.render_env_exports(spec, "sh")
        self.assertIn("export HTTP_PROXY=http://127.0.0.1:7897", out)
        self.assertIn("export NO_PROXY=", out)

    def test_fish_export(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.render_env_exports(spec, "fish")
        self.assertIn("set -gx HTTP_PROXY", out)

    def test_powershell_export(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.render_env_exports(spec, "powershell")
        self.assertIn("$env:HTTP_PROXY = 'http://127.0.0.1:7897'", out)
        self.assertNotIn("export ", out)

    def test_cmd_export_and_unset(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897")
        out = proxy_mod.render_env_exports(spec, "cmd")
        self.assertIn('set "HTTP_PROXY=http://127.0.0.1:7897"', out)
        unset_out = proxy_mod.render_env_exports(None, "cmd", unset=True)
        self.assertIn('set "HTTP_PROXY="', unset_out)
        ps_unset = proxy_mod.render_env_exports(None, "powershell", unset=True)
        self.assertIn("Remove-Item Env:HTTP_PROXY", ps_unset)

    def test_discover_agy_binary_skips_wrapper_and_rejects_explicit_wrapper(self):
        td = tempfile.mkdtemp(prefix="hakimi-wrap-")
        try:
            real_bin = os.path.join(td, "agy.real")
            wrap_bin = os.path.join(td, "agy")
            with open(real_bin, "wb") as fh:
                fh.write(b"\x7fELF\x02\x01" + b"\x00" * 122)
            os.chmod(real_bin, 0o755)
            with open(wrap_bin, "w", encoding="utf-8") as fh:
                fh.write(proxy_mod.build_agy_wrapper_script(os.path.join(td, "unlock-region.py"), real_bin))
            os.chmod(wrap_bin, 0o755)

            self.assertEqual(proxy_mod.discover_agy_binary(real_bin), real_bin)
            with self.assertRaises(ValueError):
                proxy_mod.discover_agy_binary(wrap_bin)
            with mock.patch.dict(os.environ, {"AGY_CLI_BIN": wrap_bin}, clear=False):
                self.assertEqual(proxy_mod.discover_agy_binary(), real_bin)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_explicit_direct_export_clears_managed_proxy_settings(self):
        spec = proxy_mod.build_proxy_spec("", enabled=False, direct=True)
        for shell in ("sh", "fish", "powershell", "cmd"):
            with self.subTest(shell=shell):
                out = proxy_mod.render_env_exports(spec, shell)
                self.assertIn("HTTP_PROXY", out)
                self.assertIn("HAKIMI_PROXY_SPEC", out)

    def test_windows_direct_env_removes_mixed_case_proxy_keys_only(self):
        base = {
            "hTtP_pRoXy": "http://old.proxy",
            "hAkImI_pRoXy_sPeC": "managed",
            "Unrelated_Key": "preserved",
            "gOdEbUg": "other=1,http2client=0",
        }
        spec = proxy_mod.build_proxy_spec("", enabled=False, direct=True)
        with mock.patch.object(proxy_mod.os, "name", "nt"):
            result = proxy_mod.build_target_env(base, spec)
        self.assertEqual(result, {"Unrelated_Key": "preserved", "GODEBUG": "other=1"})

    def test_unset_removes_all(self):
        out = proxy_mod.render_env_exports(None, "sh", unset=True)
        self.assertIn("unset", out)
        self.assertIn("HTTP_PROXY", out)
        self.assertIn("NO_PROXY", out)

    def test_no_force_http1_clears_existing_godebug_http1_token(self):
        spec = proxy_mod.build_proxy_spec("http://127.0.0.1:7897", force_http1=False)
        with mock.patch.dict(os.environ, {"GODEBUG": "http2client=0"}, clear=False):
            self.assertIn("unset GODEBUG", proxy_mod.render_env_exports(spec, "sh"))
            self.assertIn("set -e GODEBUG;", proxy_mod.render_env_exports(spec, "fish"))
            self.assertIn("Remove-Item Env:GODEBUG", proxy_mod.render_env_exports(spec, "powershell"))
            self.assertIn('set "GODEBUG="', proxy_mod.render_env_exports(spec, "cmd"))
        with mock.patch.dict(os.environ, {"GODEBUG": "asyncpreemptoff=1,http2client=0"}, clear=False):
            self.assertIn("export GODEBUG=asyncpreemptoff=1", proxy_mod.render_env_exports(spec, "sh"))
            self.assertIn("set -gx GODEBUG asyncpreemptoff=1;", proxy_mod.render_env_exports(spec, "fish"))
        with mock.patch.dict(os.environ, {"GODEBUG": " http2client=0,http2client=0 "}, clear=False):
            self.assertIn("unset GODEBUG", proxy_mod.render_env_exports(None, "sh", unset=True))

    def test_shell_detection_returns_known(self):
        self.assertIn(proxy_mod.detect_shell(), ("sh", "fish", "powershell", "cmd"))


if __name__ == "__main__":
    unittest.main()
