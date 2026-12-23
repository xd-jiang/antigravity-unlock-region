"""通过真实子进程验证唯一 CLI 入口、退出码、JSON 和 Linux 托管集成。"""

import json
import os
import shlex
import shutil
import socketserver
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from core import platform_adapter as adapter
from tests import fixtures

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "unlock-region.py"
PYTHON = sys.executable


def _run(args, env=None, timeout=30):
    """运行子进程，返回 (returncode, stdout, stderr)。"""
    merged_env = {**os.environ, **(env or {}), "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run(
        [PYTHON, str(ENTRY), *args],
        capture_output=True,
        encoding="utf-8",
        timeout=timeout,
        env=merged_env,
    )
    return r.returncode, r.stdout, r.stderr


def _tmp_state():
    """返回一个临时状态目录的 env 覆盖。"""
    td = tempfile.mkdtemp(prefix="hakimi-e2e-")
    return td, {
        "HOME": td,
        "USERPROFILE": td,
        "HAKIMI_STATE_DIR": td,
        "HAKIMI_LINUX_STATE_DIR": td,
        "HAKIMI_PROXY_CONFIG": os.path.join(td, "proxy.json"),
    }


class CompileAllTest(unittest.TestCase):
    """全模块字节码语法校验——任何 SyntaxError 都在此暴露。"""

    def test_compileall_core(self):
        r = subprocess.run(
            [PYTHON, "-m", "compileall", "-q",
             str(ENTRY),
             str(ROOT / "core"),
             str(ROOT / "tests")],
            capture_output=True, text=True
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class EntryPointLayoutTest(unittest.TestCase):
    """仓库只提供一个 CLI 入口，不保留旧转发脚本。"""

    def test_no_legacy_entry_points(self):
        for name in (
            "hakimi-linux.py",
            "linux/hakimi-linux.py",
            "linux/hakimi-linux.sh",
            "linux/agy-proxy.py",
            "linux/agy-proxy.sh",
            "windows/hakimi.bat",
            "windows/agy-proxy.bat",
        ):
            with self.subTest(path=name):
                self.assertFalse(os.path.lexists(ROOT / name))


class ExitCodeTests(unittest.TestCase):
    """退出码契约：0=成功 / 1=一般失败 / 2=参数错 / 3=未发现目标 / 130=Ctrl+C。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_help_exits_0(self):
        rc, out, err = _run(["--help"], env=self._env)
        self.assertEqual(rc, 0, err)
        self.assertIn("usage: unlock-region.py ", out)

    def test_status_exits_1_when_no_targets(self):
        """无目标时 status 应返回 1。"""
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["status", "--json", "--no-cli", "--no-hub", "--no-desktop"], env=env)
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["targets"], [])

    def test_patch_exits_3_when_no_targets(self):
        """无目标时 patch 应返回 3（未发现可处理二进制）。"""
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["patch", "--json", "--no-cli", "--no-hub", "--no-desktop"], env=env)
        self.assertEqual(rc, 3)

    def test_invalid_subcommand_exits_2(self):
        rc, _, _ = _run(["--invalid-opt-zzz"], env=self._env)
        self.assertEqual(rc, 2)

    def test_restore_no_backup_exits_1(self):
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["restore", "--json"], env=env)
        self.assertEqual(rc, 1)

    def test_doctor_exits_0_or_1(self):
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["doctor", "--json"], env=env)
        self.assertIn(rc, (0, 1))
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("platform", data)
        self.assertFalse((Path(self._tmpdir) / "backups" / ".manifest.lock").exists())

    def test_proxy_status_json_and_exit_code(self):
        for flags, expected_rc in ((["--no-proxy"], 1), (["--proxy", "http://127.0.0.1:7897"], 0)):
            with self.subTest(flags=flags):
                rc, out, err = _run(["proxy", "status", "--json", *flags], env=self._env)
                self.assertEqual(rc, expected_rc, err)
                self.assertEqual(json.loads(out)["ok"], expected_rc == 0)

    def test_patch_quiet_flag_accepted_for_systemd_timer(self):
        """systemd 单元使用的 patch --quiet 必须保持可用。"""
        rc, out, err = _run(["patch", "--quiet", "--no-cli", "--no-hub", "--no-desktop"], env=self._env)
        self.assertEqual(rc, 3, err)
        self.assertEqual(out, "")
        self.assertEqual(err, "")


class JsonContractTests(unittest.TestCase):
    """JSON 输出必须是有效 JSON，且包含 ok/results 等顶级字段。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()
        self._env["HOME"] = self._tmpdir

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_status_json_valid(self):
        rc, out, _ = _run(["status", "--json"], env=self._env)
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("targets", data)
        self.assertIsInstance(data["targets"], list)

    def test_patch_json_valid(self):
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["patch", "--json", "--no-cli", "--no-hub", "--no-desktop"], env=env)
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("results", data)

    def test_restore_json_valid(self):
        rc, out, _ = _run(["restore", "--json"], env=self._env)
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("results", data)

    def test_doctor_json_valid(self):
        rc, out, _ = _run(["doctor", "--json"], env=self._env)
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("platform", data)
        self.assertIn("targets", data)

    def test_proxy_detect_json_redacts_credentials(self):
        """真实 CLI 只在私有配置中保留连接所需的认证信息。"""
        class ConnectStub(socketserver.StreamRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                while self.rfile.readline().strip():
                    pass
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        with socketserver.TCPServer(("127.0.0.1", 0), ConnectStub) as server:
            server.timeout = 8
            port = server.server_address[1]
            url = f"http://fixture-user:fixture-password@127.0.0.1:{port}"
            env = {
                **self._env, "PATH": self._tmpdir, "XDG_CONFIG_HOME": self._tmpdir,
                "HTTP_PROXY": url, "http_proxy": url,
                "HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": "",
                # Keep the fixture independent from WSL/desktop system proxy settings.
                "AGY_PROXY_NO_SYSTEM": "1",
            }
            with ThreadPoolExecutor(max_workers=1) as executor:
                handled = executor.submit(server.handle_request)
                rc, out, err = _run(
                    ["proxy", "detect", "--json", "--save", "--tunnel-only", "--ports", "0",
                     "--verify-url", "https://127.0.0.1:1/"],
                    env=env,
                )
                handled.result()

        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["candidates"])
        for report in [*data["candidates"], data["recommended"]]:
            self.assertTrue(report["verified"])
            self.assertEqual(report["url"], report["display_url"])
        self.assertNotIn("fixture-user", out)
        self.assertNotIn("fixture-password", out)
        stored = json.loads(Path(self._env["HAKIMI_PROXY_CONFIG"]).read_text(encoding="utf-8"))
        self.assertEqual(stored["url"], url)

    def test_up_dry_run_json_valid(self):
        """up --dry-run 必须输出含 ok / dry_run 键的合法 JSON。"""
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(
            ["up", "--dry-run", "--no-launch", "--no-proxy", "--no-cli", "--no-hub", "--no-desktop", "--json"],
            env=env,
        )
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("dry_run", data)
        self.assertTrue(data["dry_run"])


class ProxyCommandTests(unittest.TestCase):
    """从唯一 CLI 入口验证代理参数透传和配置写入。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_agy_passthrough_args_in_dry_run(self):
        fake_agy = Path(self._tmpdir) / "agy.real"
        fake_agy.touch(mode=0o755)
        extra = ["--format", "two words"]
        rc, out, err = _run(
            ["proxy", "agy", "--binary", str(fake_agy), "--proxy", "http://127.0.0.1:7897",
             "--dry-run", "--json", "--", *extra],
            env=self._env,
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["command"], str(fake_agy))
        self.assertEqual(data["args"], extra)
        self.assertEqual(data["proxy"]["display_url"], "http://127.0.0.1:7897")

    def test_desktop_passthrough_in_dry_run(self):
        fake_desk = Path(self._tmpdir) / "antigravity"
        fake_desk.touch(mode=0o755)
        rc, out, err = _run(
            ["proxy", "desktop", "--app", str(fake_desk), "--proxy", "http://127.0.0.1:7897",
             "--dry-run", "--json", "--", "file:///tmp/a"],
            env=self._env,
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertIn("file:///tmp/a", data["args"])

    def test_proxy_env_direct_mode_exports_unsets(self):
        rc, out, err = _run(
            ["proxy", "env", "--no-proxy", "--shell", "sh"], env=self._env,
        )
        self.assertEqual(rc, 0, err + out)
        self.assertIn("unset HTTP_PROXY", out)
        self.assertIn("HAKIMI_PROXY_SPEC", out)

    def test_proxy_env_validation_error_is_json_and_redacted(self):
        rc, out, err = _run(
            ["proxy", "env", "--proxy", "http://alice:secret@host:notaport", "--json"],
            env=self._env,
        )
        self.assertEqual(rc, 2, err + out)
        self.assertFalse(json.loads(out)["ok"])
        self.assertNotIn("secret", out + err)

    def test_config_validation_errors_are_json_and_redacted(self):
        cases = [
            (["--proxy", "http://alice:secret@host:notaport"], "无效的代理地址"),
            (["--bypass", "bad\nrule"], "无效的 bypass 规则"),
            (["--verify-url", "https://user:secret@example.test/"],
             "验证地址必须是有效的 https:// URL"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                rc, out, err = _run(["proxy", "config", *args, "--json"], env=self._env)
                self.assertEqual(rc, 2, err + out)
                report = json.loads(out)
                self.assertFalse(report["ok"])
                self.assertEqual(report["error"], expected)
                self.assertNotIn("secret", out + err)

    def test_config_roundtrip(self):
        cfg_file = Path(self._env["HAKIMI_PROXY_CONFIG"])
        rc, out, err = _run(
            ["proxy", "config", "--proxy", "http://127.0.0.1:7897", "--force-http1",
             "--no-auto-detect", "--json"],
            env=self._env,
        )
        self.assertEqual(rc, 0, err)
        cfg = json.loads(out)["config"]
        self.assertTrue(cfg["force_http1"])
        self.assertFalse(cfg["auto_detect"])
        self.assertTrue(cfg_file.is_file())

        rc, out, err = _run(["proxy", "config", "--clear", "--json"], env=self._env)
        self.assertEqual(rc, 0, err)
        self.assertFalse(cfg_file.exists())


@unittest.skipUnless(sys.platform == "linux", "Linux only")
class LinuxIntegrationTests(unittest.TestCase):
    """生成托管文件到临时目录，不调用宿主机的 systemctl 或桌面更新器。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()
        self._env.update(PATH=self._tmpdir, XDG_CONFIG_HOME=self._tmpdir, XDG_DATA_HOME=self._tmpdir)
        systemctl = Path(self._tmpdir) / "systemctl"
        systemctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        systemctl.chmod(0o755)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_desktop_install_rejects_nonmanaged_shortcut_without_partial_write(self):
        desktop = Path(self._tmpdir) / "Desktop"
        desktop.mkdir()
        shortcut = desktop / "Antigravity (Proxy).desktop"
        shortcut.write_text("user-owned shortcut\n", encoding="utf-8")
        rc, out, err = _run(
            ["proxy", "install-desktop", "--desktop-shortcut", "--json"], env=self._env,
        )
        self.assertEqual(rc, 1, err + out)
        self.assertFalse(json.loads(out)["ok"])
        self.assertEqual(shortcut.read_text(encoding="utf-8"), "user-owned shortcut\n")
        app_dir = Path(self._env["XDG_DATA_HOME"]) / "applications"
        app_entry = app_dir / "antigravity-proxy.desktop"
        self.assertFalse(app_entry.exists())
        self.assertFalse(app_dir.exists())

    def test_desktop_install_quotes_paths_with_spaces_and_rejects_icon_injection(self):
        spaced_data = Path(self._tmpdir) / "data with spaces"
        app_dir = Path(self._tmpdir) / "Program Files"
        app_dir.mkdir()
        app = app_dir / "Antigravity"
        app.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        app.chmod(0o755)
        env = {**self._env, "XDG_DATA_HOME": str(spaced_data)}
        rc, out, err = _run(
            ["proxy", "install-desktop", "--app", str(app), "--json"], env=env,
        )
        self.assertEqual(rc, 0, err + out)
        entry = spaced_data / "applications" / "antigravity-proxy.desktop"
        content = entry.read_text(encoding="utf-8")
        self.assertIn(f'"{ENTRY}"', content)
        self.assertIn(f'--app "{app}"', content)

        second = _tmp_state()
        try:
            bad_env = {**second[1], "XDG_CONFIG_HOME": str(Path(second[0]) / "config with spaces"),
                       "XDG_DATA_HOME": str(Path(second[0]) / "data with spaces")}
            rc, out, err = _run(
                ["proxy", "install-desktop", "--icon", "safe\nExec=Injected", "--json"],
                env=bad_env,
            )
            self.assertEqual(rc, 2, err + out)
            self.assertFalse(json.loads(out)["ok"])
            self.assertFalse((Path(bad_env["XDG_DATA_HOME"]) / "applications" /
                              "antigravity-proxy.desktop").exists())
        finally:
            shutil.rmtree(second[0], ignore_errors=True)

    def test_install_and_uninstall_wrapper_roundtrip(self):
        bin_dir = Path(self._tmpdir) / "bin"
        bin_dir.mkdir()
        agy = bin_dir / "agy"
        real = bin_dir / "agy.real"
        original = b"\x7fELF\x02\x01" + b"\x00" * 122
        agy.write_bytes(original)
        agy.chmod(0o755)

        rc, out, err = _run(["proxy", "install-wrapper", "--bin-dir", str(bin_dir), "--json"], env=self._env)
        self.assertEqual(rc, 0, err)
        self.assertEqual(real.read_bytes(), original)
        wrapper = agy.read_text(encoding="utf-8").splitlines()
        self.assertIn("# agy-proxy-wrapper", wrapper)
        script = next((line for line in wrapper if line.startswith("PROXY_SCRIPT=")), "")
        self.assertEqual(shlex.split(script), [f"PROXY_SCRIPT={ENTRY}"])

        rc, out, err = _run(["proxy", "uninstall-wrapper", "--bin-dir", str(bin_dir), "--json"], env=self._env)
        self.assertEqual(rc, 0, err)
        self.assertFalse(real.exists())
        self.assertEqual(agy.read_bytes(), original)

    def test_install_and_uninstall_desktop_roundtrip(self):
        fake_app = Path(self._tmpdir) / "antigravity"
        fake_app.touch(mode=0o755)
        rc, out, err = _run(
            ["proxy", "install-desktop", "--app", str(fake_app), "--icon", "antigravity", "--json"],
            env=self._env,
        )
        self.assertEqual(rc, 0, err)
        desktop_file = Path(self._tmpdir) / "applications" / "antigravity-proxy.desktop"
        self.assertEqual(json.loads(out)["created"], [str(desktop_file)])
        lines = desktop_file.read_text(encoding="utf-8").splitlines()
        command = next((line[5:] for line in lines if line.startswith("Exec=")), "")
        self.assertEqual(shlex.split(command)[2:], [str(ENTRY), "proxy", "desktop", "--app", str(fake_app), "--", "%U"])

        rc, out, err = _run(["proxy", "uninstall-desktop", "--json"], env=self._env)
        self.assertEqual(rc, 0, err)
        self.assertFalse(desktop_file.exists())

    def test_install_timer_uses_new_entry_point(self):
        rc, out, err = _run(["install-timer", "--interval-minutes", "23"], env=self._env)
        self.assertEqual(rc, 0, err)
        systemd = Path(self._tmpdir) / "systemd" / "user"
        service = (systemd / "hakimi-linux.service").read_text(encoding="utf-8").splitlines()
        command = next((line[10:] for line in service if line.startswith("ExecStart=")), "")
        args = shlex.split(command)
        self.assertEqual(args[2:], [str(ENTRY).replace("%", "%%"), "patch", "--quiet"])
        timer = (systemd / "hakimi-linux.timer").read_text(encoding="utf-8").splitlines()
        self.assertIn("OnUnitActiveSec=23min", timer)

    def test_timer_status_and_uninstall_report_systemctl_failures_as_json(self):
        systemctl = Path(self._tmpdir) / "systemctl"
        systemctl.write_text("#!/bin/sh\nexit 8\n", encoding="utf-8")
        systemctl.chmod(0o755)
        for command in ("timer-status", "uninstall-timer"):
            with self.subTest(command=command):
                rc, out, err = _run([command, "--json"], env=self._env)
                self.assertEqual(rc, 1, err + out)
                report = json.loads(out)
                self.assertFalse(report["ok"])
                self.assertIn("退出码 8", report["error"])

    def test_install_timer_reports_systemctl_failure_as_json(self):
        systemctl = Path(self._tmpdir) / "systemctl"
        systemctl.write_text("#!/bin/sh\nexit 7\n", encoding="utf-8")
        systemctl.chmod(0o755)
        rc, out, err = _run(["install-timer", "--json"], env=self._env)
        self.assertEqual(rc, 1, err)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        self.assertIn("退出码 7", report["error"])


class UpDryRunPatchLifecycleTest(unittest.TestCase):
    """
    以合成二进制为目标，验证 status→patch(dry-run)→patch→status→restore 完整生命周期。
    """

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()
        self._home = os.path.join(self._tmpdir, "home")
        agy_dir = os.path.join(self._home, ".local", "bin")
        os.makedirs(agy_dir, exist_ok=True)
        agy_path = os.path.join(agy_dir, "agy")
        data, _ = fixtures.elf64_x64_historical()
        with open(agy_path, "wb") as f:
            f.write(data)
        os.chmod(agy_path, 0o755)
        self._agy = agy_path
        self._env["HOME"] = self._home
        self._manifest = Path(self._tmpdir) / "backups" / "manifest.json"

    def tearDown(self):
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_group(self):
        agy = Path(self._agy)
        hub = Path(self._home) / adapter.HUB_DIR_NAME / "bin" / "test" / "language_server"
        desktop = agy.parent / "language_server_linux"
        hub.parent.mkdir(parents=True)
        original = agy.read_bytes()
        hub.write_bytes(original)
        desktop.write_bytes(original)
        args = ["patch", "--json"]
        for path in (agy, hub, desktop):
            args.extend(["--binary", str(path)])
        rc, out, err = _run(args, env=self._env)
        self.assertEqual(rc, 0, err + out)
        return original, agy, hub, desktop

    def test_restore_glob_is_path_scoped_and_empty_glob_never_restores_all(self):
        original, agy, hub, desktop = self._patch_group()
        patched = agy.read_bytes()
        for pattern in ("missing*", "*/language_server*"):
            rc, out, err = _run(["restore", "--json", "--glob", str(Path(self._home) / pattern)], env=self._env)
            self.assertEqual(rc, 1, err + out)
            self.assertFalse(json.loads(out)["ok"])
            self.assertTrue(all(path.read_bytes() == patched for path in (agy, hub, desktop)))
        rc, out, err = _run(["restore", "--json", "--glob", str(agy.parent / "ag?")], env=self._env)
        self.assertEqual(rc, 0, err + out)
        self.assertEqual(agy.read_bytes(), original)
        self.assertEqual(hub.read_bytes(), patched)
        self.assertEqual(desktop.read_bytes(), patched)

    def test_restore_combines_positive_filters_before_exclusions(self):
        original, agy, hub, desktop = self._patch_group()
        patched = agy.read_bytes()
        rc, out, err = _run(
            ["restore", "--json", "--binary", str(agy), "--glob", str(hub), "--no-cli"],
            env=self._env,
        )
        self.assertEqual(rc, 0, err + out)
        self.assertEqual([row["path"] for row in json.loads(out)["results"]],
                         [adapter.norm_path(str(hub))])
        self.assertEqual(hub.read_bytes(), original)
        self.assertEqual(agy.read_bytes(), patched)
        self.assertEqual(desktop.read_bytes(), patched)

    def test_restore_with_exclusions_only_and_missing_binary(self):
        original, agy, hub, desktop = self._patch_group()
        patched = agy.read_bytes()
        for flags, target in ((["--no-cli", "--no-desktop"], hub),
                              (["--no-cli", "--no-hub"], desktop)):
            rc, out, err = _run(["restore", "--json", *flags], env=self._env)
            self.assertEqual(rc, 0, err + out)
            self.assertEqual([r["path"] for r in json.loads(out)["results"]], [adapter.norm_path(target)])
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(agy.read_bytes(), patched)
        rc, out, err = _run(["restore", "--json", "--binary", str(agy.parent / "missing")], env=self._env)
        self.assertEqual(rc, 1, err + out)
        self.assertFalse(json.loads(out)["results"][0]["ok"])
        self.assertEqual(agy.read_bytes(), patched)

    def test_doctor_checks_only_requested_backups_and_fails_on_missing_one(self):
        _, agy, hub, _ = self._patch_group()
        manifest = json.loads(self._manifest.read_text(encoding="utf-8"))
        manifest["entries"][adapter.norm_path(hub)]["backup"] = str(hub.parent / "missing.orig")
        self._manifest.write_text(json.dumps(manifest), encoding="utf-8")
        for flag, path, code in (("--binary", agy, 0), ("--glob", hub, 1)):
            rc, out, err = _run(["doctor", flag, str(path), "--json"], env=self._env)
            report = json.loads(out)
            self.assertEqual(rc, code, err + out)
            self.assertEqual(report["ok"], code == 0)
            self.assertEqual(report["backup_ok"], code == 0)
            self.assertEqual(report["summary"]["total"], 1)

    def test_invalid_manifest_never_silently_replaced(self):
        original = Path(self._agy).read_bytes()
        self._manifest.parent.mkdir()
        for invalid in ('{', '{"entries":{"invalid":{}}}'):
            self._manifest.write_text(invalid, encoding="utf-8")
            for cmd in ("doctor", "restore", "patch"):
                rc, out, err = _run([cmd, "--binary", self._agy, "--json"], env=self._env)
                self.assertEqual(rc, 1, cmd + err + out)
                self.assertFalse(json.loads(out)["ok"])
                self.assertIn("清单", out)
                self.assertEqual(self._manifest.read_text(encoding="utf-8"), invalid)
                self.assertEqual(Path(self._agy).read_bytes(), original)

        dry_state = Path(self._tmpdir) / "dry-run-state"
        dry_manifest = dry_state / "backups" / "manifest.json"
        dry_manifest.parent.mkdir(parents=True)
        dry_manifest.write_text("{not json", encoding="utf-8")
        dry_env = {**self._env, "HAKIMI_STATE_DIR": str(dry_state),
                   "HAKIMI_LINUX_STATE_DIR": str(dry_state)}
        rc, out, err = _run(["patch", "--binary", self._agy, "--dry-run", "--json"], env=dry_env)
        self.assertEqual(rc, 0, err + out)
        self.assertTrue(json.loads(out)["ok"])
        self.assertEqual(dry_manifest.read_text(encoding="utf-8"), "{not json")
        self.assertFalse((dry_manifest.parent / ".manifest.lock").exists())

    def test_lock_contention_refuses_writes_but_not_preview(self):
        from unittest import mock
        original = Path(self._agy).read_bytes()
        with mock.patch.dict(os.environ, self._env), adapter.manifest_lock():
            for cmd in ("patch", "restore"):
                rc, out, err = _run([cmd, "--binary", self._agy, "--json"], env=self._env)
                self.assertEqual(rc, 1, err + out)
                self.assertIn("另一进程", out)
            rc, out, err = _run(["patch", "--binary", self._agy, "--dry-run", "--json"], env=self._env)
            self.assertEqual(rc, 0, err + out)
        self.assertEqual(Path(self._agy).read_bytes(), original)

    def test_lifecycle_status_patch_restore(self):
        # 只针对合成二进制:显式 --binary 禁用自动发现,避免扫到 PATH 中的真实目标
        scope = ["--binary", self._agy, "--no-cli", "--no-hub", "--no-desktop"]

        # 1. status -> 应该发现 unpatched
        rc, out, _ = _run(["status", "--json"] + scope, env=self._env)
        data = json.loads(out)
        targets = data.get("targets", [])
        self.assertTrue(len(targets) > 0, "未发现合成二进制目标")
        agy_target = next((t for t in targets if "agy" in t.get("path", "")), None)
        self.assertIsNotNone(agy_target)
        self.assertEqual(agy_target["status"], "unpatched")

        # 2. patch --dry-run -> 返回 0，不改变文件
        with open(self._agy, "rb") as f:
            before = f.read()
        rc, out, _ = _run(["patch", "--dry-run", "--json"] + scope, env=self._env)
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        self.assertTrue(data.get("ok"))
        with open(self._agy, "rb") as f:
            after_dry = f.read()
        self.assertEqual(before, after_dry, "dry-run 不应改变文件")
        self.assertFalse(self._manifest.parent.exists())

        # 3. patch -> 返回 0，文件被修改
        rc, out, _ = _run(["patch", "--json"] + scope, env=self._env)
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        self.assertTrue(data.get("ok"))
        results = data.get("results", [])
        patched = [r for r in results if r.get("changed")]
        self.assertTrue(len(patched) > 0)

        # 4. status -> 应该全部 patched，退出码 0
        rc, out, _ = _run(["status", "--json"] + scope, env=self._env)
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        targets = data.get("targets", [])
        agy_target = next((t for t in targets if "agy" in t.get("path", "")), None)
        self.assertIsNotNone(agy_target)
        self.assertEqual(agy_target["status"], "patched")

        # 5. doctor 仅诊断显式指定的目标及相应备份。
        rc, out, _ = _run(["doctor", "--json"] + scope, env=self._env)
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        self.assertEqual(data["summary"]["patched"], 1)

        # 6. restore -> 还原成功
        rc, out, _ = _run(["restore", "--json", "--binary", self._agy], env=self._env)
        self.assertEqual(rc, 0, out)
        data = json.loads(out)
        self.assertTrue(data.get("ok"), data)
        with open(self._agy, "rb") as f:
            restored = f.read()
        self.assertEqual(before, restored, "restore 后文件应等于原始字节")

        # 7. status 还原后 -> 重新 unpatched
        rc, out, _ = _run(["status", "--json"] + scope, env=self._env)
        data = json.loads(out)
        targets = data.get("targets", [])
        agy_target = next((t for t in targets if "agy" in t.get("path", "")), None)
        self.assertIsNotNone(agy_target)
        self.assertEqual(agy_target["status"], "unpatched")

    def test_up_dry_run_no_error(self):
        rc, out, _ = _run(
            ["up", "--dry-run", "--no-launch", "--no-proxy",
             "--binary", self._agy, "--no-cli", "--no-hub", "--no-desktop", "--json"],
            env=self._env,
        )
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertTrue(data.get("dry_run"))

    def test_up_invalid_proxy_exits_2_without_patching(self):
        original = Path(self._agy).read_bytes()
        rc, out, err = _run(
            ["up", "--proxy", "http://alice:secret@host:badport", "--no-launch",
             "--binary", self._agy, "--no-cli", "--no-hub", "--no-desktop", "--json"],
            env=self._env,
        )
        self.assertEqual(rc, 2, err + out)
        self.assertFalse(json.loads(out)["ok"])
        self.assertNotIn("secret", out + err)
        self.assertEqual(Path(self._agy).read_bytes(), original)

        rc, out, err = _run(
            ["up", "--quiet", "--proxy", "http://host:badport", "--no-launch",
             "--binary", self._agy, "--no-cli", "--no-hub", "--no-desktop"],
            env=self._env,
        )
        self.assertEqual(rc, 2, err + out)
        self.assertEqual(out, "")
        self.assertTrue(err.strip())

    def test_up_respects_saved_no_force_http1(self):
        rc, out, err = _run(
            ["proxy", "config", "--proxy", "http://127.0.0.1:7897", "--no-force-http1", "--json"],
            env=self._env,
        )
        self.assertEqual(rc, 0, err + out)
        with socketserver.TCPServer(("127.0.0.1", 0), socketserver.BaseRequestHandler) as server:
            port = server.server_address[1]
            _run(["proxy", "config", "--proxy", f"http://127.0.0.1:{port}", "--no-force-http1", "--json"],
                 env=self._env)
            rc, out, err = _run(
                ["up", "--dry-run", "--no-launch", "--no-cli", "--no-hub", "--no-desktop", "--json"],
                env=self._env,
            )
            self.assertEqual(rc, 0, err + out)
            report = json.loads(out)
            self.assertEqual(report["proxy"]["source"], "config")
            # Status and up agree on saved force_http1=False
            rc_st, out_st, _ = _run(["proxy", "status", "--json"], env=self._env)
            self.assertEqual(rc_st, 0)
            self.assertFalse(json.loads(out_st)["force_http1"])

    def test_doctor_fails_for_patched_target_missing_manifest_or_mismatched_sha(self):
        scope = ["--binary", self._agy, "--no-cli", "--no-hub", "--no-desktop"]
        rc, out, err = _run(["patch", "--json", *scope], env=self._env)
        self.assertEqual(rc, 0, err + out)
        self._manifest.unlink()
        rc, out, err = _run(["doctor", "--json", *scope], env=self._env)
        self.assertEqual(rc, 1, err + out)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        self.assertFalse(report["backup_ok"])

        backup = Path(self._tmpdir) / "fake.orig"
        backup.write_bytes(b"orig")
        import hashlib
        key = adapter.norm_path(self._agy)
        self._manifest.write_text(json.dumps({
            "version": 1,
            "entries": {key: {
                "backup": str(backup),
                "original_sha256": hashlib.sha256(b"orig").hexdigest(),
                "patched_sha256": "0" * 64,
            }},
        }), encoding="utf-8")
        rc, out, err = _run(["doctor", "--json", *scope], env=self._env)
        self.assertEqual(rc, 1, err + out)
        self.assertFalse(json.loads(out)["backup_ok"])

    def test_restore_accepts_homebrew_wrapper_path(self):
        version_dir = Path(self._home) / "Caskroom" / "antigravity-cli" / "1.2.3"
        wrapper_dir = version_dir / ".homebrew-command-wrappers"
        wrapper_dir.mkdir(parents=True)
        real_bin = version_dir / "antigravity"
        original, _ = fixtures.elf64_x64_historical()
        real_bin.write_bytes(original)
        real_bin.chmod(0o755)
        wrapper = wrapper_dir / "agy"
        wrapper.write_text(f'#!/bin/bash\nexec "{real_bin}" "$@"\n', encoding="utf-8")
        wrapper.chmod(0o755)

        rc, out, err = _run(["patch", "--json", "--binary", str(wrapper)], env=self._env)
        self.assertEqual(rc, 0, err + out)
        self.assertNotEqual(real_bin.read_bytes(), original)

        rc, out, err = _run(["restore", "--json", "--binary", str(wrapper)], env=self._env)
        self.assertEqual(rc, 0, err + out)
        self.assertTrue(json.loads(out)["ok"])
        self.assertEqual(real_bin.read_bytes(), original)

    def test_proxy_json_errors_and_env_json_output(self):
        env_no_bin = {**self._env, "PATH": self._tmpdir}
        cases = [
            (["proxy", "test", "--json"], 2),
            (["proxy", "agy", "--binary", str(Path(self._tmpdir) / "missing-agy"), "--json"], 1),
            (["proxy", "desktop", "--app", str(Path(self._tmpdir) / "missing"), "--json"], 1),
            (["proxy", "env", "--proxy", "http://127.0.0.1:7897", "--shell", "sh", "--json"], 0),
        ]
        for args, expected_rc in cases:
            with self.subTest(args=args):
                rc, out, err = _run(args, env=env_no_bin)
                self.assertEqual(rc, expected_rc, err + out)
                data = json.loads(out)
                self.assertEqual(data["ok"], expected_rc == 0)
                if expected_rc == 0:
                    self.assertIn("commands", data)

    def test_batch_restore_preserves_prior_results_on_oserror(self):
        import argparse
        import importlib.util
        from unittest import mock

        _, agy, hub, _ = self._patch_group()
        spec = importlib.util.spec_from_file_location("unlock_region_restore_test", ENTRY)
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        real_restore = adapter.restore_from_backup
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise PermissionError("synthetic permission denied")
            return real_restore(*args, **kwargs)

        args = argparse.Namespace(
            json=True, quiet=False, binary=None, glob=None,
            no_cli=False, no_hub=False, no_desktop=True, force=False,
        )
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with mock.patch.dict(os.environ, self._env), \
             mock.patch.object(adapter, "restore_from_backup", side_effect=fail_second), \
             redirect_stdout(buf):
            rc = cli.cmd_restore(args)
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["ok"])
        self.assertEqual(len(data["results"]), 2)
        self.assertTrue(data["results"][0]["ok"])
        self.assertFalse(data["results"][1]["ok"])
        self.assertIn("permission denied", data["results"][1]["error"])

    def test_install_wrapper_failure_rolls_back_original_agy(self):
        import argparse
        import importlib.util
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        bin_dir = Path(self._tmpdir) / "rollback-bin"
        bin_dir.mkdir()
        agy = bin_dir / "agy"
        original = b"\x7fELF\x02\x01" + b"\x00" * 122
        agy.write_bytes(original)
        agy.chmod(0o755)

        spec = importlib.util.spec_from_file_location("unlock_region_wrapper_test", ENTRY)
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        real_replace = os.replace
        calls = 0

        def fail_second_replace(src, dst):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic replace failure")
            return real_replace(src, dst)

        args = argparse.Namespace(bin_dir=str(bin_dir), force=False, json=True)
        buf = io.StringIO()
        with mock.patch.object(cli.os, "replace", side_effect=fail_second_replace), \
             redirect_stdout(buf):
            rc = cli._linux_install_wrapper(args)
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(buf.getvalue())["ok"])
        self.assertTrue(agy.exists())
        self.assertEqual(agy.read_bytes(), original)
        self.assertFalse((bin_dir / "agy.real").exists())


class InstallTimerTest(unittest.TestCase):
    @unittest.skipIf(sys.platform == "linux", "Non-Linux guidance")
    def test_install_timer_on_non_linux(self):
        rc, out, err = _run(["install-timer"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Linux", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
