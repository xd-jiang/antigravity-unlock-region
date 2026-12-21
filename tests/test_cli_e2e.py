"""test_cli_e2e.py — 端到端 CLI 契约测试

通过真实子进程调用 hakimi-linux.py 及兼容层，校验：
- 无参默认傻瓜式 up（--dry-run）
- 全子命令退出码（status/patch/restore/doctor/proxy/install-timer）
- JSON 输出契约
- linux/hakimi-linux.py 与 linux/agy-proxy.py 兼容层转发
- bash -n 语法校验 (linux/*.sh)
- compileall 全模块语法校验
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "hakimi-linux.py"
PYTHON = sys.executable


def _run(args, env=None, timeout=30):
    """运行子进程，返回 (returncode, stdout, stderr)。"""
    merged_env = {**os.environ, **(env or {})}
    r = subprocess.run(
        [PYTHON, str(ENTRY), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=merged_env,
    )
    return r.returncode, r.stdout, r.stderr


def _tmp_state():
    """返回一个临时状态目录的 env 覆盖。"""
    td = tempfile.mkdtemp(prefix="hakimi-e2e-")
    return td, {"HAKIMI_STATE_DIR": td, "HAKIMI_LINUX_STATE_DIR": td}


class CompileAllTest(unittest.TestCase):
    """全模块字节码语法校验——任何 SyntaxError 都在此暴露。"""

    def test_compileall_core(self):
        r = subprocess.run(
            [PYTHON, "-m", "compileall", "-q",
             str(ROOT / "hakimi-linux.py"),
             str(ROOT / "core"),
             str(ROOT / "linux"),
             str(ROOT / "tests")],
            capture_output=True, text=True
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class ShellSyntaxTest(unittest.TestCase):
    """bash -n 语法校验 linux/*.sh。"""

    def _check_sh(self, path):
        if not shutil_which("bash"):
            self.skipTest("bash not available")
        r = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_hakimi_linux_sh(self):
        self._check_sh(ROOT / "linux" / "hakimi-linux.sh")

    def test_agy_proxy_sh(self):
        self._check_sh(ROOT / "linux" / "agy-proxy.sh")


class ExitCodeTests(unittest.TestCase):
    """退出码契约：0=成功 / 1=一般失败 / 2=参数错 / 3=未发现目标 / 130=Ctrl+C。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_help_exits_0(self):
        rc, out, _ = _run(["--help"], env=self._env)
        self.assertEqual(rc, 0)
        self.assertIn("hakimi", out.lower())

    def test_status_exits_1_when_no_targets(self):
        """无目标时 status 应返回 1。"""
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["status", "--json", "--no-cli", "--no-hub", "--no-desktop"], env=env)
        self.assertEqual(rc, 1)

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

    def test_proxy_status_exits_0_or_1(self):
        env = {**self._env, "HOME": self._tmpdir}
        rc, out, _ = _run(["proxy", "status", "--json"], env=env)
        self.assertIn(rc, (0, 1))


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

    def test_proxy_detect_json_valid(self):
        rc, out, _ = _run(
            ["proxy", "detect", "--json", "--timeout-ms", "500"],
            env=self._env
        )
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("candidates", data)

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


class CompatLayerTests(unittest.TestCase):
    """linux/hakimi-linux.py 和 linux/agy-proxy.py 兼容层转发测试。"""

    def setUp(self):
        self._tmpdir, self._env = _tmp_state()
        self._env["HOME"] = self._tmpdir

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _run_compat(self, script_name, args, timeout=15):
        script = ROOT / "linux" / script_name
        r = subprocess.run(
            [PYTHON, str(script), *args],
            capture_output=True, text=True, timeout=timeout,
            env={**os.environ, **self._env},
        )
        return r.returncode, r.stdout, r.stderr

    def test_linux_hakimi_status_json(self):
        rc, out, err = self._run_compat("hakimi-linux.py", ["status", "--json", "--no-cli", "--no-hub", "--no-desktop"])
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("targets", data)

    def test_linux_agy_proxy_status_json(self):
        rc, out, err = self._run_compat("agy-proxy.py", ["status", "--json"])
        data = json.loads(out)
        # agy-proxy.py proxy status returns proxy status
        self.assertIn("ok", data)

    def test_linux_agy_proxy_agy_binary_and_passthrough_args(self):
        """回归测试：已安装的 ~/.local/bin/agy wrapper 会调用 agy-proxy.py agy --binary REAL -- ARGS。"""
        fake_agy = os.path.join(self._tmpdir, "agy.real")
        with open(fake_agy, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho ok\n")
        os.chmod(fake_agy, 0o755)

        rc, out, err = self._run_compat(
            "agy-proxy.py",
            [
                "agy",
                "--binary", fake_agy,
                "--proxy", "http://127.0.0.1:7897",
                "--dry-run", "--json",
                "--", "--dangerously-skip-permissions", "--version",
            ],
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["command"], fake_agy)
        self.assertEqual(data["args"], ["--dangerously-skip-permissions", "--version"])
        self.assertEqual(data["proxy"]["display_url"], "http://127.0.0.1:7897")

    def test_linux_agy_proxy_desktop_passthrough_and_config_flags(self):
        """回归测试：.desktop 快捷方式传 desktop -- %U，以及 config 布尔开关与 --clear。"""
        fake_desk = os.path.join(self._tmpdir, "antigravity")
        with open(fake_desk, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho desk\n")
        os.chmod(fake_desk, 0o755)

        rc, out, err = self._run_compat(
            "agy-proxy.py",
            ["desktop", "--app", fake_desk, "--proxy", "http://127.0.0.1:7897", "--dry-run", "--json", "--", "file:///tmp/a"],
        )
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertIn("file:///tmp/a", data["args"])

        cfg_file = os.path.join(self._tmpdir, "proxy.json")
        env = {**os.environ, **self._env, "HAKIMI_PROXY_CONFIG": cfg_file}
        r1 = subprocess.run(
            [PYTHON, str(ROOT / "linux" / "agy-proxy.py"), "config",
             "--proxy", "http://127.0.0.1:7897", "--force-http1", "--no-auto-detect", "--json"],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        d1 = json.loads(r1.stdout)
        self.assertTrue(d1["config"]["force_http1"])
        self.assertFalse(d1["config"]["auto_detect"])

        r2 = subprocess.run(
            [PYTHON, str(ROOT / "linux" / "agy-proxy.py"), "config", "--clear", "--json"],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertFalse(os.path.exists(cfg_file))

    def test_linux_install_and_uninstall_wrapper_roundtrip(self):
        """回归测试：install-wrapper 与 uninstall-wrapper 在 Linux 真实生效且不为空操作。"""
        if sys.platform != "linux":
            self.skipTest("Linux only")
        bin_dir = os.path.join(self._tmpdir, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        agy = os.path.join(bin_dir, "agy")
        with open(agy, "wb") as fh:
            fh.write(b"\x7fELF\x02\x01" + b"\x00" * 122)
        os.chmod(agy, 0o755)

        rc, out, err = self._run_compat("agy-proxy.py", ["install-wrapper", "--bin-dir", bin_dir, "--json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(os.path.join(bin_dir, "agy.real")))
        with open(agy, "r", encoding="utf-8") as fh:
            self.assertIn("# agy-proxy-wrapper", fh.read())

        rc2, out2, err2 = self._run_compat("agy-proxy.py", ["uninstall-wrapper", "--bin-dir", bin_dir, "--json"])
        self.assertEqual(rc2, 0, err2)
        self.assertFalse(os.path.exists(os.path.join(bin_dir, "agy.real")))

    def test_patch_quiet_flag_accepted_for_systemd_timer(self):
        """回归测试：systemd timer 会调用 patch --quiet，必须正常解析。"""
        rc, out, err = self._run_compat("hakimi-linux.py", ["patch", "--quiet", "--no-cli", "--no-hub", "--no-desktop"])
        self.assertEqual(rc, 3, err)
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    def test_linux_hakimi_doctor_json(self):
        rc, out, err = self._run_compat("hakimi-linux.py", ["doctor", "--json", "--no-cli", "--no-hub", "--no-desktop"])
        data = json.loads(out)
        self.assertIn("ok", data)
        self.assertIn("platform", data)


class UpDryRunPatchLifecycleTest(unittest.TestCase):
    """
    以合成二进制为目标，验证 status→patch(dry-run)→patch→status→restore 完整生命周期。
    """

    def setUp(self):
        import struct, shutil
        from tests.fixtures import elf64_x64_historical

        self._tmpdir, self._env = _tmp_state()
        self._home = os.path.join(self._tmpdir, "home")
        agy_dir = os.path.join(self._home, ".local", "bin")
        os.makedirs(agy_dir, exist_ok=True)
        agy_path = os.path.join(agy_dir, "agy")
        data, _ = elf64_x64_historical()
        with open(agy_path, "wb") as f:
            f.write(data)
        os.chmod(agy_path, 0o755)
        self._agy = agy_path
        self._env["HOME"] = self._home

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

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

        # 5. doctor --json -> 返回 0 或 1，输出合法 JSON
        rc, out, _ = _run(["doctor", "--json"] + scope, env=self._env)
        self.assertIn(rc, (0, 1))
        data = json.loads(out)
        self.assertIn("platform", data)

        # 6. restore -> 还原成功(restore 无 --no-cli/--no-hub 参数,单独构造)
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


class InstallTimerTest(unittest.TestCase):
    """install-timer 在 Linux 返回明确结果，非 Linux 返回友好提示且退出 0 或 1。"""

    def test_install_timer_runs_without_crash(self):
        td = tempfile.mkdtemp(prefix="hakimi-timer-")
        try:
            env = {
                **os.environ,
                "HAKIMI_STATE_DIR": td,
                "HOME": td,
                "XDG_CONFIG_HOME": os.path.join(td, ".config"),
            }
            r = subprocess.run(
                [PYTHON, str(ENTRY), "install-timer", "--dry-run"],
                capture_output=True, text=True, timeout=15, env=env
            )
            self.assertIn(r.returncode, (0, 1, 2))
        finally:
            import shutil
            shutil.rmtree(td, ignore_errors=True)


def shutil_which(name):
    import shutil
    return shutil.which(name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
