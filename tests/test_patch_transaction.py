"""补丁发布事务失败点测试；目标仅使用合成 ELF 夹具。"""

import argparse
import hashlib
import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import platform_adapter as adapter
from tests import fixtures

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "unlock-region.py"
_spec = importlib.util.spec_from_file_location("unlock_region_transaction_tests", ENTRY)
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)


class PatchTransactionTests(unittest.TestCase):
    """验证备份优先、重签摘要和清单/目标并发保护。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hakimi-transaction-")
        self.state = Path(self.tmp) / "state"
        self.target = Path(self.tmp) / "bin" / "agy"
        self.target.parent.mkdir(parents=True)
        self.original, _ = fixtures.elf64_x64_historical()
        self.target.write_bytes(self.original)
        self.target.chmod(0o755)
        self.env = {
            "HOME": self.tmp,
            "USERPROFILE": self.tmp,
            "HAKIMI_STATE_DIR": str(self.state),
            "HAKIMI_LINUX_STATE_DIR": str(self.state),
        }
        self.target_entry = {
            "path": str(self.target), "real_path": str(self.target), "kind": "agy",
        }
        self.args = argparse.Namespace(
            binary=[str(self.target)], glob=None, no_cli=False, no_hub=False,
            no_desktop=False, dry_run=False, stop_running=False, sign_identity=None,
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _patch(self):
        with mock.patch.dict(os.environ, self.env):
            with mock.patch.object(cli.platform_adapter, "discover_targets",
                                   return_value=[dict(self.target_entry)]), \
                 mock.patch.object(cli.platform_adapter, "running_pids_for_paths", return_value={}):
                return cli._run_patch_targets(self.args, quiet=True)

    def _write_prior_entry(self):
        key = adapter.norm_path(str(self.target))
        old_backup = Path(self.tmp) / "older.orig"
        old_backup.write_bytes(b"older backup")
        entries = {key: {
            "backup": str(old_backup),
            "original_sha256": "a" * 64,
            "patched_sha256": "b" * 64,
        }}
        adapter.save_manifest({"version": 1, "entries": entries})
        return entries

    def test_manifest_save_failure_preserves_target_and_old_entry(self):
        with mock.patch.dict(os.environ, self.env):
            previous = self._write_prior_entry()
            real_save = adapter.save_manifest
            calls = 0

            def fail_before_first_save(manifest):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise OSError("synthetic manifest failure")
                return real_save(manifest)

            with mock.patch.object(adapter, "save_manifest", side_effect=fail_before_first_save):
                results, failed, code = self._patch()

            self.assertEqual((failed, code), (1, 1))
            self.assertEqual(results[0]["status"], "write_failed")
            self.assertEqual(self.target.read_bytes(), self.original)
            self.assertEqual(adapter.load_manifest(strict=True)["entries"], previous)

    def test_external_target_update_during_publish_is_not_overwritten(self):
        external = b"external newer binary"

        def race_update(_staged, path, expected_sha=None):
            Path(path).write_bytes(external)
            raise adapter.AdapterError("synthetic publish failure")

        with mock.patch.dict(os.environ, self.env):
            with mock.patch.object(adapter, "commit_staged_write", side_effect=race_update):
                results, failed, code = self._patch()

            self.assertEqual((failed, code), (1, 1))
            self.assertEqual(results[0]["status"], "write_failed")
            self.assertEqual(self.target.read_bytes(), external)
            entries = adapter.load_manifest(strict=True)["entries"]
            self.assertIn(adapter.norm_path(str(self.target)), entries)

    def test_backup_exists_before_signing_and_sign_failure_does_not_publish(self):
        digest = hashlib.sha256(self.original).hexdigest()

        def fail_sign(staged, _identifier, _identity):
            backup = Path(adapter.backup_dir()) / f"{self.target.name}.{digest[:12]}.orig"
            self.assertTrue(backup.is_file())
            raise adapter.AdapterError("synthetic signing failure")

        with mock.patch.dict(os.environ, self.env):
            with mock.patch.object(adapter, "needs_codesign", return_value=True), \
                 mock.patch.object(adapter, "extract_codesign_identifier", return_value="com.example.test"), \
                 mock.patch.object(adapter, "resign_macho", side_effect=fail_sign):
                results, failed, code = self._patch()

            self.assertEqual((failed, code), (1, 1))
            self.assertEqual(results[0]["status"], "write_failed")
            self.assertEqual(self.target.read_bytes(), self.original)
            self.assertEqual(adapter.load_manifest(strict=True)["entries"], {})

    def test_manifest_records_hash_of_final_signed_bytes(self):
        def append_signature(staged, _identifier, _identity):
            with open(staged, "ab") as fh:
                fh.write(b"synthetic-signature")

        with mock.patch.dict(os.environ, self.env):
            with mock.patch.object(adapter, "needs_codesign", return_value=True), \
                 mock.patch.object(adapter, "extract_codesign_identifier", return_value="com.example.test"), \
                 mock.patch.object(adapter, "resign_macho", side_effect=append_signature), \
                 mock.patch.object(adapter, "save_manifest", wraps=adapter.save_manifest) as save_manifest:
                results, failed, code = self._patch()

            self.assertEqual(save_manifest.call_count, 1)
            self.assertEqual((failed, code), (0, 0), results)
            self.assertTrue(self.target.read_bytes().endswith(b"synthetic-signature"))
            entry = adapter.load_manifest(strict=True)["entries"][adapter.norm_path(str(self.target))]
            self.assertEqual(entry["patched_sha256"], adapter.sha256_file(str(self.target)))
            self.assertNotIn("state", entry)
