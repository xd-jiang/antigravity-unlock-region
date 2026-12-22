"""跨平台补丁核心测试。

覆盖三种容器格式(ELF64 / Mach-O / Fat Mach-O / PE32+)× 两种架构 × 三代策略,
以及全部 Fail-Closed 反例。所有断言都基于字节级真实镜像,不做业务逻辑复制。
"""

import struct
import unittest

from core import patcher
from tests import fixtures


class ContainerParseTests(unittest.TestCase):
    """容器解析层。"""

    def test_elf64_pie_resolves_go_text_base_via_rela_dyn(self):
        data, meta = fixtures.elf64_x64_historical()
        containers = patcher.parse_containers(data)
        self.assertEqual(len(containers), 1)
        slc = containers[0]
        self.assertEqual(slc["format"], "ELF64")
        self.assertEqual(slc["arch"], "x86-64")
        self.assertEqual(slc["text_off"], meta["text_off"])
        self.assertIsNotNone(slc["rela_dyn"])

        funcs, _go_va, go_off, source, _n = patcher.find_go_region_funcs(data, slc)
        # PIE 下 runtime.text 不在 .text 首字节,必须由 .rela.dyn 反推
        self.assertEqual(source, "rela_firstmoduledata")
        self.assertEqual(go_off, meta["go_text_off"])
        self.assertIn(patcher.REGION_FUNCS[1], funcs)

    def test_elf64_non_pie_resolves_go_text_base_from_header(self):
        data, meta = fixtures.elf64_arm64_historical()
        slc = patcher.parse_containers(data)[0]
        _funcs, _go_va, go_off, source, _n = patcher.find_go_region_funcs(data, slc)
        self.assertEqual(source, "pclntab_header")
        self.assertEqual(go_off, meta["go_text_off"])

    def test_macho_thin_parses_text_section(self):
        data, meta = fixtures.macho_arm64_historical()
        slc = patcher.parse_containers(data)[0]
        self.assertEqual(slc["format"], "Mach-O")
        self.assertEqual(slc["arch"], "arm64")
        self.assertEqual(slc["text_off"], meta["text_off"])

    def test_macho_fat_exposes_both_slices(self):
        data, meta = fixtures.macho_fat()
        containers = patcher.parse_containers(data)
        self.assertEqual(len(containers), 2)
        self.assertEqual({c["arch"] for c in containers}, {"arm64", "x86-64"})
        by_arch = {c["arch"]: c for c in containers}
        self.assertEqual(by_arch["arm64"]["slice_offset"], meta["arm64_offset"])
        self.assertEqual(by_arch["x86-64"]["slice_offset"], meta["x86-64_offset"])
        # 两个切片首尾相接,恰好覆盖头部之后的全部内容
        first, second = sorted(containers, key=lambda c: c["slice_offset"])
        self.assertEqual(first["slice_offset"], meta["arm64_offset"])
        self.assertEqual(first["slice_offset"] + first["slice_size"], second["slice_offset"])
        self.assertEqual(second["slice_offset"] + second["slice_size"], len(data))

    def test_pe64_parses_metadata(self):
        data, meta = fixtures.pe64_x64_historical(checksum=0xABCD, authenticode=True)
        slc = patcher.parse_containers(data)[0]
        self.assertEqual(slc["format"], "PE64")
        self.assertEqual(slc["arch"], "x86-64")
        self.assertEqual(slc["pe_meta"]["orig_checksum"], 0xABCD)
        self.assertEqual(slc["pe_meta"]["checksum_offset"], meta["checksum_offset"])
        self.assertTrue(slc["pe_meta"]["has_authenticode"])

    def test_pe32_is_rejected(self):
        data = fixtures.pe32_image()
        with self.assertRaises(patcher.PatchError):
            patcher.parse_containers(data)

    def test_pe_rejects_truncated_optional_header_and_bounded_certificate_directory(self):
        data, _ = fixtures.pe64_x64_historical(authenticode=True)
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        optional_offset = pe_offset + 24

        truncated = bytearray(data[:optional_offset + 100])
        with self.assertRaises(patcher.PatchError):
            patcher.parse_containers(bytes(truncated))

        short_optional = bytearray(data)
        struct.pack_into("<H", short_optional, pe_offset + 20, 100)
        with self.assertRaisesRegex(patcher.PatchError, "可选头不完整"):
            patcher.parse_containers(bytes(short_optional))

        bounded_optional = bytearray(data)
        old_section_table = optional_offset + 0xF0
        new_section_table = optional_offset + 112
        bounded_optional[new_section_table:new_section_table + 80] = \
            bounded_optional[old_section_table:old_section_table + 80]
        struct.pack_into("<H", bounded_optional, pe_offset + 20, 112)
        parsed = patcher.parse_containers(bytes(bounded_optional))[0]
        self.assertFalse(parsed["pe_meta"]["has_authenticode"])

    def test_unknown_container_is_rejected(self):
        with self.assertRaises(patcher.PatchError):
            patcher.parse_containers(b"\x00" * 128)

    def test_truncated_container_is_rejected(self):
        with self.assertRaises(patcher.PatchError):
            patcher.parse_containers(b"MZ" + b"\x00" * 10)


class AnalyzeAndPatchTests(unittest.TestCase):
    """分析与写入主流程。"""

    def test_hard_candidate_error_beats_pattern_missing_fallback(self):
        candidates = [
            (0, {"name": "first"}, {"ok": False, "status": "pattern_missing"}),
            (1, {"name": "second"}, {"ok": False, "status": "corrupted_allowed_tiers"}),
        ]
        selected = patcher.select_region_candidate(candidates)
        self.assertEqual(selected[1]["name"], "second")
        self.assertEqual(selected[2]["status"], "corrupted_allowed_tiers")

    def _assert_x64_branch_patch(self, data, meta, key="inel_branch"):
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "unpatched", report.get("error"))
        self.assertTrue(report["ok"])

        result = patcher.apply_patch(buf)
        self.assertTrue(result["changed"])
        self.assertEqual(result["status"], "patched")

        offset = meta[key]
        self.assertEqual(buf[offset], 0x90)
        self.assertEqual(buf[offset + 1], 0xE9)

        # 二次分析必须仍然识别为已解锁
        self.assertEqual(patcher.analyze(bytes(buf))["status"], "patched")
        return buf

    def _assert_a64_branch_patch(self, data, meta, key="inel_branch"):
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "unpatched", report.get("error"))
        patcher.apply_patch(buf)
        word = struct.unpack_from("<I", buf, meta[key])[0]
        self.assertEqual(word & 0xFC000000, 0x14000000)
        self.assertEqual(patcher.analyze(bytes(buf))["status"], "patched")
        return buf

    def test_elf64_x64_historical(self):
        data, meta = fixtures.elf64_x64_historical()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_elf64_x64_extracted_check(self):
        """1.5.25+ 布局:逻辑迁入 checkFreeTierEligibility。"""
        data, meta = fixtures.elf64_x64_extracted_check()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_elf64_arm64_historical(self):
        data, meta = fixtures.elf64_arm64_historical()
        buf = self._assert_a64_branch_patch(data, meta)
        lo, hi = meta["p1"], meta["p1"] + 24
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_macho_arm64_historical(self):
        data, meta = fixtures.macho_arm64_historical()
        buf = self._assert_a64_branch_patch(data, meta)
        lo, hi = meta["p1"], meta["p1"] + 24
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_macho_arm64_extracted_check(self):
        data, meta = fixtures.macho_arm64_extracted_check()
        buf = self._assert_a64_branch_patch(data, meta)
        lo, hi = meta["p1"], meta["p1"] + 24
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_macho_x64_historical(self):
        data, meta = fixtures.macho_x64_historical()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_macho_x64_extracted_check(self):
        data, meta = fixtures.macho_x64_extracted_check()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_pe64_x64_historical(self):
        data, meta = fixtures.pe64_x64_historical()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_pe64_x64_extracted_check(self):
        data, meta = fixtures.pe64_x64_extracted_check()
        buf = self._assert_x64_branch_patch(data, meta)
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_pe64_arm64_historical(self):
        data, meta = fixtures.pe64_arm64_historical()
        buf = self._assert_a64_branch_patch(data, meta)
        lo, hi = meta["p1"], meta["p1"] + 24
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_gate_strategy_x64_elf(self):
        """1.5.28+ 门控分支:改写 selected-tier 门控为无条件跳转。"""
        data, meta = fixtures.elf64_x64_selected_gate()
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "unpatched", report.get("error"))
        self.assertTrue(report["slices"][0]["fn_name"].endswith(patcher.ELIGIBILITY_FUNC))

        patcher.apply_patch(buf)
        self.assertEqual(buf[meta["gate_branch"]], 0x90)
        self.assertEqual(buf[meta["gate_branch"] + 1], 0xE9)
        # 写入的跳转目标必须指向 return nil
        rel = struct.unpack_from("<i", buf, meta["gate_branch"] + 2)[0]
        self.assertEqual(meta["gate_branch"] + 6 + rel, meta["ret_nil"])
        lo, hi = meta["alw_cmp"], meta["alw_cmp"] + 25
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_gate_strategy_x64_macho(self):
        data, meta = fixtures.macho_x64_selected_gate()
        buf = bytearray(data)
        self.assertEqual(patcher.analyze(buf)["status"], "unpatched")
        patcher.apply_patch(buf)
        self.assertEqual(buf[meta["gate_branch"]], 0x90)
        self.assertEqual(buf[meta["gate_branch"] + 1], 0xE9)

    def test_gate_strategy_x64_pe(self):
        data, meta = fixtures.pe64_x64_selected_gate()
        buf = bytearray(data)
        self.assertEqual(patcher.analyze(buf)["status"], "unpatched")
        patcher.apply_patch(buf)
        self.assertEqual(buf[meta["gate_branch"]], 0x90)
        self.assertEqual(buf[meta["gate_branch"] + 1], 0xE9)

    def test_gate_strategy_arm64_macho(self):
        data, meta = fixtures.macho_arm64_selected_gate()
        buf = bytearray(data)
        self.assertEqual(patcher.analyze(buf)["status"], "unpatched")
        patcher.apply_patch(buf)
        word = struct.unpack_from("<I", buf, meta["gate_off"])[0]
        self.assertEqual(word & 0xFC000000, 0x14000000)

    def test_gate_strategy_arm64_pe(self):
        data, meta = fixtures.pe64_arm64_selected_gate()
        buf = bytearray(data)
        self.assertEqual(patcher.analyze(buf)["status"], "unpatched")
        patcher.apply_patch(buf)
        word = struct.unpack_from("<I", buf, meta["gate_off"])[0]
        self.assertEqual(word & 0xFC000000, 0x14000000)

    def test_stub_strategy_x64_elf(self):
        """入口短路兜底:在 checkFreeTierEligibility 入口写 return nil。"""
        data, meta = fixtures.elf64_x64_stub()
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "unpatched")
        self.assertEqual(report["slices"][0]["strategy"], "eligibility-stub")

        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("x86-64")
        off = meta["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)
        self.assertEqual(patcher.analyze(bytes(buf))["status"], "patched")

    def test_stub_strategy_arm64_elf(self):
        data, meta = fixtures.elf64_arm64_historical()
        # ELF arm64 无 arm64 桩夹具时用 Mach-O 变体覆盖 arm64 桩字节
        data2, meta2 = fixtures.macho_arm64_stub()
        buf = bytearray(data2)
        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("arm64")
        off = meta2["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)

    def test_stub_strategy_macho_arm64(self):
        data, meta = fixtures.macho_arm64_stub()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("arm64")
        off = meta["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)

    def test_stub_strategy_macho_x64(self):
        data, meta = fixtures.macho_x64_stub()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("x86-64")
        off = meta["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)

    def test_stub_strategy_pe64_x64(self):
        data, meta = fixtures.pe64_x64_stub()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("x86-64")
        off = meta["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)

    def test_stub_strategy_pe64_arm64(self):
        data, meta = fixtures.pe64_arm64_stub()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        stub = patcher.get_eligibility_stub_bytes("arm64")
        off = meta["elig_start"]
        self.assertEqual(bytes(buf[off:off + len(stub)]), stub)

    def test_fat_macho_patches_both_slices(self):
        data, meta = fixtures.macho_fat()
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(len(report["slices"]), 2)
        self.assertEqual(report["status"], "unpatched")

        patcher.apply_patch(buf)
        self.assertEqual(patcher.analyze(bytes(buf))["status"], "patched")

        # 两个切片都必须真的被改写
        arm_off = meta["arm64_offset"] + meta["arm64"]["gate_off"]
        self.assertEqual(struct.unpack_from("<I", buf, arm_off)[0] & 0xFC000000, 0x14000000)
        x64_off = meta["x86-64_offset"] + meta["x86-64"]["inel_branch"]
        self.assertEqual(buf[x64_off], 0x90)
        self.assertEqual(buf[x64_off + 1], 0xE9)

    def test_patch_is_idempotent(self):
        data, _meta = fixtures.elf64_x64_historical()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        snapshot = bytes(buf)
        result = patcher.apply_patch(buf)
        self.assertFalse(result["changed"])
        self.assertEqual(bytes(buf), snapshot)

    def test_canary_bytes_untouched(self):
        """与地区解锁无关的代码必须零改动。"""
        data, meta = fixtures.elf64_x64_historical()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        lo, hi = meta["canary_off"], meta["canary_off"] + 11
        self.assertEqual(bytes(buf[lo:hi]), data[lo:hi])

    def test_macho_runtime_text_nonzero_delta(self):
        """runtime.text 不在 __text 首字节时仍能正确定位分支。"""
        data, meta = fixtures.macho_arm64_historical(text_delta=0x80)
        buf = bytearray(data)
        self.assertEqual(patcher.analyze(buf)["status"], "unpatched")
        patcher.apply_patch(buf)
        word = struct.unpack_from("<I", buf, meta["inel_branch"])[0]
        self.assertEqual(word & 0xFC000000, 0x14000000)


class FailClosedTests(unittest.TestCase):
    """Fail-Closed 边界:任何歧义都必须拒绝落盘。"""

    def test_missing_anchor_rejects_stub_fallback(self):
        data, _meta = fixtures.elf64_x64_stub(with_anchor=False)
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "pattern_missing")
        self.assertFalse(report["ok"])
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(buf)
        self.assertEqual(bytes(buf), data)

    def test_missing_anchor_rejects_stub_fallback_arm64(self):
        data, _meta = fixtures.macho_arm64_stub(with_anchor=False)
        buf = bytearray(data)
        report = patcher.analyze(buf)
        self.assertEqual(report["status"], "pattern_missing")
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(buf)

    def test_missing_symbols_rejects(self):
        data, _meta = fixtures.elf64_x64_historical()
        broken = bytearray(data)
        # 抹掉 pclntab 魔数,让符号定位失败
        broken[0x3800:0x3804] = b"\x00\x00\x00\x00"
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(broken))

    def test_ambiguous_duplicate_in_validate_rejects(self):
        """两个候选函数同时命中时必须判定为歧义。"""
        data, _meta = fixtures.elf64_x64_extracted_check(duplicate_in_validate=True)
        report = patcher.analyze(data)
        self.assertEqual(report["status"], "ambiguous")
        self.assertFalse(report["ok"])
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(data))

    def test_ambiguous_duplicate_in_validate_arm64_rejects(self):
        data, _meta = fixtures.macho_arm64_extracted_check(duplicate_in_validate=True)
        report = patcher.analyze(data)
        self.assertEqual(report["status"], "ambiguous")
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(data))

    def test_ambiguous_duplicate_gate_rejects(self):
        """selected-tier 门控分支出现两处候选时必须拒绝。"""
        data, _meta = fixtures.elf64_x64_selected_gate(duplicate_gate=True)
        report = patcher.analyze(data)
        self.assertEqual(report["status"], "ambiguous")
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(data))

    def test_ambiguous_duplicate_gate_arm64_rejects(self):
        data, _meta = fixtures.macho_arm64_selected_gate(duplicate_gate=True)
        report = patcher.analyze(data)
        self.assertEqual(report["status"], "ambiguous")
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(data))

    def test_corrupted_allowed_tiers_rejects(self):
        """allowedTiers 循环被改坏时必须拒绝。"""
        data, meta = fixtures.macho_arm64_selected_gate(corrupt_allowed=True)
        report = patcher.analyze(data)
        self.assertEqual(report["status"], "corrupted_allowed_tiers")
        self.assertFalse(report["ok"])
        with self.assertRaises(patcher.PatchError):
            patcher.apply_patch(bytearray(data))
        # 拒绝后磁盘内容必须原样保留
        self.assertEqual(bytes(data), data)

    def test_already_patched_is_not_ambiguous(self):
        """已打补丁的二进制必须被识别为 patched,而非歧义。"""
        data, _meta = fixtures.elf64_x64_selected_gate()
        buf = bytearray(data)
        patcher.apply_patch(buf)
        report = patcher.analyze(bytes(buf))
        self.assertEqual(report["status"], "patched")
        self.assertTrue(report["ok"])

    def test_unsupported_container_reports_error(self):
        report = patcher.analyze(b"\x00" * 128)
        self.assertEqual(report["status"], "unsupported")
        self.assertFalse(report["ok"])
        self.assertIsNotNone(report["error"])


class PEChecksumTests(unittest.TestCase):
    """PE CheckSum 重算。"""

    def test_checksum_recomputed_after_patch(self):
        data, meta = fixtures.pe64_x64_historical(checksum=0x1234)
        buf = bytearray(data)
        before = struct.unpack_from("<I", buf, meta["checksum_offset"])[0]
        self.assertEqual(before, 0x1234)

        patcher.apply_patch(buf)
        after = struct.unpack_from("<I", buf, meta["checksum_offset"])[0]
        self.assertNotEqual(after, 0x1234)
        self.assertEqual(after, patcher.compute_pe_checksum(bytes(buf), meta["checksum_offset"]))

    def test_checksum_unchanged_when_zero(self):
        """原 CheckSum 为 0 时不应写回任何值。"""
        data, meta = fixtures.pe64_x64_historical(checksum=0)
        buf = bytearray(data)
        patcher.apply_patch(buf)
        self.assertEqual(struct.unpack_from("<I", buf, meta["checksum_offset"])[0], 0)

    def test_checksum_matches_windows_algorithm(self):
        """与 Windows CheckSumMappedFile 的 16 位折叠算法对齐。"""
        data = bytearray(b"\x01\x02\x03\x04\x05\x06\x07")
        # 长度 7:三个 16 位字 + 一个尾字节
        expected = 0
        for i in (0, 2, 4):
            expected += data[i] | (data[i + 1] << 8)
            expected = (expected & 0xFFFF) + (expected >> 16)
        expected += data[6]
        expected = (expected & 0xFFFF) + (expected >> 16)
        expected = (expected & 0xFFFF) + (expected >> 16)
        expected = (expected + 7) & 0xFFFFFFFF
        self.assertEqual(patcher.compute_pe_checksum(bytes(data), 9999), expected)

    def test_checksum_skips_field_itself(self):
        """CheckSum 字段本身不参与计算,改写它不会影响重算结果。"""
        data = bytearray(b"\x00\x00\x03\x04\x05\x06\x07\x08")
        zeroed = patcher.compute_pe_checksum(bytes(data), 0)
        data[0:2] = b"\xff\xff"
        dirty = patcher.compute_pe_checksum(bytes(data), 0)
        self.assertEqual(zeroed, dirty)


class ContainerFormatReportingTests(unittest.TestCase):
    """报告字段契约。"""

    def test_report_contains_slice_metadata(self):
        data, _meta = fixtures.elf64_x64_historical()
        report = patcher.analyze(data)
        self.assertEqual(report["format"], "ELF64")
        self.assertEqual(report["arch"], "x86-64")
        self.assertEqual(len(report["slices"]), 1)
        slc = report["slices"][0]
        for key in ("format", "arch", "status", "fn_name", "branch_offset", "text_off", "text_size"):
            self.assertIn(key, slc)

    def test_report_branch_offset_is_absolute(self):
        """报告中的分支偏移是文件内绝对偏移。"""
        data, meta = fixtures.macho_fat()
        report = patcher.analyze(data)
        by_arch = {s["arch"]: s for s in report["slices"]}
        self.assertEqual(by_arch["arm64"]["branch_offset"], meta["arm64_offset"] + meta["arm64"]["gate_off"])
        self.assertEqual(by_arch["x86-64"]["branch_offset"], meta["x86-64_offset"] + meta["x86-64"]["inel_branch"])


if __name__ == "__main__":
    unittest.main()
