"""字节级合成的 Go 二进制夹具工厂。

这些夹具逐字节移植自本仓库历史上已通过实战验证的 Node 测试夹具
(``test/cli-linux-elf.test.js`` / ``test/arm64-patches.test.js`` /
``test/eligibility-stub.test.js``),并补齐 PE32+ 与 Fat Mach-O 变体。

每个工厂返回 ``(镜像字节, 元数据)``;元数据记录断言所需的字节区间与偏移。

**实现约束**:所有写入都走 :func:`_put`,它按数据自身长度计算切片边界。
直接对 bytearray 做长度不匹配的切片赋值会静默扩容缓冲区,把后续节表整体错位。
"""

import struct

FREE_TIE = b"free-tie"

PREFIX = "google3/third_party/jetski/language_server/auth_client/authclient."
REGION_VALIDATE = PREFIX + "authclient.ValidateAndOnboardAccount"
REGION_CHECK = PREFIX + "authclient.checkFreeTierEligibility"

X64_STUB = bytes((0x31, 0xC0, 0x31, 0xDB, 0xC3))
A64_STUB = bytes.fromhex("e0031faae1031faac0035fd6")

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C


def _put(buf, offset, data):
    """按数据自身长度写入,避免 bytearray 切片赋值造成缓冲区扩容。"""
    buf[offset:offset + len(data)] = data


# --------------------------------------------------------------------------
# 通用写入器
# --------------------------------------------------------------------------


def _write_elf_section_header(buf, offset, name_off, stype, flags, addr, file_off, size, entsize=0):
    """写入 ELF64 节表头。"""
    struct.pack_into("<IIQQQQ", buf, offset, name_off, stype, flags, addr, file_off, size)
    struct.pack_into("<Q", buf, offset + 48, 8)
    struct.pack_into("<Q", buf, offset + 56, entsize)


def _write_gopclntab(buf, base, text_va, funcs, sentinel_end, minlc):
    """写入 Go pclntab(仅保留本工具依赖的字段)。"""
    _put(buf, base, struct.pack("<I", 0xFFFFFFF1) + bytes([0, 0, minlc, 8]))
    struct.pack_into("<Q", buf, base + 8, len(funcs))
    struct.pack_into("<Q", buf, base + 24, text_va)
    struct.pack_into("<Q", buf, base + 32, 0x100)
    struct.pack_into("<Q", buf, base + 64, 0x400)

    fn_start = base + 0x100
    pcln = base + 0x400
    rec_base = (len(funcs) + 1) * 8 + 16
    cursor = 0
    for i, (entry, name) in enumerate(funcs):
        raw = name.encode("ascii") + b"\x00"
        _put(buf, fn_start + cursor, raw)
        func_off = rec_base + i * 8
        struct.pack_into("<II", buf, pcln + i * 8, entry, func_off)
        struct.pack_into("<Ii", buf, pcln + func_off, entry, cursor)
        cursor += len(raw)
    struct.pack_into("<I", buf, pcln + len(funcs) * 8, sentinel_end)


def _init_macho_header(buf, arch, text_va=0x100000000, text_size=0x1000, text_off=0x1000):
    """初始化 Mach-O 64 头与 __text 节。"""
    struct.pack_into("<I", buf, 0, 0xFEEDFACF)
    struct.pack_into("<I", buf, 4, CPU_ARM64 if arch == "arm64" else CPU_X86_64)
    struct.pack_into("<I", buf, 8, 0)          # cpusubtype
    struct.pack_into("<I", buf, 12, 2)         # filetype: MH_EXECUTE
    struct.pack_into("<I", buf, 16, 2)         # ncmds
    struct.pack_into("<I", buf, 20, 176)       # sizeofcmds
    struct.pack_into("<I", buf, 24, 0x00100085)  # flags
    struct.pack_into("<I", buf, 32, 0x1B)      # LC_UUID
    struct.pack_into("<I", buf, 36, 24)
    _put(buf, 40, bytes.fromhex("aabbccddeeff00112233445566778899"))
    struct.pack_into("<I", buf, 56, 0x19)      # LC_SEGMENT_64
    struct.pack_into("<I", buf, 60, 152)
    _put(buf, 64, b"__TEXT\x00" + b"\x00" * 10)
    struct.pack_into("<I", buf, 120, 1)        # nsects

    sect = 56 + 72
    _put(buf, sect, b"__text\x00" + b"\x00" * 8)
    _put(buf, sect + 16, b"__TEXT\x00" + b"\x00" * 10)
    struct.pack_into("<Q", buf, sect + 32, text_va)
    struct.pack_into("<Q", buf, sect + 40, text_size)
    struct.pack_into("<I", buf, sect + 48, text_off)


def _a64_bcond(cond, from_off, to_off):
    """编码 ARM64 B.cond。"""
    imm19 = ((to_off - from_off) // 4) & 0x7FFFF
    return (0x54000000 | (imm19 << 5) | (cond & 0xF)) & 0xFFFFFFFF


def _a64_b(from_off, to_off):
    """编码 ARM64 B。"""
    imm26 = ((to_off - from_off) // 4) & 0x03FFFFFF
    return (0x14000000 | imm26) & 0xFFFFFFFF


def _a64_cbz(reg, from_off, to_off):
    """编码 ARM64 CBZ。"""
    imm19 = ((to_off - from_off) // 4) & 0x7FFFF
    return (0xB4000000 | (imm19 << 5) | (reg & 0x1F)) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# x86-64 函数体(逐字节移植自已验证夹具)
# --------------------------------------------------------------------------


def _x64_body_pie(buf, reg_start):
    """ELF x64 PIE 历史代际:ValidateAndOnboardAccount 内两个 free-tier 循环。"""
    _put(buf, reg_start - 0xC0, bytes.fromhex("4883ec1031c04883c410c3"))

    alw_top = reg_start + 0x20
    alw_exit = alw_top + 0x2E
    alw_cmp = alw_top + 0x10
    _put(buf, alw_top, bytes((0x48, 0xFF, 0xC1, 0x7E, 0x29)))
    _put(buf, alw_cmp, bytes.fromhex("4983fa09"))
    buf[alw_cmp + 4] = 0x75
    buf[alw_cmp + 5] = 0x18
    _put(buf, alw_cmp + 6, b"\x49\xba" + FREE_TIE)
    _put(buf, alw_cmp + 16, bytes.fromhex("41807b0872"))
    buf[alw_cmp + 21] = 0x75
    struct.pack_into("<b", buf, alw_cmp + 22, alw_top - (alw_cmp + 23))
    buf[alw_cmp + 23] = 0xEB
    struct.pack_into("<b", buf, alw_cmp + 24, alw_exit - (alw_cmp + 25))

    inel_top = reg_start + 0x80
    inel_exit = reg_start + 0x180
    inel_cmp = reg_start + 0x100
    inel_branch = inel_cmp + 4
    _put(buf, inel_top, bytes((0x48, 0xFF, 0xC0, 0x0F, 0x8E)))
    struct.pack_into("<i", buf, inel_top + 5, inel_exit - (inel_top + 9))
    _put(buf, inel_cmp, bytes.fromhex("4983fb09"))
    buf[inel_branch] = 0x0F
    buf[inel_branch + 1] = 0x85
    struct.pack_into("<i", buf, inel_branch + 2, inel_top - (inel_branch + 6))
    _put(buf, inel_branch + 6, b"\x49\xbb" + FREE_TIE)
    _put(buf, inel_branch + 16, bytes.fromhex("4d391a"))
    buf[inel_branch + 19] = 0x0F
    buf[inel_branch + 20] = 0x85
    struct.pack_into("<i", buf, inel_branch + 21, inel_top - (inel_branch + 25))
    _put(buf, inel_branch + 25, bytes.fromhex("41807a0872"))
    buf[inel_branch + 30] = 0x0F
    buf[inel_branch + 31] = 0x85
    struct.pack_into("<i", buf, inel_branch + 32, inel_top - (inel_branch + 36))
    _put(buf, inel_branch + 36, bytes.fromhex("4d85e4"))
    return {
        "canary_off": reg_start - 0xC0,
        "alw_cmp": alw_cmp,
        "inel_branch": inel_branch,
        "fn_start": reg_start,
    }


def _x64_body_extracted_check(buf, chk_start, duplicate_in_validate=False, val_start=None):
    """1.5.25+:逻辑迁入 checkFreeTierEligibility,allowedTiers 早退 + ineligibleTiers 匹配体。"""
    if duplicate_in_validate:
        dup_top = val_start + 0x20
        dup_exit = val_start + 0x120
        _put(buf, dup_top, bytes((0x48, 0xFF, 0xC0, 0x0F, 0x8E)))
        struct.pack_into("<i", buf, dup_top + 5, dup_exit - (dup_top + 9))
        dup_cmp = val_start + 0x80
        dup_br = dup_cmp + 4
        _put(buf, dup_cmp, bytes.fromhex("4883ff09"))
        buf[dup_br] = 0x0F
        buf[dup_br + 1] = 0x85
        struct.pack_into("<i", buf, dup_br + 2, dup_top - (dup_br + 6))
        _put(buf, dup_br + 6, b"\x48\xbf" + FREE_TIE)
        _put(buf, dup_br + 16, bytes.fromhex("48393e"))
        buf[dup_br + 19] = 0x0F
        buf[dup_br + 20] = 0x85
        struct.pack_into("<i", buf, dup_br + 21, dup_top - (dup_br + 25))
        _put(buf, dup_br + 25, bytes.fromhex("807e0872"))
        buf[dup_br + 29] = 0x0F
        buf[dup_br + 30] = 0x85
        struct.pack_into("<i", buf, dup_br + 31, dup_top - (dup_br + 35))
        _put(buf, dup_br + 35, bytes.fromhex("4885d2"))
    else:
        _put(buf, val_start, bytes.fromhex("e8000200004885c0c9c3"))

    alw_top = chk_start + 0x20
    alw_cmp = chk_start + 0x38
    alw_ret = alw_cmp + 28
    alw_exit = alw_ret + 4
    _put(buf, alw_top, bytes((0x48, 0xFF, 0xC7, 0x7E)))
    struct.pack_into("<b", buf, alw_top + 4, alw_exit - (alw_top + 5))
    _put(buf, alw_cmp, bytes.fromhex("4983f809"))
    buf[alw_cmp + 4] = 0x75
    struct.pack_into("<b", buf, alw_cmp + 5, alw_top - (alw_cmp + 6))
    _put(buf, alw_cmp + 6, b"\x49\xb8" + FREE_TIE)
    _put(buf, alw_cmp + 16, bytes.fromhex("4180790872"))
    buf[alw_cmp + 21] = 0x75
    struct.pack_into("<b", buf, alw_cmp + 22, alw_top - (alw_cmp + 23))
    buf[alw_cmp + 23] = 0xEB
    struct.pack_into("<b", buf, alw_cmp + 24, alw_ret - (alw_cmp + 25))
    _put(buf, alw_ret, bytes.fromhex("31c0c9c3"))

    inel_top = chk_start + 0xA0
    inel_exit = chk_start + 0x1A0
    inel_cmp = chk_start + 0x120
    inel_branch = inel_cmp + 4
    _put(buf, inel_top, bytes((0x48, 0xFF, 0xC0, 0x0F, 0x8E)))
    struct.pack_into("<i", buf, inel_top + 5, inel_exit - (inel_top + 9))
    _put(buf, inel_cmp, bytes.fromhex("4883ff09"))
    buf[inel_branch] = 0x0F
    buf[inel_branch + 1] = 0x85
    struct.pack_into("<i", buf, inel_branch + 2, inel_top - (inel_branch + 6))
    _put(buf, inel_branch + 6, b"\x48\xbf" + FREE_TIE)
    _put(buf, inel_branch + 16, bytes.fromhex("48393e"))
    buf[inel_branch + 19] = 0x0F
    buf[inel_branch + 20] = 0x85
    struct.pack_into("<i", buf, inel_branch + 21, inel_top - (inel_branch + 25))
    _put(buf, inel_branch + 25, bytes.fromhex("807e0872"))
    buf[inel_branch + 29] = 0x0F
    buf[inel_branch + 30] = 0x85
    struct.pack_into("<i", buf, inel_branch + 31, inel_top - (inel_branch + 35))
    _put(buf, inel_branch + 35, bytes.fromhex("4885d2"))
    return {"alw_cmp": alw_cmp, "inel_branch": inel_branch, "fn_start": chk_start}


def _x64_body_selected_gate(buf, chk_start, duplicate_gate=False):
    """1.5.28+:前向跳过检查 + selected-tier 收敛门控分支。"""
    alw_top = chk_start + 0x20
    alw_cmp = chk_start + 0x38
    alw_ret = alw_cmp + 28
    alw_exit = alw_ret + 4
    _put(buf, alw_top, bytes((0x48, 0xFF, 0xC7, 0x7E)))
    struct.pack_into("<b", buf, alw_top + 4, alw_exit - (alw_top + 5))
    _put(buf, alw_cmp, bytes.fromhex("4983f809"))
    buf[alw_cmp + 4] = 0x75
    struct.pack_into("<b", buf, alw_cmp + 5, alw_top - (alw_cmp + 6))
    _put(buf, alw_cmp + 6, b"\x49\xb8" + FREE_TIE)
    _put(buf, alw_cmp + 16, bytes.fromhex("4180790872"))
    buf[alw_cmp + 21] = 0x75
    struct.pack_into("<b", buf, alw_cmp + 22, alw_top - (alw_cmp + 23))
    buf[alw_cmp + 23] = 0xEB
    struct.pack_into("<b", buf, alw_cmp + 24, alw_ret - (alw_cmp + 25))
    _put(buf, alw_ret, bytes.fromhex("31c0c9c3"))

    inel_top = chk_start + 0xA0
    inel_cmp = chk_start + 0x120
    inel_mismatch = inel_cmp + 0x26
    loop_end = inel_mismatch + 8
    _put(buf, inel_top, bytes((0x48, 0xFF, 0xC1, 0x0F, 0x8E)))
    struct.pack_into("<i", buf, inel_top + 5, loop_end - (inel_top + 9))
    _put(buf, inel_cmp, bytes.fromhex("4983f909"))
    buf[inel_cmp + 4] = 0x75
    struct.pack_into("<b", buf, inel_cmp + 5, inel_mismatch - (inel_cmp + 6))
    _put(buf, inel_cmp + 6, b"\x49\xb9" + FREE_TIE)
    _put(buf, inel_cmp + 16, bytes.fromhex("4d3908"))
    buf[inel_cmp + 19] = 0x75
    struct.pack_into("<b", buf, inel_cmp + 20, inel_mismatch - (inel_cmp + 21))
    _put(buf, inel_cmp + 21, bytes.fromhex("4180780872"))
    _put(buf, inel_cmp + 26, bytes.fromhex("660f1f440000"))
    buf[inel_cmp + 32] = 0x0F
    buf[inel_cmp + 33] = 0x84
    struct.pack_into("<i", buf, inel_cmp + 34, inel_top - (inel_cmp + 38))
    _put(buf, inel_mismatch, bytes.fromhex("4889f0"))
    buf[inel_mismatch + 3] = 0xE9
    struct.pack_into("<i", buf, inel_mismatch + 4, inel_top - (inel_mismatch + 8))

    decoy_test = loop_end + 0x20
    gate_test = loop_end + 0x50
    gate_branch = gate_test + 3
    decoy_target = gate_test + 0x90
    ret_nil = decoy_target + 6
    _put(buf, decoy_test, bytes.fromhex("4885db"))
    buf[decoy_test + 3] = 0x0F
    buf[decoy_test + 4] = 0x84
    struct.pack_into("<i", buf, decoy_test + 5, (ret_nil if duplicate_gate else decoy_target) - (decoy_test + 9))
    _put(buf, gate_test, bytes.fromhex("4885d2"))
    buf[gate_branch] = 0x0F
    buf[gate_branch + 1] = 0x84
    struct.pack_into("<i", buf, gate_branch + 2, ret_nil - (gate_branch + 6))
    _put(buf, decoy_target, bytes.fromhex("31f631ffeb04"))
    _put(buf, ret_nil, bytes.fromhex("31c0c9c3"))
    return {"alw_cmp": alw_cmp, "gate_branch": gate_branch, "ret_nil": ret_nil, "fn_start": chk_start}


def _x64_body_stub(buf, elig_start, with_anchor=True):
    """1.5.28+ 新式布局:无可识别循环,仅保留 free-tier 字面量锚点。"""
    _put(buf, elig_start, bytes.fromhex("4c8da42468ffffff4c8d642498"))
    _put(buf, elig_start + 0x10, bytes.fromhex("488b4438084885c0740a31c031c9c3"))
    _put(buf, elig_start + 0x30, bytes.fromhex("4983f8097518"))
    if with_anchor:
        _put(buf, elig_start + 0x40, b"\x49\xb8" + FREE_TIE)
        _put(buf, elig_start + 0x4A, bytes.fromhex("418079087275c3"))
    else:
        _put(buf, elig_start + 0x40, b"\x00" * 32)
    return {"elig_start": elig_start}


# --------------------------------------------------------------------------
# ARM64 函数体(逐字节移植自已验证夹具)
# --------------------------------------------------------------------------


def _a64_body_region(buf, fn_start):
    """ARM64 历史代际:两个 free-tier 循环。"""
    struct.pack_into("<I", buf, fn_start + 0x04, 0x528E4CC9)

    t1 = fn_start + 0x20
    p1 = t1 + 0x0C
    tail1 = p1 + 0x14
    struct.pack_into("<I", buf, t1, _a64_bcond(0x0A, t1, tail1))
    struct.pack_into("<I", buf, p1, 0xF100251F)
    struct.pack_into("<I", buf, p1 + 4, _a64_bcond(1, p1 + 4, t1))
    struct.pack_into("<I", buf, p1 + 8, _a64_bcond(1, p1 + 8, t1))
    struct.pack_into("<I", buf, p1 + 0x0C, 0x7101C95F)
    struct.pack_into("<I", buf, p1 + 0x10, _a64_bcond(1, p1 + 0x10, t1))

    t2 = fn_start + 0xC0
    p2 = t2 + 0x0C
    tail2 = p2 + 0x14
    struct.pack_into("<I", buf, t2, _a64_bcond(0x0A, t2, tail2 + 0x20))
    struct.pack_into("<I", buf, p2, 0xF100251F)
    struct.pack_into("<I", buf, p2 + 4, _a64_bcond(1, p2 + 4, t2))
    struct.pack_into("<I", buf, p2 + 8, _a64_bcond(1, p2 + 8, t2))
    struct.pack_into("<I", buf, p2 + 0x0C, 0x7101C95F)
    struct.pack_into("<I", buf, p2 + 0x10, _a64_bcond(1, p2 + 0x10, t2))
    return {"p1": p1, "p2": p2, "inel_branch": p2 + 4, "fn_start": fn_start}


def _a64_body_extracted_check(buf, fn_start, duplicate_in_validate=False, val_start=None):
    """ARM64:allowedTiers 早退 + ineligibleTiers 匹配体。"""
    if duplicate_in_validate:
        tv = val_start + 0x20
        pv = tv + 0x0C
        tailv = pv + 0x14
        struct.pack_into("<I", buf, tv, _a64_bcond(0x0A, tv, tailv + 0x20))
        struct.pack_into("<I", buf, pv, 0xF100251F)
        struct.pack_into("<I", buf, pv + 4, _a64_bcond(1, pv + 4, tv))
        struct.pack_into("<I", buf, pv + 8, _a64_bcond(1, pv + 8, tv))
        struct.pack_into("<I", buf, pv + 0x0C, 0x7101C95F)
        struct.pack_into("<I", buf, pv + 0x10, _a64_bcond(1, pv + 0x10, tv))
    else:
        struct.pack_into("<I", buf, val_start, 0x940000C0)
        struct.pack_into("<I", buf, val_start + 4, 0xD65F03C0)

    struct.pack_into("<I", buf, fn_start + 0x04, 0xD28E4CC6)

    t1 = fn_start + 0x20
    p1 = t1 + 0x0C
    tail1 = p1 + 0x14
    struct.pack_into("<I", buf, t1, _a64_bcond(0x0D, t1, tail1 + 0x10))
    struct.pack_into("<I", buf, p1, 0xF100251F)
    struct.pack_into("<I", buf, p1 + 4, _a64_bcond(1, p1 + 4, t1))
    struct.pack_into("<I", buf, p1 + 8, _a64_bcond(1, p1 + 8, t1))
    struct.pack_into("<I", buf, p1 + 0x0C, 0x7101C8FF)
    struct.pack_into("<I", buf, p1 + 0x10, _a64_bcond(1, p1 + 0x10, t1))
    struct.pack_into("<I", buf, tail1, 0xAA1F03E0)
    struct.pack_into("<I", buf, tail1 + 4, 0xF85F83FD)
    struct.pack_into("<I", buf, tail1 + 8, 0xF84B07FE)
    struct.pack_into("<I", buf, tail1 + 12, 0xD65F03C0)

    t2 = fn_start + 0xC0
    p2 = t2 + 0x0C
    tail2 = p2 + 0x14
    struct.pack_into("<I", buf, t2, _a64_bcond(0x0D, t2, tail2 + 0x2C))
    struct.pack_into("<I", buf, p2, 0xF100251F)
    struct.pack_into("<I", buf, p2 + 4, _a64_bcond(1, p2 + 4, t2))
    struct.pack_into("<I", buf, p2 + 8, _a64_bcond(1, p2 + 8, t2))
    struct.pack_into("<I", buf, p2 + 0x0C, 0x7101C87F)
    struct.pack_into("<I", buf, p2 + 0x10, _a64_bcond(1, p2 + 0x10, t2))
    struct.pack_into("<I", buf, tail2, 0xB400006B)
    return {"p1": p1, "p2": p2, "inel_branch": p2 + 4, "fn_start": fn_start}


def _a64_body_selected_gate(buf, fn_start, duplicate_gate=False, corrupt_allowed=False):
    """ARM64 1.5.28+:前向跳过 + selected-tier 门控 cbz。"""
    struct.pack_into("<I", buf, fn_start + 0x04, 0xD28E4CC6)

    t1 = fn_start + 0x20
    p1 = t1 + 0x0C
    tail1 = p1 + 0x14
    struct.pack_into("<I", buf, t1, _a64_bcond(0x0D, t1, tail1 + 0x10))
    struct.pack_into("<I", buf, p1, 0xF100251F)
    struct.pack_into("<I", buf, p1 + 4, _a64_b( p1 + 4, t1) if corrupt_allowed else _a64_bcond(1, p1 + 4, t1))
    struct.pack_into("<I", buf, p1 + 8, _a64_bcond(1, p1 + 8, t1))
    struct.pack_into("<I", buf, p1 + 0x0C, 0x7101C8FF)
    struct.pack_into("<I", buf, p1 + 0x10, _a64_bcond(1, p1 + 0x10, t1))
    struct.pack_into("<I", buf, tail1, 0xAA1F03E0)
    struct.pack_into("<I", buf, tail1 + 4, 0xA97FFBFD)
    struct.pack_into("<I", buf, tail1 + 8, 0x910443FF)
    struct.pack_into("<I", buf, tail1 + 12, 0xD65F03C0)

    t2 = fn_start + 0xA0
    p2 = fn_start + 0x100
    forward = p2 + 0x20
    loop_end = forward + 8
    struct.pack_into("<I", buf, t2 + 0x10, _a64_bcond(0x0A, t2 + 0x10, loop_end))
    struct.pack_into("<I", buf, p2, 0xF100249F)
    struct.pack_into("<I", buf, p2 + 4, _a64_bcond(1, p2 + 4, forward))
    struct.pack_into("<I", buf, p2 + 8, 0xD28E4CC5)
    struct.pack_into("<I", buf, p2 + 0x0C, _a64_bcond(1, p2 + 0x0C, forward))
    struct.pack_into("<I", buf, p2 + 0x14, 0x7101C87F)
    struct.pack_into("<I", buf, p2 + 0x18, _a64_bcond(0x00, p2 + 0x18, t2))
    struct.pack_into("<I", buf, forward, 0xAA0203EB)
    struct.pack_into("<I", buf, forward + 4, _a64_b(forward + 4, t2))

    decoy = loop_end + 0x20
    gate = loop_end + 0x40
    ret_nil = gate + 0x80
    struct.pack_into("<I", buf, decoy, _a64_cbz(2, decoy, gate))
    if duplicate_gate:
        struct.pack_into("<I", buf, loop_end + 0x30, _a64_cbz(3, loop_end + 0x30, ret_nil))
    struct.pack_into("<I", buf, gate, _a64_cbz(4, gate, ret_nil))
    struct.pack_into("<I", buf, ret_nil, 0xAA1F03E0)
    struct.pack_into("<I", buf, ret_nil + 4, 0xA97FFBFD)
    struct.pack_into("<I", buf, ret_nil + 8, 0x910443FF)
    struct.pack_into("<I", buf, ret_nil + 12, 0xD65F03C0)
    return {"p1": p1, "gate_off": gate, "ret_nil": ret_nil, "fn_start": fn_start}


def _a64_body_stub(buf, elig_start, with_anchor=True):
    """ARM64 新式布局:movz/movk 字面量锚点。"""
    struct.pack_into("<I", buf, elig_start, 0xA9BF7BFD)
    struct.pack_into("<I", buf, elig_start + 4, 0x910003FD)
    if with_anchor:
        struct.pack_into("<I", buf, elig_start + 0x10, 0x528E4CC9)
        struct.pack_into("<I", buf, elig_start + 0x14, 0x72CAE8C9)
    struct.pack_into("<I", buf, elig_start + 0x18, 0x7100053F)
    struct.pack_into("<I", buf, elig_start + 0x1C, 0x54000080)
    struct.pack_into("<I", buf, elig_start + 0x2C, 0xD65F03C0)
    return {"elig_start": elig_start}


# --------------------------------------------------------------------------
# ELF64 容器
# --------------------------------------------------------------------------


def _elf_container(arch, funcs, minlc, text_start, go_delta, body_writer, size=0x8000, pcln_off=0x3800):
    """构造 ELF64 镜像并调用 body_writer 写入函数体。

    ``text_start`` 为 pclntab 头里的 runtime.text 虚拟地址:PIE 传 0
    (迫使解析器走 .rela.dyn 反推路径),非 PIE 传 .text 的起始地址。
    """
    buf = bytearray(size)
    text_off, text_size = 0x1000, 0x1800
    text_va = 0x1000
    rela_off = 0x5000
    shstr_off, shoff = 0x6000, 0x7000

    _put(buf, 0, b"\x7fELF")
    buf[4] = 2   # ELFCLASS64
    buf[5] = 1   # ELFDATA2LSB
    buf[6] = 1   # EV_CURRENT
    struct.pack_into("<H", buf, 16, 3)   # ET_DYN (PIE)
    struct.pack_into("<H", buf, 18, 0xB7 if arch == "arm64" else 0x3E)
    struct.pack_into("<I", buf, 20, 1)
    struct.pack_into("<Q", buf, 40, shoff)
    struct.pack_into("<H", buf, 52, 64)
    struct.pack_into("<H", buf, 58, 64)

    _write_gopclntab(buf, pcln_off, text_start, funcs, funcs[-1][0] + 0x980, minlc)

    # .rela.dyn:firstmoduledata 反推 runtime.text
    moddata_va = 0x9000
    struct.pack_into("<QQq", buf, rela_off + 0, moddata_va, 8, pcln_off)
    struct.pack_into("<QQq", buf, rela_off + 24, moddata_va + 0xA0, 8, text_va + go_delta)
    struct.pack_into("<QQq", buf, rela_off + 48, moddata_va + 0xB0, 8, text_va + go_delta)

    shstr = b"\x00.text\x00.gopclntab\x00.rela.dyn\x00.shstrtab\x00"
    _put(buf, shstr_off, shstr)
    names = {"": 0, ".text": 1, ".gopclntab": 7, ".rela.dyn": 18, ".shstrtab": 28}
    _write_elf_section_header(buf, shoff + 0 * 64, 0, 0, 0, 0, 0, 0)
    _write_elf_section_header(buf, shoff + 1 * 64, names[".text"], 1, 6, text_va, text_off, text_size)
    _write_elf_section_header(buf, shoff + 2 * 64, names[".gopclntab"], 1, 2, pcln_off, pcln_off, 0x1000)
    _write_elf_section_header(buf, shoff + 3 * 64, names[".rela.dyn"], 4, 2, rela_off, rela_off, 72, 24)
    _write_elf_section_header(buf, shoff + 4 * 64, names[".shstrtab"], 3, 0, 0, shstr_off, len(shstr))
    struct.pack_into("<H", buf, 60, 5)
    struct.pack_into("<H", buf, 62, 4)

    meta = body_writer(buf, text_off + go_delta)
    meta["text_off"] = text_off
    meta["text_va"] = text_va
    meta["go_text_off"] = text_off + go_delta
    return bytes(buf), meta


def elf64_x64_historical():
    """ELF64 x86-64 PIE,历史代际(逻辑在 ValidateAndOnboardAccount)。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x040, "google3/third_party/jetski/cli/model.SelectorModel.canaryFn"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        return _x64_body_pie(buf, go_text_off + 0x100)

    return _elf_container("x86-64", funcs, 1, 0, 0x80, writer)


def elf64_x64_extracted_check(duplicate_in_validate=False):
    """ELF64 x86-64 PIE,1.5.25+ 逻辑迁入 checkFreeTierEligibility。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x300, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        meta = _x64_body_extracted_check(buf, go_text_off + 0x300, duplicate_in_validate, val_start)
        meta["val_start"] = val_start
        return meta

    return _elf_container("x86-64", funcs, 1, 0, 0x80, writer)


def elf64_x64_selected_gate(duplicate_gate=False):
    """ELF64 x86-64 PIE,1.5.28+ selected-tier 门控分支。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x300, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        _put(buf, val_start, bytes.fromhex("e8000200004885c0c9c3"))
        return _x64_body_selected_gate(buf, go_text_off + 0x300, duplicate_gate)

    return _elf_container("x86-64", funcs, 1, 0, 0x80, writer)


def elf64_x64_stub(with_anchor=True):
    """ELF64 x86-64 PIE,1.5.28+ 新式布局(入口短路兜底)。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x300, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        _put(buf, val_start, bytes.fromhex("e8000200004885c0c9c3"))
        return _x64_body_stub(buf, go_text_off + 0x300, with_anchor)

    return _elf_container("x86-64", funcs, 1, 0, 0x80, writer)


def elf64_arm64_historical():
    """ELF64 arm64,历史代际(非 PIE,runtime.text 位于 .text 首字节)。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x040, "exa.google/cli/model.SelectorModel.canaryFn"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        _put(buf, go_text_off + 0x40, bytes.fromhex("f9400b90d65f03c0"))
        meta = _a64_body_region(buf, go_text_off + 0x100)
        meta["canary_off"] = go_text_off + 0x40
        return meta

    return _elf_container("arm64", funcs, 4, 0x1000, 0, writer)


# --------------------------------------------------------------------------
# Mach-O 容器
# --------------------------------------------------------------------------


def _macho_container(arch, funcs, body_writer, size=0x8000, pcln_off=0x3000, text_delta=0, text_size=0x2000):
    """构造 Thin Mach-O 64 镜像。

    ``text_delta`` 用于模拟 CRT / cgo stub 造成的 runtime.text 非零偏移。
    """
    buf = bytearray(size)
    text_off = 0x1000
    text_va = 0x100000000

    _init_macho_header(buf, arch, text_va, text_size, text_off)
    _write_gopclntab(buf, pcln_off, text_va + text_delta, funcs, funcs[-1][0] + 0x900, 4 if arch == "arm64" else 1)

    meta = body_writer(buf, text_off + text_delta)
    meta["text_off"] = text_off
    meta["text_va"] = text_va
    meta["go_text_off"] = text_off + text_delta
    return bytes(buf), meta


def macho_arm64_historical(text_delta=0):
    """Mach-O arm64,历史代际。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        return _a64_body_region(buf, go_text_off + 0x100)

    return _macho_container("arm64", funcs, writer, text_delta=text_delta)


def macho_arm64_extracted_check(duplicate_in_validate=False, text_delta=0):
    """Mach-O arm64,allowedTiers 早退 + ineligibleTiers 匹配体。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x400, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        meta = _a64_body_extracted_check(buf, go_text_off + 0x400, duplicate_in_validate, val_start)
        meta["val_start"] = val_start
        return meta

    return _macho_container("arm64", funcs, writer, text_delta=text_delta)


def macho_arm64_selected_gate(duplicate_gate=False, corrupt_allowed=False, text_delta=0):
    """Mach-O arm64,1.5.28+ selected-tier 门控分支。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _a64_body_selected_gate(buf, go_text_off + 0x100, duplicate_gate, corrupt_allowed)

    return _macho_container("arm64", funcs, writer, text_delta=text_delta)


def macho_arm64_stub(with_anchor=True, text_delta=0):
    """Mach-O arm64,入口短路兜底。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _a64_body_stub(buf, go_text_off + 0x100, with_anchor)

    return _macho_container("arm64", funcs, writer, text_delta=text_delta)


def macho_x64_historical(text_delta=0):
    """Mach-O x86-64,历史代际。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        return _x64_body_pie(buf, go_text_off + 0x100)

    return _macho_container("x86-64", funcs, writer, text_delta=text_delta)


def macho_x64_extracted_check(duplicate_in_validate=False, text_delta=0):
    """Mach-O x86-64,1.5.25+ 逻辑迁入 checkFreeTierEligibility。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x300, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        meta = _x64_body_extracted_check(buf, go_text_off + 0x300, duplicate_in_validate, val_start)
        meta["val_start"] = val_start
        return meta

    return _macho_container("x86-64", funcs, writer, text_delta=text_delta)


def macho_x64_selected_gate(duplicate_gate=False, text_delta=0):
    """Mach-O x86-64,1.5.28+ selected-tier 门控分支。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _x64_body_selected_gate(buf, go_text_off + 0x100, duplicate_gate)

    return _macho_container("x86-64", funcs, writer, text_delta=text_delta)


def macho_x64_stub(with_anchor=True, text_delta=0):
    """Mach-O x86-64,入口短路兜底。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _x64_body_stub(buf, go_text_off + 0x100, with_anchor)

    return _macho_container("x86-64", funcs, writer, text_delta=text_delta)


def macho_fat():
    """Fat / Universal Mach-O(arm64 + x86-64 双切片)。"""
    arm, arm_meta = macho_arm64_selected_gate()
    x64, x64_meta = macho_x64_historical()
    arm_offset = 8 + 20 * 2
    x64_offset = arm_offset + len(arm)
    header = struct.pack(">II", 0xCAFEBABE, 2)
    # fat_arch: cputype, cpusubtype, offset, size, align(共 20 字节)
    header += struct.pack(">iiIII", CPU_ARM64, 0, arm_offset, len(arm), 12)
    header += struct.pack(">iiIII", CPU_X86_64, 0, x64_offset, len(x64), 12)
    meta = {
        "arm64": arm_meta,
        "x86-64": x64_meta,
        "arm64_offset": arm_offset,
        "x86-64_offset": x64_offset,
    }
    return header + arm + x64, meta


# --------------------------------------------------------------------------
# PE32+ 容器
# --------------------------------------------------------------------------


def _pe_container(arch, funcs, body_writer, size=0x8000, checksum=0x1234, authenticode=False, text_delta=0):
    """构造 PE32+(64 位)镜像。"""
    buf = bytearray(size)
    pe_off = 0x80
    opt_off = pe_off + 24
    opt_size = 0xF0
    sect_off = opt_off + opt_size
    image_base = 0x140000000
    text_off, text_rva = 0x1000, 0x1000
    pcln_off, pcln_rva = 0x3000, 0x3000

    _put(buf, 0, b"MZ")
    struct.pack_into("<I", buf, 0x3C, pe_off)
    _put(buf, pe_off, b"PE\x00\x00")
    struct.pack_into("<H", buf, pe_off + 4, 0xAA64 if arch == "arm64" else 0x8664)
    struct.pack_into("<H", buf, pe_off + 6, 2)
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<Q", buf, opt_off + 24, image_base)
    struct.pack_into("<I", buf, opt_off + 64, checksum)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    if authenticode:
        struct.pack_into("<II", buf, opt_off + 112 + 4 * 8, 0x4000, 0x200)

    for i, (name, rva, sec_size, raw) in enumerate([
        (".text", text_rva, 0x2000, text_off),
        (".rdata", pcln_rva, 0x1000, pcln_off),
    ]):
        sh = sect_off + i * 40
        _put(buf, sh, name.encode("ascii").ljust(8, b"\x00"))
        struct.pack_into("<IIII", buf, sh + 8, sec_size, rva, sec_size, raw)
        struct.pack_into("<I", buf, sh + 36, 0x60000020)

    _write_gopclntab(buf, pcln_off, image_base + text_rva + text_delta, funcs, funcs[-1][0] + 0x900, 4 if arch == "arm64" else 1)

    meta = body_writer(buf, text_off + text_delta)
    meta["text_off"] = text_off
    meta["text_va"] = image_base + text_rva
    meta["go_text_off"] = text_off + text_delta
    meta["checksum_offset"] = opt_off + 64
    return bytes(buf), meta


def pe64_x64_historical(checksum=0x1234, authenticode=False):
    """PE32+ x86-64,历史代际。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        return _x64_body_pie(buf, go_text_off + 0x100)

    return _pe_container("x86-64", funcs, writer, checksum=checksum, authenticode=authenticode)


def pe64_x64_extracted_check():
    """PE32+ x86-64,1.5.25+ 逻辑迁入 checkFreeTierEligibility。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
        (0x300, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        val_start = go_text_off + 0x100
        meta = _x64_body_extracted_check(buf, go_text_off + 0x300, False, val_start)
        meta["val_start"] = val_start
        return meta

    return _pe_container("x86-64", funcs, writer)


def pe64_x64_selected_gate():
    """PE32+ x86-64,1.5.28+ selected-tier 门控分支。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _x64_body_selected_gate(buf, go_text_off + 0x100)

    return _pe_container("x86-64", funcs, writer)


def pe64_x64_stub():
    """PE32+ x86-64,入口短路兜底。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _x64_body_stub(buf, go_text_off + 0x100)

    return _pe_container("x86-64", funcs, writer)


def pe64_arm64_historical():
    """PE32+ arm64,历史代际。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_VALIDATE),
    ]

    def writer(buf, go_text_off):
        return _a64_body_region(buf, go_text_off + 0x100)

    return _pe_container("arm64", funcs, writer)


def pe64_arm64_selected_gate():
    """PE32+ arm64,1.5.28+ selected-tier 门控分支。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _a64_body_selected_gate(buf, go_text_off + 0x100)

    return _pe_container("arm64", funcs, writer)


def pe64_arm64_stub():
    """PE32+ arm64,入口短路兜底。"""
    funcs = [
        (0x000, "internal/abi.(*RegArgs).Dump"),
        (0x100, REGION_CHECK),
    ]

    def writer(buf, go_text_off):
        return _a64_body_stub(buf, go_text_off + 0x100)

    return _pe_container("arm64", funcs, writer)


def pe32_image(size=0x2000):
    """构造 32 位 PE32 镜像(必须被明确拒绝)。"""
    buf = bytearray(size)
    pe_off = 0x80
    opt_off = pe_off + 24
    _put(buf, 0, b"MZ")
    struct.pack_into("<I", buf, 0x3C, pe_off)
    _put(buf, pe_off, b"PE\x00\x00")
    struct.pack_into("<H", buf, pe_off + 4, 0x014C)
    struct.pack_into("<H", buf, pe_off + 6, 1)
    struct.pack_into("<H", buf, pe_off + 20, 0xE0)
    struct.pack_into("<H", buf, opt_off, 0x10B)
    struct.pack_into("<I", buf, opt_off + 64, 0)
    return bytes(buf)
