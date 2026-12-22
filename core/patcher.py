"""多格式二进制地区解锁引擎(ELF64 / Mach-O / Fat Mach-O / PE32+)。

设计约束(与仓库安全红线一致):

* **纯字节计算**:本模块零文件系统调用、零子进程、零平台耦合,可���任意操作系统上
  分析与修补三大平台的二进制镜像。
* **Fail-Closed**:任何歧义、锚点缺失、容器不支持的��况一律拒绝落盘,绝不"猜"。
* **不写死偏移**:所有分支位置由 Go `.gopclntab` 自适应定位,不依赖任何硬编码地址。

对外主 API:

* :func:`parse_containers` — 解析容器,返回统一结构的切片列表。
* :func:`analyze` — 只读分析,返回每个切片���解锁状态。
* :func:`apply_patch` — 在内存中写入补丁并二次校验(失败抛 :class:`PatchError`)。
"""

import struct

# Go pclntab 魔数(1.16+ 与 1.18+ 两代)
PCLNTAB_MAGICS = (0xFFFFFFF1, 0xFFFFFFF0)

# "free-tier" 字面量的稳定前缀(长度 9 的完整串在 Go 中被拆成常量片段)
FREE_TIE = b"free-tie"

# 两代地区校验函数名,新版把逻辑挪进了 checkFreeTierEligibility
REGION_FUNCS = (
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
)
ELIGIBILITY_FUNC = "authclient.checkFreeTierEligibility"

# 入口短路桩:return nil(x64: xor eax,eax; xor ebx,ebx; ret)
X64_ELIGIBILITY_STUB = bytes((0x31, 0xC0, 0x31, 0xDB, 0xC3))
# arm64: mov x0, xzr; mov x1, xzr; ret
A64_ELIGIBILITY_STUB = b"".join(struct.pack("<I", w) for w in (0xAA1F03E0, 0xAA1F03E1, 0xD65F03C0))


class PatchError(Exception):
    """补丁无法安全执行时抛出,调用方必须据此拒绝落盘。"""


def get_eligibility_stub_bytes(arch):
    """按架构返回入口短路桩字节。"""
    return A64_ELIGIBILITY_STUB if arch == "arm64" else X64_ELIGIBILITY_STUB


def sxt(val, bits):
    """按有符号位宽解释无符号整数。"""
    mask = 1 << (bits - 1)
    return (val & (mask - 1)) - (val & mask)


def read_cstr(data, off, limit=2048):
    """从 off 处读取 NUL 结尾的 C 字符串。"""
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def is_check_free_tier_fn(fn_name):
    """判断函数名是否为 checkFreeTierEligibility(兼容带包前缀的形式)。"""
    s = str(fn_name or "")
    return (
        s == ELIGIBILITY_FUNC
        or s.endswith("/" + ELIGIBILITY_FUNC)
        or s.endswith("." + ELIGIBILITY_FUNC)
    )


# --------------------------------------------------------------------------
# 容器解析:统一输出切片描述
# --------------------------------------------------------------------------


def is_supported_executable_header(head):
    """快速魔数判定：支持 64 位小端 ELF64、Mach-O 64、Fat Mach-O 与 PE(MZ)。"""
    if len(head) < 6:
        return False
    if head[:4] == b"\x7fELF" and head[4] == 2 and head[5] == 1:
        return True
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return True
    if head[:2] == b"MZ":
        return True
    return False


def parse_containers(data):
    """解析二进制镜像,返回受支持切片的列表。

    Thin 二进制返回 1 个切片;Fat / Universal Mach-O 返回全部受支持的 64 位切片。
    每个切片内的偏移量都相对切片起点,便于逐切片独立分析与写入。
    """
    if len(data) < 64:
        raise PatchError("文件太小,不是有效的可执行文件")
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return [_macho_thin_container(data)]
    if data[:4] == b"\xca\xfe\xba\xbe" or data[:4] == b"\xca\xfe\xba\xbf":
        return _macho_fat_containers(data)
    if data[:4] == b"\x7fELF":
        return [_elf64_container(data)]
    if data[:2] == b"MZ":
        return [_pe_container(data)]
    raise PatchError("无法识别的容器格式(仅支持 Mach-O / ELF64 / PE32+)")


def _elf64_container(data):
    """解析 ELF64(小端)容器,返回切片描述。"""
    if data[4] != 2 or data[5] != 1:
        raise PatchError("仅支持 64 位小端 ELF")
    machine = struct.unpack_from("<H", data, 18)[0]
    arch = {0xB7: "arm64", 0x3E: "x86-64"}.get(machine)
    if arch is None:
        raise PatchError(f"不支持的 ELF machine {machine:#x}")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or shentsize < 64 or shnum == 0 or shstrndx >= shnum:
        raise PatchError("ELF 缺少有效的节表")
    shstr_entry = shoff + shstrndx * shentsize
    if shstr_entry + 64 > len(data):
        raise PatchError("ELF shstrtab 条目越界")
    strtab_off = struct.unpack_from("<Q", data, shstr_entry + 24)[0]

    sections, by_name = [], {}
    for i in range(shnum):
        sh = shoff + i * shentsize
        if sh + 64 > len(data):
            break
        nameoff, _st, _sf, addr, offset, size = struct.unpack_from("<IIQQQQ", data, sh)
        name = read_cstr(data, strtab_off + nameoff, 256)
        sec = (name, addr, offset, size)
        sections.append(sec)
        if name and name not in by_name:
            by_name[name] = sec
    if ".text" not in by_name or by_name[".text"][3] <= 0:
        raise PatchError("未找到 .text 节")
    _, text_va, text_off, text_size = by_name[".text"]
    return {
        "format": "ELF64",
        "arch": arch,
        "slice_offset": 0,
        "slice_size": len(data),
        "text_va": text_va,
        "text_off": text_off,
        "text_size": text_size,
        "rela_dyn": by_name.get(".rela.dyn"),
        "sections": sections,
        "pe_meta": None,
    }


def _macho_thin_container(data):
    """解析 Thin Mach-O 64 容器。"""
    cputype = struct.unpack_from("<I", data, 4)[0]
    arch = {0x0100000C: "arm64", 0x01000007: "x86-64"}.get(cputype)
    if arch is None:
        raise PatchError(f"不支持的 Mach-O cputype {cputype:#x}")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, size = struct.unpack_from("<II", data, off)
        if size < 8 or off + size > len(data):
            break
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            sect = off + 72
            for _ in range(nsects):
                if sect + 80 > off + size:
                    break
                if data[sect:sect + 16].rstrip(b"\x00") == b"__text":
                    addr, sz, offset = struct.unpack_from("<QQI", data, sect + 32)
                    if sz == 0:
                        raise PatchError("__text 节为空")
                    return {
                        "format": "Mach-O",
                        "arch": arch,
                        "slice_offset": 0,
                        "slice_size": len(data),
                        "text_va": addr,
                        "text_off": offset,
                        "text_size": sz,
                        "rela_dyn": None,
                        "sections": [],
                        "pe_meta": None,
                    }
                sect += 80
        off += size
    raise PatchError("未找到 __text 节")


def _macho_fat_containers(data):
    """解析 Fat / Universal Mach-O,返回全部受支持的 64 位切片。"""
    magic = struct.unpack_from(">I", data, 0)[0]
    is64 = magic == 0xCAFEBABF
    nfat = struct.unpack_from(">I", data, 4)[0]
    if nfat <= 0 or nfat > 64:
        raise PatchError("Fat Mach-O 的架构数量异常")
    entry_size = 32 if is64 else 20
    slices = []
    for i in range(nfat):
        base = 8 + i * entry_size
        if base + entry_size > len(data):
            break
        if is64:
            cputype = struct.unpack_from(">I", data, base)[0]
            offset, size = struct.unpack_from(">QQ", data, base + 8)
        else:
            cputype = struct.unpack_from(">I", data, base)[0]
            offset, size = struct.unpack_from(">II", data, base + 8)
        arch = {0x0100000C: "arm64", 0x01000007: "x86-64"}.get(cputype)
        if arch is None:
            continue
        if offset + size > len(data) or size < 64:
            raise PatchError("Fat Mach-O 切片越界")
        slc = _macho_thin_container(data[offset:offset + size])
        slc["slice_offset"] = offset
        slc["slice_size"] = size
        slices.append(slc)
    if not slices:
        raise PatchError("Fat Mach-O 中没有受支持的 64 位架构切片")
    return slices


def _pe_container(data):
    """解析 PE32+(64 位)容器。"""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe <= 0 or pe + 24 > len(data):
        raise PatchError("非法的 PE 头偏移")
    if data[pe:pe + 4] != b"PE\x00\x00":
        raise PatchError("PE 签名无效")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    arch = {0xAA64: "arm64", 0x8664: "x86-64"}.get(machine)
    if arch is None:
        raise PatchError(f"不支持的 PE machine {machine:#x}")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if opt + opt_size > len(data):
        raise PatchError("PE 可选头越界")
    if opt_size < 112:
        raise PatchError("PE 可选头不完整")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise PatchError(f"仅支持 PE32+(64 位),当前可选头魔数 {magic:#x}")
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    checksum_offset = opt + 64
    orig_checksum = struct.unpack_from("<I", data, checksum_offset)[0]

    # DataDirectory[4] = Certificate Table(Authenticode 签名)
    num_dirs = struct.unpack_from("<I", data, opt + 108)[0]
    has_authenticode = False
    if num_dirs > 4:
        dir_off = opt + 112 + 4 * 8
        if dir_off + 8 <= opt + opt_size:
            has_authenticode = struct.unpack_from("<I", data, dir_off + 4)[0] != 0

    sections = []
    sect = opt + opt_size
    text = None
    for _ in range(nsec):
        if sect + 40 > len(data):
            break
        name = data[sect:sect + 8].rstrip(b"\x00").decode("utf-8", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, sect + 8)
        sec = (name, image_base + vaddr, rawptr, min(vsize, rawsize))
        sections.append(sec)
        if name == ".text" and text is None:
            text = sec
        sect += 40
    if text is None:
        raise PatchError("未找到 .text 节")
    _, text_va, text_off, text_size = text
    if text_size == 0:
        raise PatchError(".text 节为空")
    return {
        "format": "PE64",
        "arch": arch,
        "slice_offset": 0,
        "slice_size": len(data),
        "text_va": text_va,
        "text_off": text_off,
        "text_size": text_size,
        "rela_dyn": None,
        "sections": sections,
        "pe_meta": {
            "checksum_offset": checksum_offset,
            "orig_checksum": orig_checksum,
            "has_authenticode": has_authenticode,
        },
    }


# --------------------------------------------------------------------------
# Go 符号定位
# --------------------------------------------------------------------------


def file_off_to_va(container, file_off):
    """把文件偏移换算为虚拟地址(仅 ELF 有意义,其余按 .text 基址线性推算)。"""
    if container["format"] == "ELF64":
        for _nm, sa, so, ss in container["sections"]:
            if ss > 0 and sa > 0 and so <= file_off < so + ss:
                return sa + (file_off - so)
        return file_off
    return container["text_va"] - container["text_off"] + file_off


def resolve_go_text_base(data, container, pcln_off, text_start):
    """解析 Go `runtime.text` 在文件中的真实基址。

    统一处理三种容器,避免 CRT / cgo stub 造成的 `runtime.text` 非零偏移隐患:

    1. `text_start` 落在 .text / __text 区间内时,直接按偏移精确换算;
    2. 仅当 ELF64 PIE 的 `text_start == 0` 时,走 `.rela.dyn` 反推 firstmoduledata;
    3. 其余情况安全回退到节首。
    """
    tva, toff, tsz = container["text_va"], container["text_off"], container["text_size"]
    if tva <= text_start < tva + tsz:
        return text_start, toff + (text_start - tva), "pclntab_header"

    rela_sec = container.get("rela_dyn")
    if container["format"] == "ELF64" and rela_sec and rela_sec[3] >= 24:
        pcln_va = file_off_to_va(container, pcln_off)
        _, _, roff, rsz = rela_sec
        rend = min(len(data), roff + rsz)
        needle = struct.pack("<Q", pcln_va)
        pos = roff
        while pos < rend:
            hit = data.find(needle, pos, rend)
            if hit < 0:
                break
            pos = hit + 8
            if (hit - roff) % 24 != 16:
                continue
            mva = struct.unpack_from("<Q", data, hit - 16)[0]
            cands = {}

            def scan_range(s_off, e_off):
                for q in range(s_off, e_off - 23, 24):
                    ro, _, ra = struct.unpack_from("<QQq", data, q)
                    if mva <= ro < mva + 0x160 and tva <= ra < tva + tsz:
                        cands[ra] = cands.get(ra, 0) + 1

            scan_range(max(roff, hit - 16 - 24 * 64), min(rend, hit - 16 + 24 * 128))
            if not cands:
                scan_range(roff, rend)
            if cands:
                best_va = sorted(cands.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
                return best_va, toff + (best_va - tva), "rela_firstmoduledata"

    return tva, toff, "text_section_start"


def find_go_region_funcs(data, container, targets=REGION_FUNCS, err_cls=PatchError):
    """在 `.gopclntab` 中定位目标函数,返回 (函数表, go_text_va, go_text_off, 来源, 符号总数)。"""
    minlc = 4 if container["arch"] == "arm64" else 1
    for magic in PCLNTAB_MAGICS:
        pat = struct.pack("<I", magic) + bytes([0, 0, minlc, 8])
        pos = 0
        while True:
            base = data.find(pat, pos)
            if base < 0:
                break
            pos = base + 4
            if base + 72 > len(data):
                continue
            nfunc = struct.unpack_from("<Q", data, base + 8)[0]
            text_start = struct.unpack_from("<Q", data, base + 24)[0]
            fn_off = struct.unpack_from("<Q", data, base + 32)[0]
            pcln_off = struct.unpack_from("<Q", data, base + 64)[0]
            if not (1 <= nfunc < 5_000_000):
                continue
            ft, fnm = base + pcln_off, base + fn_off
            if pcln_off <= 0 or fn_off <= 0 or ft + (nfunc + 1) * 8 > len(data) or fnm >= len(data):
                continue
            go_tva, go_toff, source = resolve_go_text_base(data, container, base, text_start)
            found = _collect_functions(data, ft, fnm, nfunc, go_toff, go_tva, targets)
            if found:
                return found, go_tva, go_toff, source, nfunc
    raise err_cls("未找到 Go .gopclntab 或目标符号")


def _collect_functions(data, ft, fnm, nfunc, go_toff, go_tva, targets):
    """扫描函数表,收集命中 targets 后缀的符号。"""
    found = {}
    for k in range(nfunc):
        eo, fo = struct.unpack_from("<II", data, ft + k * 8)
        frec = ft + fo
        if frec + 8 > len(data):
            continue
        no = struct.unpack_from("<i", data, frec + 4)[0]
        if no < 0 or fnm + no >= len(data):
            continue
        nm = read_cstr(data, fnm + no, 512)
        for suf in targets:
            if suf not in found and (nm == suf or nm.endswith("/" + suf) or nm.endswith("." + suf)):
                neo = struct.unpack_from("<I", data, ft + (k + 1) * 8)[0]
                found[suf] = {
                    "name": nm,
                    "entry_off": eo,
                    "next_entry_off": neo,
                    "size": max(0, neo - eo),
                    "fn_start": go_toff + eo,
                    "fn_end": go_toff + neo,
                    "fn_va": go_tva + eo,
                }
        if len(found) == len(targets):
            break
    return found


# --------------------------------------------------------------------------
# x86-64 分支分析
# --------------------------------------------------------------------------


def _skip_x64_nops(b, off, lim, allow_single_90=False):
    """跳过对齐 NOP 序列。"""
    pos = off
    while pos < lim:
        p, has66 = pos, False
        while p < lim and b[p] == 0x66:
            has66 = True
            p += 1
        if p < lim and b[p] == 0x90 and (has66 or allow_single_90):
            pos = p + 1
            continue
        if p + 2 < lim and b[p] == 0x0F and b[p + 1] == 0x1F:
            modrm = b[p + 2]
            mod, rm = (modrm >> 6) & 3, modrm & 7
            ln = 3 + (1 if mod != 3 and rm == 4 else 0) + (1 if mod == 1 else (4 if mod == 2 else 0))
            if p + ln <= lim:
                pos = p + ln
                continue
        break
    return pos


def _decode_x64_cond_or_jmp(b, off, fn_e, jcc_op):
    """解码条件跳转 / 无条件跳转,返回 (长度, 状态, 目标, 补丁字节)。"""
    if off + 2 > fn_e:
        return None
    b0, b1, short_op = b[off], b[off + 1], jcc_op - 0x10
    if b0 == 0x0F and b1 == jcc_op and off + 6 <= fn_e:
        r32 = struct.unpack_from("<i", b, off + 2)[0]
        return 6, "unpatched", off + 6 + r32, b"\x90\xe9" + bytes(b[off + 2:off + 6])
    if b0 == 0x90 and b1 == 0xE9 and off + 6 <= fn_e:
        r32 = struct.unpack_from("<i", b, off + 2)[0]
        return 6, "patched", off + 6 + r32, bytes(b[off:off + 6])
    if b0 == 0xE9 and off + 6 <= fn_e and b[off + 5] == 0x90:
        r32 = struct.unpack_from("<i", b, off + 1)[0]
        return 6, "patched", off + 5 + r32, bytes(b[off:off + 6])
    if b0 == short_op:
        r8 = struct.unpack_from("<b", b, off + 1)[0]
        return 2, "unpatched", off + 2 + r8, bytes([0xEB, b[off + 1]])
    if b0 == 0xEB:
        r8 = struct.unpack_from("<b", b, off + 1)[0]
        return 2, "patched", off + 2 + r8, bytes(b[off:off + 2])
    return None


def _is_x64_early_ret_nil(b, pos, fn_e):
    """判断 pos 处是否为"清零返回寄存器后立即 ret"的 nil 返回。"""
    if pos is None or pos < 0 or pos >= fn_e:
        return False
    lim, i, has_zero = min(fn_e, pos + 0x20), pos, False
    while i < lim:
        b0 = b[i]
        if b0 == 0xC3:
            return has_zero
        if b0 in (0xC9, 0x5D, 0x90):
            i += 1
        elif b0 == 0x66 and i + 1 < lim and b[i + 1] == 0x90:
            i += 2
        elif b0 in (0x31, 0x33) and i + 1 < lim and b[i + 1] == 0xC0:
            has_zero = True
            i += 2
        elif b0 == 0xB8 and i + 5 <= lim and b[i + 1:i + 5] == b"\x00\x00\x00\x00":
            has_zero = True
            i += 5
        elif b0 == 0x48 and i + 4 <= lim and b[i + 1] == 0x83 and b[i + 2] == 0xC4:
            i += 4
        elif b0 == 0x48 and i + 7 <= lim and b[i + 1] == 0x81 and b[i + 2] == 0xC4:
            i += 7
        elif b0 == 0x48 and i + 5 <= lim and b[i + 1:i + 4] == b"\x8b\x6c\x24":
            i += 5
        elif b0 == 0x48 and i + 8 <= lim and b[i + 1:i + 4] == b"\x8b\xac\x24":
            i += 8
        else:
            return False
    return False


def _find_x64_loop_exits(b, ltop, p, min_dest, fn_e):
    """收集循环体内跳向循环之后的出口地址。"""
    exits = []
    for r in range(ltop, min(p, ltop + 0x48) - 2):
        d = None
        if b[r] == 0x0F and 0x80 <= b[r + 1] <= 0x8F and r + 6 <= fn_e:
            d = r + 6 + struct.unpack_from("<i", b, r + 2)[0]
        elif 0x70 <= b[r] <= 0x7F:
            d = r + 2 + struct.unpack_from("<b", b, r + 1)[0]
        if d is not None and min_dest <= d < fn_e:
            exits.append(d)
    return exits


def _match_x64_cmp_r(b, q):
    """识别 `cmpb $'r', 8(reg)` 形式的字面量比较,返回后续指令偏移。"""
    if b[q] == 0x80 and (b[q + 1] & 0xF8) == 0x78 and b[q + 2] == 0x08 and b[q + 3] == 0x72:
        return q + 4
    if b[q] == 0x80 and b[q + 1] == 0x7C and b[q + 3] == 0x08 and b[q + 4] == 0x72:
        return q + 5
    return -1


def analyze_region_x64(b, fn_s, fn_e, fn_name=""):
    """在 x86-64 函数体内定位 free-tier 限制分支。"""
    cands, fwd_loops, seen_j = [], [], set()
    for p in range(fn_s, fn_e - 24):
        if b[p] in (0x48, 0x49) and b[p + 1] == 0x83 and (b[p + 2] & 0xF8) == 0xF8 and b[p + 3] == 0x09:
            clen = 4
        elif b[p] == 0x83 and (b[p + 1] & 0xF8) == 0xF8 and b[p + 2] == 0x09 and not (p > fn_s and b[p - 1] in (0x48, 0x49)):
            clen = 3
        else:
            continue
        jo = p + clen
        if jo in seen_j:
            continue
        br = _decode_x64_cond_or_jmp(b, jo, fn_e, 0x85)
        if br is None:
            continue
        jlen, st, tgt, pbytes = br
        fi = b.find(FREE_TIE, jo + jlen, min(fn_e, jo + jlen + 24))
        if fi < 0:
            continue

        # 1.5.28+ 前向跳过式 "free-tier" 检查(只在 checkFreeTierEligibility 内生效)
        if st == "unpatched" and jo + jlen < tgt <= min(fn_e - 2, p + 0x60) and is_check_free_tier_fn(fn_name):
            F, lback, lafter = tgt, None, None
            for q in range(fi + 8, min(fn_e - 6, F)):
                nq = _match_x64_cmp_r(b, q)
                if nq < 0 or nq + 2 > fn_e:
                    continue
                nq = _skip_x64_nops(b, nq, min(fn_e, F), True)
                if nq + 2 > fn_e:
                    continue
                je_t = (nq + 6 + struct.unpack_from("<i", b, nq + 2)[0]) if (b[nq] == 0x0F and b[nq + 1] == 0x84 and nq + 6 <= fn_e) else (nq + 2 + struct.unpack_from("<b", b, nq + 1)[0] if b[nq] == 0x74 else None)
                jne_f = (nq + 6 + struct.unpack_from("<i", b, nq + 2)[0]) if (b[nq] == 0x0F and b[nq + 1] == 0x85 and nq + 6 <= fn_e) else (nq + 2 + struct.unpack_from("<b", b, nq + 1)[0] if b[nq] == 0x75 else None)
                for r in range(F, min(fn_e - 2, F + 0x18) + 1):
                    bt, ba = None, None
                    if b[r] == 0xE9 and r + 5 <= fn_e:
                        bt, ba = r + 5 + struct.unpack_from("<i", b, r + 1)[0], r + 5
                    elif b[r] == 0xEB and r + 2 <= fn_e:
                        bt, ba = r + 2 + struct.unpack_from("<b", b, r + 1)[0], r + 2
                    if bt is not None and ((je_t is not None and fn_s <= je_t < p and bt == je_t) or (jne_f == F and fn_s <= bt < p)):
                        lback, lafter = bt, ba
                        break
                if lback is not None:
                    break
            if lback is not None:
                exits = _find_x64_loop_exits(b, lback, p, lafter, fn_e)
                if exits:
                    seen_j.add(jo)
                    fwd_loops.append(min(exits))
            continue

        tail_end, ltop = None, None
        for q in range(fi + 8, min(fn_e - 6, fi + 0x30)):
            nq = _match_x64_cmp_r(b, q)
            if nq < 0 or nq + 2 > fn_e:
                continue
            tt, te = (nq + 6 + struct.unpack_from("<i", b, nq + 2)[0], nq + 6) if (b[nq] == 0x0F and b[nq + 1] == 0x85 and nq + 6 <= fn_e) else ((nq + 2 + struct.unpack_from("<b", b, nq + 1)[0], nq + 2) if b[nq] == 0x75 else (None, None))
            if tt is not None and fn_s <= tt < p:
                ltop, tail_end = tt, te
                break
        if tail_end is None:
            continue
        exits = _find_x64_loop_exits(b, ltop, p, tail_end, fn_e)
        if not exits:
            continue
        imm_brk = (tail_end + 2 + struct.unpack_from("<b", b, tail_end + 1)[0]) if (tail_end + 2 <= fn_e and b[tail_end] == 0xEB) else ((tail_end + 5 + struct.unpack_from("<i", b, tail_end + 1)[0]) if (tail_end + 5 <= fn_e and b[tail_end] == 0xE9) else None)
        is_brk = imm_brk is not None and imm_brk in exits
        is_ret = (not is_brk) and _is_x64_early_ret_nil(b, imm_brk if imm_brk is not None else tail_end, fn_e)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and tgt == ltop and any(d > tail_end + 0x10 for d in exits)
        seen_j.add(jo)
        cands.append((p, jo, st, tgt, pbytes, has_body, is_alw))

    inel = [c for c in cands if c[5]]
    alw = [c for c in cands if c[6] and not c[5]]

    if not inel and fwd_loops and is_check_free_tier_fn(fn_name):
        if len(fwd_loops) > 1:
            return {"ok": False, "status": "ambiguous", "allowed_tiers": len(alw), "error": f"命中 {len(fwd_loops)} 处 x86-64 前向 free-tier 候选循环"}
        loop_end, gates, seen_g = fwd_loops[0], [], set()
        for q in range(loop_end, min(fn_e - 5, loop_end + 0x120)):
            if b[q] not in (0x48, 0x4D) or b[q + 1] != 0x85:
                continue
            m = b[q + 2]
            if (m & 0xC0) != 0xC0 or ((m >> 3) & 7) != (m & 7):
                continue
            jo = q + 3
            br = _decode_x64_cond_or_jmp(b, jo, fn_e, 0x84)
            if br is None:
                jo = _skip_x64_nops(b, jo, min(fn_e, jo + 16), False)
                br = _decode_x64_cond_or_jmp(b, jo, fn_e, 0x84)
            if br is None or jo in seen_g:
                continue
            jlen, st, tgt, pbytes = br
            if jo + jlen + 0x10 < tgt < fn_e and _is_x64_early_ret_nil(b, tgt, fn_e):
                seen_g.add(jo)
                gates.append((q, jo, st, tgt, pbytes))
        if len(gates) > 1:
            return {"ok": False, "status": "ambiguous", "allowed_tiers": len(alw), "error": f"命中 {len(gates)} 处 x86-64 selected-tier 门控候选分支"}
        if len(gates) == 1:
            if any(c[2] != "unpatched" for c in alw):
                return {"ok": False, "status": "corrupted_allowed_tiers", "error": "检测到 allowedTiers 循环被意外修改"}
            cmp_o, off, st, tgt, pbytes = gates[0]
            return {
                "ok": True, "status": st, "arch": "x86-64", "cmp_offset": cmp_o,
                "branch_offset": off, "target_offset": tgt,
                "current_bytes": bytes(b[off:off + len(pbytes)]), "patched_bytes": pbytes,
                "allowed_tiers": len(alw),
            }

    if len(inel) != 1:
        return {"ok": False, "status": "pattern_missing" if not inel else "ambiguous", "allowed_tiers": len(alw), "error": "未找到唯一的 x86-64 free-tier 限制分支" if not inel else f"命中 {len(inel)} 处 x86-64 候选分支"}
    if any(c[2] != "unpatched" for c in alw):
        return {"ok": False, "status": "corrupted_allowed_tiers", "error": "检测到 allowedTiers 循环被意外修改"}
    cmp_o, off, st, tgt, pbytes = inel[0][:5]
    return {
        "ok": True, "status": st, "arch": "x86-64", "cmp_offset": cmp_o,
        "branch_offset": off, "target_offset": tgt,
        "current_bytes": bytes(b[off:off + len(pbytes)]), "patched_bytes": pbytes,
        "allowed_tiers": len(alw),
    }


# --------------------------------------------------------------------------
# ARM64 分支分析
# --------------------------------------------------------------------------


def analyze_region_a64(b, fn_s, fn_e, fn_name=""):
    """在 ARM64 函数体内定位 free-tier 限制分支。"""
    def dec_cb(w, o, cond=None):
        if (w & 0xFF000010) != 0x54000000 or (cond is not None and (w & 0xF) != cond):
            return None
        return o + sxt((w >> 5) & 0x7FFFF, 19) * 4

    def dec_cbz(w, o):
        return o + sxt((w >> 5) & 0x7FFFF, 19) * 4 if (w & 0xFF000000) == 0xB4000000 else None

    def dec_b(w, o):
        return o + sxt(w & 0x03FFFFFF, 26) * 4 if (w & 0xFC000000) == 0x14000000 else None

    def is_ret_nil(start_off, follow_branch=True):
        if start_off < 0 or start_off + 4 > fn_e:
            return False
        pos = start_off
        if follow_branch:
            jt = dec_b(struct.unpack_from("<I", b, pos)[0], pos)
            if jt is not None and 0 <= jt and jt + 4 <= fn_e:
                pos = jt
        has_zero = False
        for off in range(pos, min(fn_e, pos + 0x20) - 3, 4):
            w = struct.unpack_from("<I", b, off)[0]
            if (w & 0x7C000000) == 0x14000000 or (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) in (0x34000000, 0x36000000) or (w & 0xFFFFFC1F) in (0xD61F0000, 0xD63F0000):
                return False
            if w in (0xAA1F03E0, 0x2A1F03E0, 0xD2800000, 0x52800000):
                has_zero = True
            if w == 0xD65F03C0:
                return has_zero
        return False

    def find_exits(ltop, p, min_dest, span):
        exits = []
        for r in range(ltop, min(p, ltop + span), 4):
            d = dec_cb(struct.unpack_from("<I", b, r)[0], r)
            if d is not None and min_dest <= d < fn_e:
                exits.append(d)
        return exits

    def build_hit(cmp_o, off, st, tgt, alw_n):
        off26 = (tgt - off) // 4
        if not (-(1 << 25) <= off26 < (1 << 25)):
            return {"ok": False, "status": "out_of_range", "error": "地区解锁跳转分支距离超出 ARM64 b 指令范围"}
        pbytes = struct.pack("<I", (0x14000000 | (off26 & 0x03FFFFFF)) & 0xFFFFFFFF)
        return {
            "ok": True, "status": st, "arch": "arm64", "cmp_offset": cmp_o,
            "branch_offset": off, "target_offset": tgt,
            "current_bytes": bytes(b[off:off + 4]), "patched_bytes": pbytes,
            "allowed_tiers": alw_n,
        }

    cands, fwd_loops = [], []
    for p in range(fn_s, fn_e - 20, 4):
        w0, w1 = struct.unpack_from("<II", b, p)
        if (w0 & 0x7FFFFC1F) != 0x7100241F:
            continue
        tgt = dec_cb(w1, p + 4, 1)
        st = "unpatched" if tgt is not None else None
        if tgt is None:
            tgt = dec_b(w1, p + 4)
            if tgt is not None:
                st = "patched"
        if tgt is None:
            continue

        if st == "unpatched" and p + 8 < tgt <= min(fn_e - 4, p + 0x60) and is_check_free_tier_fn(fn_name):
            F, inter, lback, lafter = tgt, 0, None, None
            for q in range(p + 8, min(fn_e - 8, F - 8) + 1, 4):
                wq0, wq1 = struct.unpack_from("<II", b, q)
                if (wq0 & 0x7FFFFC1F) == 0x7101C81F:
                    beqt, bnef = dec_cb(wq1, q + 4, 0), dec_cb(wq1, q + 4, 1)
                    for r in range(F, min(fn_e - 4, F + 0x14) + 1, 4):
                        bt = dec_b(struct.unpack_from("<I", b, r)[0], r)
                        if bt is not None and ((beqt is not None and fn_s <= beqt < p and bt == beqt) or (bnef == F and fn_s <= bt < p)):
                            lback, lafter = bt, r + 4
                            break
                    if lback is not None:
                        break
                if dec_cb(wq0, q, 1) == F:
                    inter += 1
            if lback is not None and inter >= 1:
                exits = find_exits(lback, p, lafter, 0x40)
                if exits:
                    fwd_loops.append(min(exits))
            continue

        if not (fn_s <= tgt < p):
            continue
        te, inter = None, 0
        for q in range(p + 8, min(fn_e - 8, p + 0x48) + 1, 4):
            wq0, wq1 = struct.unpack_from("<II", b, q)
            if (wq0 & 0x7FFFFC1F) == 0x7101C81F and dec_cb(wq1, q + 4, 1) == tgt:
                te = q + 8
                break
            if dec_cb(wq0, q, 1) == tgt:
                inter += 1
        if te is None or inter < 1:
            continue
        exits = find_exits(tgt, p, te, 0x30)
        if not exits:
            continue
        is_brk = all(d == te for d in exits)
        is_ret = (not is_brk) and is_ret_nil(te)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and any(d > te for d in exits)
        cands.append((p, p + 4, st, tgt, has_body, is_alw))

    inel = [c for c in cands if c[4]]
    alw = [c for c in cands if c[5] and not c[4]]

    if not inel and fwd_loops and is_check_free_tier_fn(fn_name):
        if len(fwd_loops) > 1:
            return {"ok": False, "status": "ambiguous", "allowed_tiers": len(alw), "error": f"命中 {len(fwd_loops)} 处 arm64 前向 free-tier 候选循环"}
        loop_end, gates = fwd_loops[0], []
        for g in range(loop_end, min(fn_e - 4, loop_end + 0x100) + 1, 4):
            wg = struct.unpack_from("<I", b, g)[0]
            E = dec_cbz(wg, g)
            st = "unpatched" if E is not None else None
            if E is None:
                E = dec_b(wg, g)
                if E is not None:
                    st = "patched"
            if E is not None and g + 0x10 < E < fn_e and is_ret_nil(E, follow_branch=False):
                gates.append((g, st, E))
        if len(gates) > 1:
            return {"ok": False, "status": "ambiguous", "allowed_tiers": len(alw), "error": f"命中 {len(gates)} 处 arm64 selected-tier 门控候选分支"}
        if len(gates) == 1:
            if any(c[2] != "unpatched" for c in alw):
                return {"ok": False, "status": "corrupted_allowed_tiers", "error": "检测到 allowedTiers 循环被意外修改"}
            off, st, E = gates[0]
            return build_hit(off, off, st, E, len(alw))

    if len(inel) != 1:
        return {"ok": False, "status": "pattern_missing" if not inel else "ambiguous", "allowed_tiers": len(alw), "error": "未找到唯一的 arm64 free-tier 限制分支" if not inel else f"命中 {len(inel)} 处 arm64 候选分支"}
    if any(c[2] != "unpatched" for c in alw):
        return {"ok": False, "status": "corrupted_allowed_tiers", "error": "检测到 allowedTiers 循环被意外修改"}
    cmp_o, off, st, tgt = inel[0][:4]
    return build_hit(cmp_o, off, st, tgt, len(alw))


# --------------------------------------------------------------------------
# 候选选择与入口短路兜底
# --------------------------------------------------------------------------


def has_eligibility_free_tie_anchor(b, fn_s, fn_e, arch):
    """检查函数体内是否存在 "free-tier" 字面量锚点。"""
    if fn_s < 0 or fn_e > len(b):
        return False
    if arch == "arm64":
        return any((struct.unpack_from("<I", b, p)[0] & 0x7FFFFFE0) == 0x528E4CC0 for p in range(fn_s, fn_e - 3, 4))
    return b.find(FREE_TIE, fn_s, fn_e) >= 0


def analyze_eligibility_stub(b, fn_s, fn_e, arch, fn_name=ELIGIBILITY_FUNC):
    """入口短路兜底:在函数入口写入 `return nil`。"""
    stub = get_eligibility_stub_bytes(arch)
    fn_e = min(len(b), fn_e)
    if fn_s < 0 or fn_e - fn_s < len(stub):
        return {
            "ok": False, "status": "function_too_small", "arch": arch,
            "error": f"{fn_name} 函数体过短,无法安全写入入口短路补丁",
        }
    if not has_eligibility_free_tie_anchor(b, fn_s, fn_e, arch):
        return {
            "ok": False, "status": "pattern_missing", "arch": arch,
            "error": f"{fn_name} 中找不到 free-tier 字面量锚点,拒绝写入入口短路补丁",
        }
    cur = bytes(b[fn_s:fn_s + len(stub)])
    return {
        "ok": True, "strategy": "eligibility-stub", "arch": arch,
        "status": "patched" if cur == stub else "unpatched",
        "cmp_offset": None, "branch_offset": fn_s, "target_offset": None,
        "current_bytes": cur, "patched_bytes": stub, "allowed_tiers": 0,
    }


def select_region_candidate(evaluated):
    """从多个候选函数中选出唯一命中项;命中多个即判定为歧义。"""
    hard = next((item for item in evaluated if not item[2].get("ok")
                 and item[2].get("status") not in ("pattern_missing", "function_too_small")), None)
    if hard is not None:
        return hard
    ok_hits = [item for item in evaluated if item[2].get("ok")]
    if len(ok_hits) == 1:
        return ok_hits[0]
    if len(ok_hits) > 1:
        names = ", ".join(item[1]["name"] for item in ok_hits)
        return ok_hits[0][0], ok_hits[0][1], {
            "ok": False,
            "status": "ambiguous",
            "error": f"在多个候选函数 ({names}) 中同时命中 free-tier 限制分支,为安全起见停止处理",
        }
    return evaluated[0]


def evaluate_region_candidates(b, container, present):
    """在候选函数间评估,必要时回退到入口短路兜底。"""
    arch = container["arch"]
    text_off = max(0, container["text_off"])
    evaluated = []
    for sym, fn in present:
        fn_s, fn_e = max(text_off, fn["fn_start"]), min(len(b), fn["fn_end"])
        if fn_e <= fn_s + 24:
            reg = {"ok": False, "status": "function_too_small", "error": "函数体过短,无法安全匹配"}
        else:
            reg = analyze_region_a64(b, fn_s, fn_e, sym) if arch == "arm64" else analyze_region_x64(b, fn_s, fn_e, sym)
        evaluated.append((sym, fn, reg))
    sym, fn, reg = select_region_candidate(evaluated)
    if not reg.get("ok") and reg.get("status") in ("pattern_missing", "function_too_small"):
        chk = next(((s, f) for s, f in present if is_check_free_tier_fn(s)), None)
        if chk is not None:
            csym, cfn = chk
            cfn_s, cfn_e = max(text_off, cfn["fn_start"]), min(len(b), cfn["fn_end"])
            stub_reg = analyze_eligibility_stub(b, cfn_s, cfn_e, arch, cfn["name"])
            if stub_reg.get("ok"):
                return csym, cfn, stub_reg
    return sym, fn, reg


def verify_region_patch(b, arch, sym, fn, reg, text_off=0):
    """写入后重新分析,用于内存二次验证。"""
    fn_s, fn_e = max(max(0, text_off), fn["fn_start"]), min(len(b), fn["fn_end"])
    if reg.get("strategy") == "eligibility-stub":
        return analyze_eligibility_stub(b, fn_s, fn_e, arch, fn["name"])
    return analyze_region_a64(b, fn_s, fn_e, sym) if arch == "arm64" else analyze_region_x64(b, fn_s, fn_e, sym)


# --------------------------------------------------------------------------
# PE CheckSum
# --------------------------------------------------------------------------


def compute_pe_checksum(data, checksum_offset):
    """按 Windows `CheckSumMappedFile` 的 16 位进位折叠算法重算 PE 校验和。

    规则(与 Windows 映像加载器一致):

    * 逐个 16 位小端字累加,每次累加后立即把进位折回低 16 位;
    * 文件长度为奇数时,最后一个字节单独按低 8 位计入;
    * CheckSum 字段本身在计算时视为 0;
    * 最终结果加上文件长度。
    """
    length = len(data)
    total = 0
    limit = length & ~1
    for i in range(0, limit, 2):
        if i == checksum_offset or i == checksum_offset + 2:
            continue
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[length - 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# 对外主 API
# --------------------------------------------------------------------------


def _slice_report(slc, offset_base=0):
    """切片级结果模板。"""
    return {
        "format": slc["format"],
        "arch": slc["arch"],
        "slice_offset": slc["slice_offset"],
        "slice_size": slc["slice_size"],
        "text_va": slc["text_va"],
        "text_off": slc["text_off"],
        "text_size": slc["text_size"],
        "status": "unknown",
        "ok": False,
        "fn_name": None,
        "branch_offset": None,
        "target_offset": None,
        "cmp_offset": None,
        "strategy": None,
        "allowed_tiers": 0,
        "error": None,
        "current_bytes": None,
        "patched_bytes": None,
        "local_branch_offset": None,
        "has_authenticode": bool(slc.get("pe_meta") and slc["pe_meta"].get("has_authenticode")),
    }


def _analyze_slice(chunk, slc):
    """分析单个切片,返回切片级结果(偏移相对切片起点)。"""
    report = _slice_report(slc)
    try:
        funcs, _go_tva, _go_toff, source, _nfunc = find_go_region_funcs(chunk, slc, REGION_FUNCS, PatchError)
    except PatchError as exc:
        report["status"] = "no_symbols"
        report["error"] = str(exc)
        return report
    report["go_text_source"] = source

    present = [(sym, funcs[sym]) for sym in REGION_FUNCS if sym in funcs]
    if not present:
        report["status"] = "no_symbols"
        report["error"] = "未找到地区校验函数符号"
        return report

    sym, fn, reg = evaluate_region_candidates(chunk, slc, present)
    report["fn_name"] = fn.get("name")
    report["status"] = reg.get("status", "pattern_missing")
    report["ok"] = bool(reg.get("ok"))
    report["error"] = reg.get("error")
    report["allowed_tiers"] = reg.get("allowed_tiers", 0)
    report["strategy"] = reg.get("strategy")
    report["current_bytes"] = reg.get("current_bytes")
    report["patched_bytes"] = reg.get("patched_bytes")
    for key in ("branch_offset", "target_offset", "cmp_offset"):
        if reg.get(key) is not None:
            report[key] = reg[key]
    report["local_branch_offset"] = report["branch_offset"]
    return report


def analyze(data):
    """只读分析镜像,返回整体与逐切片报告。

    整体状态取所有切片中最"保守"的结果:任一切片歧义即整体歧义。
    """
    if isinstance(data, (bytes, bytearray)):
        buf = bytes(data)
    else:
        buf = bytes(data)
    try:
        containers = parse_containers(buf)
    except PatchError as exc:
        return {
            "ok": False, "status": "unsupported", "format": None, "arch": None,
            "slices": [], "changed": False, "error": str(exc),
        }

    slices = []
    for slc in containers:
        chunk = buf[slc["slice_offset"]:slc["slice_offset"] + slc["slice_size"]]
        rep = _analyze_slice(chunk, slc)
        base = slc["slice_offset"]
        for key in ("branch_offset", "target_offset", "cmp_offset"):
            if rep[key] is not None:
                rep[key] += base
        slices.append(rep)

    overall = "patched"
    for rep in slices:
        if rep["status"] in ("ambiguous", "corrupted_allowed_tiers"):
            overall = rep["status"]
            break
        if rep["status"] == "unpatched":
            overall = "unpatched"
        elif overall == "patched" and rep["status"] not in ("patched",):
            overall = rep["status"]

    fmt = containers[0]["format"] if len(containers) == 1 else "MultiArch"
    archs = sorted({rep["arch"] for rep in slices})
    return {
        # ok 表示"可以安全处理":已解锁或可解锁。歧义/锚点缺失等一律为 False。
        "ok": overall in ("patched", "unpatched"),
        "status": overall,
        "format": fmt,
        "arch": archs[0] if len(archs) == 1 else "/".join(archs),
        "slices": slices,
        "changed": False,
        "error": next((rep["error"] for rep in slices if rep["error"]), None),
    }


def apply_patch(data):
    """在内存中应用地区解锁补丁并做二次校验。

    成功时直接修改传入的 ``bytearray``;失败时抛 :class:`PatchError`,
    调用方据此拒绝落盘。
    """
    if not isinstance(data, bytearray):
        raise PatchError("apply_patch 需要可写的 bytearray")
    buf = bytes(data)
    containers = parse_containers(buf)
    plans = []

    for slc in containers:
        base = slc["slice_offset"]
        chunk = bytearray(buf[base:base + slc["slice_size"]])
        rep = _analyze_slice(chunk, slc)
        if rep["status"] == "patched":
            plans.append((slc, rep, None))
            continue
        if rep["status"] != "unpatched":
            raise PatchError(f"{slc['format']}/{slc['arch']} 切片: {rep['status']} — {rep['error'] or '无法安全定位地区校验分支'}")
        plans.append((slc, rep, chunk))

    pending = [(slc, rep, chunk) for slc, rep, chunk in plans if chunk is not None]
    if not pending:
        return {"changed": False, "slices": [rep for _slc, rep, _c in plans], "status": "patched"}

    for slc, rep, chunk in pending:
        reg_bytes = rep["patched_bytes"]
        off = rep["local_branch_offset"]
        chunk[off:off + len(reg_bytes)] = reg_bytes
        data[slc["slice_offset"] + off:slc["slice_offset"] + off + len(reg_bytes)] = reg_bytes

    # PE 需要按需重算 CheckSum,否则系统加载器会拒绝映射
    for slc in containers:
        meta = slc.get("pe_meta")
        if not meta or meta.get("orig_checksum", 0) == 0:
            continue
        value = compute_pe_checksum(bytes(data), meta["checksum_offset"])
        data[meta["checksum_offset"]:meta["checksum_offset"] + 4] = value.to_bytes(4, "little")

    # 内存二次验证:所有切片必须达到 patched 且分支位置不变
    verify_slices = []
    for slc in containers:
        base = slc["slice_offset"]
        chunk = bytes(data[base:base + slc["slice_size"]])
        rep = _analyze_slice(chunk, slc)
        verify_slices.append(rep)

    for (slc, before, _chunk), after in zip(plans, verify_slices):
        if before["status"] == "patched":
            if after["status"] != "patched":
                raise PatchError(f"{slc['format']}/{slc['arch']} 切片: 写入后二次校验失败({after['status']})")
            continue
        if after["status"] != "patched":
            raise PatchError(f"{slc['format']}/{slc['arch']} 切片: 写入后二次校验失败({after['status']}: {after['error'] or ''})")
        if after["local_branch_offset"] != before["local_branch_offset"]:
            raise PatchError(f"{slc['format']}/{slc['arch']} 切片: 写入后分支位置发生偏移,拒绝落盘")

    return {"changed": True, "slices": verify_slices, "status": "patched"}
