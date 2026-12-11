#!/usr/bin/env python3
"""hakimi-linux — Linux 版 Antigravity (agy CLI / language_server) 地区解锁工具。

机制与 macOS 版哈基米一致：
  1. 解析 ELF64 的 Go .gopclntab 符号表，定位
     authclient.ValidateAndOnboardAccount；
  2. 在函数体内自适应匹配 ineligibleTiers 的 "free-tier" 限制分支
     （x86-64 的 cmp/jne 与 arm64 的 cmp/b.ne），把条件跳转改写成无条件跳转；
  3. allowedTiers 分支保持原样，不写死 SHA-256 或固定偏移。

只处理 Linux ELF64（x86-64 / arm64，PIE 与非 PIE）；自动扫描 `agy` CLI、
hub server 与桌面版 Antigravity `language_server`；不修改提示词、
不注入外发请求拦截、严禁触碰 macOS 官方 `/Applications/Antigravity.app`。

用法:
    ./hakimi-linux.py [status]                  # 只读检查（默认）
    ./hakimi-linux.py patch [--dry-run]         # 备份并解锁全部目标
    ./hakimi-linux.py restore [--force]         # 从备份还原
    ./hakimi-linux.py install-timer             # 安装 systemd 用户定时器（更新后自动重打）
    ./hakimi-linux.py uninstall-timer
    ./hakimi-linux.py timer-status

示例:
    ./hakimi-linux.py patch
    ./hakimi-linux.py patch --binary ~/.local/bin/agy
    ./hakimi-linux.py status --json
"""

import argparse
import hashlib
import json
import os
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

TOOL_VERSION = "1.0.0"
HUB_DIR_NAME = ".antigravity-hub-server"
SERVICE_NAME = "hakimi-linux"
LANGUAGE_SERVER_NAMES = (
    "language_server",
    "language_server_linux",
    "language_server_linux_x64",
    "language_server_linux_arm64",
)


class PatchError(Exception):
    pass


# === BEGIN REGION_UNLOCK_CORE (auto-synced from payload/dist/region-unlock-core.py) ===
# Shared adaptive region-unlock core for Go binaries (Mach-O / ELF64 / PE, x86-64 & arm64).
# Single source of truth for meter-ssh.js (remote SSH), unlock/agy-cli/agy-patch.py, and linux/hakimi-linux.py.
# Edit ONLY this file, then run `npm run sync:py` (auto-run by `npm test`).

PCLNTAB_MAGICS = (0xFFFFFFF1, 0xFFFFFFF0)
FREE_TIE = b"free-tie"
FUNC_REGION = "authclient.ValidateAndOnboardAccount"
REGION_FUNCS = (
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
)
ELIGIBILITY_FUNC = "authclient.checkFreeTierEligibility"
X64_ELIGIBILITY_STUB = bytes((0x31, 0xC0, 0x31, 0xDB, 0xC3))  # xor eax, eax; xor ebx, ebx; ret
A64_ELIGIBILITY_STUB = b"".join(struct.pack("<I", w) for w in (0xAA1F03E0, 0xAA1F03E1, 0xD65F03C0))  # mov x0, xzr; mov x1, xzr; ret


def get_eligibility_stub_bytes(arch):
    return A64_ELIGIBILITY_STUB if arch == "arm64" else X64_ELIGIBILITY_STUB


def has_eligibility_free_tie_anchor(b, fn_s, fn_e, arch):
    if fn_s < 0 or fn_e > len(b):
        return False
    if arch == "arm64":
        return any((struct.unpack_from("<I", b, p)[0] & 0x7FFFFFE0) == 0x528E4CC0 for p in range(fn_s, fn_e - 3, 4))
    return b.find(FREE_TIE, fn_s, fn_e) >= 0


def analyze_eligibility_stub(b, fn_s, fn_e, arch, fn_name=ELIGIBILITY_FUNC):
    stub = get_eligibility_stub_bytes(arch)
    fn_e = min(len(b), fn_e)
    if fn_s < 0 or fn_e - fn_s < len(stub):
        return {
            "ok": False,
            "status": "function_too_small",
            "arch": arch,
            "error": f"{fn_name} 函数体过短，无法安全写入入口短路补丁",
        }
    if not has_eligibility_free_tie_anchor(b, fn_s, fn_e, arch):
        return {
            "ok": False,
            "status": "pattern_missing",
            "arch": arch,
            "error": f"{fn_name} 中找不到 free-tier 字面量锚点，拒绝写入入口短路补丁",
        }
    cur = bytes(b[fn_s:fn_s + len(stub)])
    return {
        "ok": True,
        "strategy": "eligibility-stub",
        "arch": arch,
        "status": "patched" if cur == stub else "unpatched",
        "cmp_offset": None,
        "branch_offset": fn_s,
        "target_offset": None,
        "current_bytes": cur,
        "patched_bytes": stub,
        "allowed_tiers": 0,
    }


def sxt(val, bits):
    mask = 1 << (bits - 1)
    return (val & (mask - 1)) - (val & mask)


def read_cstr(data, off, limit=2048):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def is_check_free_tier_fn(fn_name):
    s = str(fn_name or "")
    return (
        s == "authclient.checkFreeTierEligibility"
        or s.endswith("/authclient.checkFreeTierEligibility")
        or s.endswith(".checkFreeTierEligibility")
    )


def parse_elf64_container(data, err_cls=RuntimeError):
    if len(data) < 64:
        raise err_cls("file too small to be a valid ELF64 executable")
    if data[:4] != b"\x7fELF":
        raise err_cls("not an ELF binary")
    if data[4] != 2 or data[5] != 1:
        raise err_cls("only 64-bit little-endian ELF is supported")
    machine = struct.unpack_from("<H", data, 18)[0]
    arch = {0xB7: "arm64", 0x3E: "x86-64"}.get(machine)
    if arch is None:
        raise err_cls(f"unsupported ELF machine {machine:#x}")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or shentsize < 64 or shnum == 0 or shstrndx >= shnum:
        raise err_cls("ELF missing valid section headers")
    shstr_entry = shoff + shstrndx * shentsize
    if shstr_entry + 64 > len(data):
        raise err_cls("ELF shstrtab entry out of bounds")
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
        raise err_cls(".text section not found")
    _, text_va, text_off, text_size = by_name[".text"]
    return {
        "format": "ELF64",
        "arch": arch,
        "text_va": text_va,
        "text_off": text_off,
        "text_size": text_size,
        "rela_dyn": by_name.get(".rela.dyn"),
        "sections": sections,
    }


def file_off_to_va(container, file_off):
    if container["format"] == "ELF64":
        for _nm, sa, so, ss in container["sections"]:
            if ss > 0 and sa > 0 and so <= file_off < so + ss:
                return sa + (file_off - so)
        return file_off
    return container["text_va"] - container["text_off"] + file_off


def resolve_elf_go_text_base(data, container, pcln_off, text_start):
    tva, toff, tsz = container["text_va"], container["text_off"], container["text_size"]
    if tva <= text_start < tva + tsz:
        return text_start, toff + (text_start - tva), "pclntab_header"
    rela_sec = container["rela_dyn"]
    if rela_sec and rela_sec[3] >= 24:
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


def find_go_region_funcs(data, container, targets=REGION_FUNCS, err_cls=RuntimeError):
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
            if container["format"] == "ELF64":
                go_tva, go_toff, source = resolve_elf_go_text_base(data, container, base, text_start)
            else:
                go_tva, go_toff, source = container["text_va"], container["text_off"], "text_section_start"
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
            return found, go_tva, go_toff, source, nfunc
    raise err_cls("Go .gopclntab not found")


def _skip_x64_nops(b, off, lim, allow_single_90=False):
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
    if b[q] == 0x80 and (b[q + 1] & 0xF8) == 0x78 and b[q + 2] == 0x08 and b[q + 3] == 0x72:
        return q + 4
    if b[q] == 0x80 and b[q + 1] == 0x7C and b[q + 3] == 0x08 and b[q + 4] == 0x72:
        return q + 5
    return -1


def analyze_region_x64(b, fn_s, fn_e, fn_name=""):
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

        # 1.5.28+ forward-skip "free-tier" check inside checkFreeTierEligibility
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
            return {"ok": True, "status": st, "arch": "x86-64", "cmp_offset": cmp_o, "branch_offset": off, "target_offset": tgt, "current_bytes": bytes(b[off:off + len(pbytes)]), "patched_bytes": pbytes, "allowed_tiers": len(alw)}

    if len(inel) != 1:
        return {"ok": False, "status": "pattern_missing" if not inel else "ambiguous", "allowed_tiers": len(alw), "error": "未找到唯一的 x86-64 free-tier 限制分支" if not inel else f"命中 {len(inel)} 处 x86-64 候选分支"}
    if any(c[2] != "unpatched" for c in alw):
        return {"ok": False, "status": "corrupted_allowed_tiers", "error": "检测到 allowedTiers 循环被意外修改"}
    cmp_o, off, st, tgt, pbytes = inel[0][:5]
    return {"ok": True, "status": st, "arch": "x86-64", "cmp_offset": cmp_o, "branch_offset": off, "target_offset": tgt, "current_bytes": bytes(b[off:off + len(pbytes)]), "patched_bytes": pbytes, "allowed_tiers": len(alw)}


def analyze_region_a64(b, fn_s, fn_e, fn_name=""):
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
        return {"ok": True, "status": st, "arch": "arm64", "cmp_offset": cmp_o, "branch_offset": off, "target_offset": tgt, "current_bytes": bytes(b[off:off + 4]), "patched_bytes": pbytes, "allowed_tiers": alw_n}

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


def select_region_candidate(evaluated):
    ok_hits = [item for item in evaluated if item[2].get("ok")]
    if len(ok_hits) == 1:
        return ok_hits[0]
    if len(ok_hits) > 1:
        names = ", ".join(item[1]["name"] for item in ok_hits)
        return ok_hits[0][0], ok_hits[0][1], {
            "ok": False,
            "status": "ambiguous",
            "error": f"在多个候选函数 ({names}) 中同时命中 free-tier 限制分支，为安全起见停止处理",
        }
    hard = next(
        (item for item in evaluated if item[2].get("status") not in ("pattern_missing", "function_too_small")),
        None,
    )
    return hard if hard is not None else evaluated[0]


def evaluate_region_candidates(b, container, present):
    arch = container["arch"]
    text_off = max(0, container["text_off"])
    evaluated = []
    for sym, fn in present:
        fn_s, fn_e = max(text_off, fn["fn_start"]), min(len(b), fn["fn_end"])
        if fn_e <= fn_s + 24:
            reg = {"ok": False, "status": "function_too_small", "error": "函数体过短，无法安全匹配"}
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
    fn_s, fn_e = max(max(0, text_off), fn["fn_start"]), min(len(b), fn["fn_end"])
    if reg.get("strategy") == "eligibility-stub":
        return analyze_eligibility_stub(b, fn_s, fn_e, arch, fn["name"])
    return analyze_region_a64(b, fn_s, fn_e, sym) if arch == "arm64" else analyze_region_x64(b, fn_s, fn_e, sym)
# === END REGION_UNLOCK_CORE ===


def parse_elf64(data):
    return parse_elf64_container(data, PatchError)


def build_functions(data, container):
    return find_go_region_funcs(data, container, REGION_FUNCS, PatchError)


def analyze(data):
    """只读分析；返回 ok/status/arch/offset 等信息。"""
    sha = hashlib.sha256(data).hexdigest()
    try:
        container = parse_elf64(data)
    except PatchError as exc:
        return {"ok": False, "status": "unsupported", "format": None, "arch": None, "sha256": sha, "error": str(exc)}

    try:
        funcs, _go_tva, _go_toff, source, nfunc = build_functions(data, container)
    except PatchError as exc:
        return {
            "ok": False,
            "status": "pclntab_missing",
            "format": "ELF64",
            "arch": container["arch"],
            "sha256": sha,
            "error": str(exc),
        }

    present = [(sym, funcs[sym]) for sym in REGION_FUNCS if sym in funcs]
    if not present:
        return {
            "ok": False,
            "status": "symbol_missing",
            "format": "ELF64",
            "arch": container["arch"],
            "sha256": sha,
            "error": f"{' / '.join(REGION_FUNCS)} 不在符号表中（可能已被重构或裁剪）",
        }

    _sym, fn, region = evaluate_region_candidates(data, container, present)
    result = {
        "format": "ELF64",
        "arch": container["arch"],
        "sha256": sha,
        "fn_name": fn["name"],
        "fn_start": fn["fn_start"],
        "fn_end": fn["fn_end"],
        "fn_va": fn["fn_va"],
        "go_text_source": source,
        "total_symbols": nfunc,
        **region,
    }
    if result.get("ok"):
        result["status"] = region["status"]
    return result

def apply_patch(data):
    """在 bytearray 上原地打补丁；返回 (changed, before, after)。"""
    before = analyze(data)
    if not before.get("ok") or before.get("status") != "unpatched":
        return False, before, before

    off = before["branch_offset"]
    pbytes = before["patched_bytes"]
    if off < 0 or off + len(pbytes) > len(data):
        raise PatchError("branch offset out of range")
    data[off:off + len(pbytes)] = pbytes

    after = analyze(data)
    if not after.get("ok") or after.get("status") != "patched" or after.get("branch_offset") != off:
        raise PatchError("in-memory verification failed after patching")
    return True, before, after


# ---------------------------------------------------------------------------
# 目标发现与状态
# ---------------------------------------------------------------------------


def home_dir():
    return os.path.expanduser("~")


def is_elf64_file(path):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < 64:
            return False
        with open(path, "rb") as fh:
            head = fh.read(6)
        return len(head) >= 6 and head[:4] == b"\x7fELF" and head[4] == 2 and head[5] == 1
    except OSError:
        return False


def is_official_mac_bundle(path):
    expanded = os.path.abspath(os.path.expanduser(path))
    candidates = (expanded, os.path.realpath(expanded))
    for candidate in candidates:
        for root in ("/Applications/Antigravity.app", "/Applications/Antigravity.app.orig"):
            if candidate == root or candidate.startswith(root + "/"):
                return True
    return False


def agy_candidates():
    home = home_dir()
    out = []
    env_bin = os.environ.get("AGY_CLI_BIN")
    if env_bin:
        out.append(env_bin)
    out.extend([
        os.path.join(home, ".local", "bin", "agy"),
        # 真实二进制在代理 wrapper 场景下会被改名为 agy.real
        os.path.join(home, ".local", "bin", "agy.real"),
        os.path.join(home, ".antigravity", "antigravity", "bin", "agy"),
        os.path.join(home, ".antigravity", "bin", "agy"),
        os.path.join(home, "bin", "agy"),
    ])
    which = shutil.which("agy")
    if which:
        out.append(which)
    out.extend(["/usr/local/bin/agy", "/usr/bin/agy"])
    return out


def hub_candidates():
    root = os.path.join(home_dir(), HUB_DIR_NAME, "bin")
    if not os.path.isdir(root):
        return []
    out = []
    for entry in sorted(os.listdir(root)):
        for name in LANGUAGE_SERVER_NAMES:
            p = os.path.join(root, entry, name)
            if os.path.isfile(p):
                out.append(p)
    return out


def _desktop_ls_paths_for_root(candidate_path):
    if not candidate_path:
        return []
    expanded = os.path.abspath(os.path.expanduser(candidate_path))
    if os.path.isfile(expanded):
        base = os.path.basename(expanded)
        if base in LANGUAGE_SERVER_NAMES:
            return [expanded]
        app_root = os.path.dirname(os.path.realpath(expanded))
    else:
        app_root = expanded
    if not os.path.isdir(app_root):
        return []
    out = []
    for rel_dir in (("resources", "bin"), ("resources", "app", "extensions", "antigravity", "bin")):
        bin_dir = os.path.join(app_root, *rel_dir)
        for name in LANGUAGE_SERVER_NAMES:
            p = os.path.join(bin_dir, name)
            if os.path.isfile(p):
                out.append(p)
    return out


def _desktop_roots_from_xdg_entries(home):
    out = []
    app_dirs = (
        os.path.join(home, ".local", "share", "applications"),
        "/usr/local/share/applications",
        "/usr/share/applications",
    )
    for app_dir in app_dirs:
        if not os.path.isdir(app_dir):
            continue
        try:
            names = sorted(os.listdir(app_dir))
        except OSError:
            continue
        for fname in names:
            if not fname.endswith(".desktop"):
                continue
            fpath = os.path.join(app_dir, fname)
            try:
                if os.path.getsize(fpath) > 65536:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
            except OSError:
                continue
            if "antigravity" not in txt.lower() and "antigravity" not in fname.lower():
                continue
            for line in txt.splitlines():
                if not line.startswith("Exec="):
                    continue
                try:
                    tokens = shlex.split(line[5:].strip())
                except ValueError:
                    continue
                exe_tok = next((t for t in tokens if t != "env" and "=" not in t), None)
                if not exe_tok or "antigravity" not in os.path.basename(exe_tok).lower():
                    continue
                exe_path = os.path.expanduser(exe_tok)
                if not os.path.isabs(exe_path):
                    exe_path = shutil.which(exe_path) or ""
                if exe_path and os.path.exists(exe_path):
                    out.append(os.path.dirname(os.path.realpath(exe_path)))
    return out


def _desktop_ls_from_logs(home):
    out = []
    cfg_roots = []
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    if xdg_cfg:
        cfg_roots.append(os.path.abspath(os.path.expanduser(xdg_cfg)))
    cfg_roots.append(os.path.join(home, ".config"))
    for cfg_root in cfg_roots:
        log_path = os.path.join(cfg_root, "Antigravity", "logs", "main.log")
        if not os.path.isfile(log_path):
            continue
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()[-2000:]
        except OSError:
            continue
        for line in reversed(lines):
            idx = line.find("Spawning:")
            if idx < 0:
                continue
            rest = line[idx + len("Spawning:"):].strip()
            if not rest:
                continue
            candidate = rest.split()[0]
            if os.path.basename(candidate) in LANGUAGE_SERVER_NAMES and os.path.isfile(candidate):
                out.append(candidate)
    return out


def _desktop_ls_from_proc():
    if os.environ.get("HAKIMI_LINUX_NO_PROC") == "1" or not os.path.isdir("/proc"):
        return []
    out = []
    my_uid = os.getuid()
    is_root = os.geteuid() == 0
    try:
        pids = os.listdir("/proc")
    except OSError:
        return out
    for pid in pids:
        if not pid.isdigit():
            continue
        pdir = f"/proc/{pid}"
        try:
            if not is_root and os.stat(pdir).st_uid != my_uid:
                continue
            exe = os.readlink(f"{pdir}/exe")
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        base = os.path.basename(exe)
        if base in LANGUAGE_SERVER_NAMES and os.path.isfile(exe):
            parent_dir = os.path.dirname(exe)
            res_dir = os.path.dirname(parent_dir)
            if (os.path.basename(parent_dir) == "bin" and os.path.basename(res_dir) == "resources") or "/resources/bin/" in exe:
                out.append(exe)
        elif base == "antigravity":
            out.extend(_desktop_ls_paths_for_root(os.path.dirname(exe)))
    return out


def desktop_candidates():
    home = home_dir()
    out = []
    roots = [
        os.environ.get("ANTIGRAVITY_DESKTOP_BIN"),
        os.environ.get("ANTIGRAVITY_BIN"),
        os.path.join(home, ".local", "share", "antigravity"),
        os.path.join(home, ".local", "opt", "antigravity"),
        os.path.join(home, "Applications", "Antigravity"),
        "/opt/antigravity",
        "/opt/Antigravity",
        "/usr/share/antigravity",
        "/usr/lib/antigravity",
        "/usr/local/lib/antigravity",
    ]
    which_ag = shutil.which("antigravity")
    if which_ag:
        roots.append(os.path.realpath(which_ag))
    roots.extend(_desktop_roots_from_xdg_entries(home))
    for root in roots:
        out.extend(_desktop_ls_paths_for_root(root))
    out.extend(_desktop_ls_from_logs(home))
    out.extend(_desktop_ls_from_proc())
    return out


def dedupe_paths(paths):
    seen = set()
    out = []
    for p in paths:
        if not p:
            continue
        absp = os.path.abspath(os.path.expanduser(p))
        real = os.path.realpath(absp)
        if real in seen:
            continue
        seen.add(real)
        out.append(absp)
    return out


def discover_targets(args):
    explicit = list(args.binary or [])
    globs = list(args.glob or [])

    paths = []
    if explicit:
        paths.extend(explicit)
    if globs:
        import glob as _glob
        for pattern in globs:
            paths.extend(sorted(_glob.glob(os.path.expanduser(pattern))))
    if not explicit and not globs:
        if not args.no_cli:
            paths.extend(agy_candidates())
        if not args.no_hub:
            paths.extend(hub_candidates())
        if not getattr(args, "no_desktop", False):
            paths.extend(desktop_candidates())

    targets = []
    for path in dedupe_paths(paths):
        base_name = os.path.basename(path)
        kind = (
            "language_server"
            if "language_server" in base_name
            else ("agy" if base_name in ("agy", "agy.real") else "binary")
        )
        entry = {"kind": kind, "path": path, "real_path": os.path.realpath(path), "exists": os.path.exists(path)}
        if is_official_mac_bundle(path):
            entry["error"] = "拒绝处理官方 Antigravity.app 路径"
            targets.append(entry)
            continue
        if not entry["exists"]:
            if explicit:
                entry["error"] = "文件不存在"
                targets.append(entry)
            continue
        if not is_elf64_file(entry["real_path"]):
            if explicit:
                entry["error"] = "不是 Linux ELF64 可执行文件"
                targets.append(entry)
            continue
        targets.append(entry)
    return targets


def running_pids(real_paths):
    hits = {}
    if not os.path.isdir("/proc"):
        return hits
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            exe = os.readlink(f"/proc/{name}/exe")
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        if exe in real_paths:
            hits.setdefault(exe, []).append(int(name))
    return hits


def read_target(entry):
    path = entry["real_path"]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        entry["error"] = f"读取失败: {exc}"
        entry["status"] = "error"
        return None
    analysis = analyze(data)
    entry.update({
        "format": analysis.get("format"),
        "arch": analysis.get("arch"),
        "status": analysis.get("status", "error"),
        "sha256": analysis.get("sha256"),
        "analysis": analysis,
    })
    if analysis.get("error"):
        entry["error"] = analysis["error"]
    return data


# ---------------------------------------------------------------------------
# 备份 / 还原
# ---------------------------------------------------------------------------


def state_dir():
    override = os.environ.get("HAKIMI_LINUX_STATE_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(home_dir(), ".local", "state")
    return os.path.join(base, "hakimi-linux")


def backup_dir():
    return os.path.join(state_dir(), "backups")


def manifest_path():
    return os.path.join(backup_dir(), "manifest.json")


def load_manifest():
    path = manifest_path()
    if not os.path.exists(path):
        return {"version": 1, "entries": {}}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise ValueError("bad manifest shape")
        return data
    except (OSError, ValueError):
        return {"version": 1, "entries": {}}


def save_manifest(manifest):
    os.makedirs(backup_dir(), exist_ok=True)
    tmp = manifest_path() + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, manifest_path())


def atomic_write(path, data):
    st = os.stat(path)
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.hakimi.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def make_backup(real_path, original_sha):
    os.makedirs(backup_dir(), exist_ok=True)
    name = f"{os.path.basename(real_path)}.{original_sha[:12]}.orig"
    dest = os.path.join(backup_dir(), name)
    if os.path.exists(dest):
        with open(dest, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() == original_sha:
                return dest
        raise PatchError(f"备份文件已存在但内容不匹配: {dest}")
    shutil.copy2(real_path, dest)
    with open(dest, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != original_sha:
            raise PatchError(f"备份校验失败: {dest}")
    return dest


# ---------------------------------------------------------------------------
# 命令实现
# ---------------------------------------------------------------------------


def json_safe(value):
    """把 bytes/bytearray 转成 hex，保证 JSON 可序列化。"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


def summarize(targets):
    summary = {"total": len(targets), "patched": 0, "unpatched": 0, "failed": 0}
    for t in targets:
        status = t.get("status")
        if status == "patched":
            summary["patched"] += 1
        elif status == "unpatched":
            summary["unpatched"] += 1
        else:
            summary["failed"] += 1
    return summary


def cmd_status(args):
    targets = discover_targets(args)
    for entry in targets:
        if entry.get("exists") and "error" not in entry:
            read_target(entry)
    pids = running_pids({t["real_path"] for t in targets if t.get("exists")})
    for entry in targets:
        entry["running_pids"] = pids.get(entry["real_path"], [])

    if args.json:
        print(json.dumps(json_safe({"ok": True, "state_dir": state_dir(), "targets": targets, "summary": summarize(targets)}), ensure_ascii=False, indent=2))
    else:
        print(f"hakimi-linux v{TOOL_VERSION}  state={state_dir()}")
        if not targets:
            print("未发现 agy CLI 或 language_server；可用 --binary/--glob 指定目标。")
        for entry in targets:
            meta = f"{entry.get('format') or '?'} {entry.get('arch') or '?'}"
            status = entry.get("status") or ("missing" if not entry.get("exists") else "error")
            print(f"[{entry['kind']}] {entry['path']}")
            line = f"  {meta}  {status}"
            if entry.get("sha256"):
                line += f"  sha256={entry['sha256'][:12]}"
            if entry.get("analysis", {}).get("allowed_tiers") is not None:
                line += f"  allowedTiers={entry['analysis']['allowed_tiers']}"
            if entry.get("running_pids"):
                line += "  running=" + ",".join(str(p) for p in entry["running_pids"])
            print(line)
            if entry.get("error") and status not in ("unpatched", "patched"):
                print(f"  reason: {entry['error']}")

    summary = summarize(targets)
    return 0 if targets and summary["unpatched"] == 0 and summary["failed"] == 0 else 1


def cmd_patch(args):
    targets = discover_targets(args)
    quiet = args.quiet or args.json
    if not targets:
        if args.json:
            print(json.dumps({"ok": False, "error": "未发现可处理的目标", "results": []}, ensure_ascii=False, indent=2))
        elif not quiet:
            print("未发现 agy CLI、hub 或桌面端 language_server 目标；可用 --binary/--glob 指定路径。", file=sys.stderr)
        return 3

    manifest = load_manifest()
    results = []
    failed = 0
    changed_paths = set()

    for entry in targets:
        if entry.get("error"):
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "error", "error": entry["error"]})
            if not quiet:
                print(f"[failed]  {entry['path']}  {entry['error']}", file=sys.stderr)
            continue

        data = read_target(entry)
        if data is None:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "error", "error": entry.get("error")})
            continue

        status = entry.get("status")
        if status == "patched":
            results.append({"path": entry["path"], "ok": True, "status": "patched", "changed": False, "sha256": entry.get("sha256")})
            if not quiet:
                print(f"[skip]    {entry['path']} 已处于解锁状态")
            continue
        if status != "unpatched":
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": status, "error": entry.get("error")})
            if not quiet:
                print(f"[failed]  {entry['path']}  {entry.get('error') or status}", file=sys.stderr)
            continue

        original_sha = entry["sha256"]
        buf = bytearray(data)
        try:
            changed, before, analysis = apply_patch(buf)
        except PatchError as exc:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "patch_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {entry['path']}  {exc}", file=sys.stderr)
            continue

        if not changed:
            results.append({"path": entry["path"], "ok": True, "status": before.get("status"), "changed": False})
            if not quiet:
                print(f"[skip]    {entry['path']} 已处于解锁状态")
            continue

        if args.dry_run:
            results.append({
                "path": entry["path"],
                "ok": True,
                "status": "would_patch",
                "changed": True,
                "branch_offset": before.get("branch_offset"),
                "current_bytes": before.get("current_bytes", b"").hex(),
                "patched_bytes": before.get("patched_bytes", b"").hex(),
            })
            if not quiet:
                print(
                    f"[dry-run] {entry['path']}  {before.get('current_bytes', b'').hex()} -> "
                    f"{before.get('patched_bytes', b'').hex()} @ 0x{before['branch_offset']:x}"
                )
            continue

        try:
            backup = make_backup(entry["real_path"], original_sha)
            atomic_write(entry["real_path"], buf)
        except (OSError, PatchError) as exc:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "write_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {entry['path']}  {exc}", file=sys.stderr)
            continue

        patched_sha = hashlib.sha256(bytes(buf)).hexdigest()
        manifest["entries"][entry["real_path"]] = {
            "backup": backup,
            "original_sha256": original_sha,
            "patched_sha256": patched_sha,
            "patched_at": datetime.now(timezone.utc).isoformat(),
            "format": analysis.get("format"),
            "arch": analysis.get("arch"),
            "fn_name": analysis.get("fn_name"),
        }
        save_manifest(manifest)

        results.append({
            "path": entry["path"],
            "ok": True,
            "status": "patched",
            "changed": True,
            "backup": backup,
            "before_sha256": original_sha,
            "after_sha256": patched_sha,
            "branch_offset": analysis.get("branch_offset"),
        })
        changed_paths.add(entry["real_path"])
        if not quiet:
            print(f"[patched] {entry['path']}  backup={backup}")

    pids = running_pids(changed_paths)
    if pids and not quiet:
        print("\n提示: 以下 language_server 仍在运行旧进程，请退出并重启桌面端 Antigravity / agy / 重新连接后补丁才会生效：")
        for real, plist in pids.items():
            print(f"  PID {','.join(str(p) for p in plist)}  {real}")

    if args.json:
        print(json.dumps(json_safe({"ok": failed == 0, "results": results}), ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


def cmd_restore(args):
    manifest = load_manifest()
    entries = manifest.get("entries", {})
    selected = []
    missing = set()
    quiet = args.quiet or args.json
    if args.binary:
        wanted = {os.path.realpath(os.path.abspath(os.path.expanduser(p))) for p in args.binary}
        for real, meta in entries.items():
            if real in wanted:
                selected.append((real, meta))
        missing = wanted - {real for real, _ in selected}
        for p in missing:
            if not quiet:
                print(f"[skip]    {p} 没有备份记录", file=sys.stderr)
    else:
        selected = list(entries.items())

    if not selected:
        missing_results = [{"path": p, "ok": False, "error": "没有备份记录"} for p in sorted(missing)]
        if args.json:
            print(json.dumps(json_safe({"ok": False, "error": "没有可还原的备份记录", "results": missing_results}), ensure_ascii=False, indent=2))
        elif not quiet:
            print("没有可还原的备份记录。")
        return 1

    failed = 0
    results = []
    for p in sorted(missing):
        failed += 1
        results.append({"path": p, "ok": False, "error": "没有备份记录"})
    for real, meta in selected:
        if is_official_mac_bundle(real):
            failed += 1
            results.append({"path": real, "ok": False, "error": "拒绝处理官方 Antigravity.app 路径"})
            if not quiet:
                print(f"[failed]  {real}  拒绝处理官方 Antigravity.app 路径", file=sys.stderr)
            continue
        backup = meta.get("backup")
        if not backup or not os.path.exists(backup):
            failed += 1
            results.append({"path": real, "ok": False, "error": "备份文件不存在"})
            if not quiet:
                print(f"[failed]  {real}  备份文件不存在", file=sys.stderr)
            continue
        if not os.path.exists(real):
            failed += 1
            results.append({"path": real, "ok": False, "error": "目标文件不存在"})
            if not quiet:
                print(f"[failed]  {real}  目标文件不存在", file=sys.stderr)
            continue

        with open(real, "rb") as fh:
            current = fh.read()
        current_sha = hashlib.sha256(current).hexdigest()
        expected = meta.get("patched_sha256")
        if current_sha != expected and not args.force:
            failed += 1
            results.append({"path": real, "ok": False, "error": "目标已被更新或改动，未还原（可加 --force）"})
            if not quiet:
                print(f"[skip]    {real}  目标已被更新或改动（sha256 不匹配），未还原；如确认要还原请加 --force", file=sys.stderr)
            continue

        with open(backup, "rb") as fh:
            original = fh.read()
        if hashlib.sha256(original).hexdigest() != meta.get("original_sha256"):
            failed += 1
            results.append({"path": real, "ok": False, "error": "备份校验失败"})
            if not quiet:
                print(f"[failed]  {real}  备份校验失败", file=sys.stderr)
            continue

        try:
            atomic_write(real, original)
        except OSError as exc:
            failed += 1
            results.append({"path": real, "ok": False, "error": str(exc)})
            if not quiet:
                print(f"[failed]  {real}  {exc}", file=sys.stderr)
            continue

        verify = analyze(original)
        results.append({"path": real, "ok": True, "status": verify.get("status"), "backup": backup})
        if not quiet:
            print(f"[restored] {real}  <- {backup}")

    if args.json:
        print(json.dumps(json_safe({"ok": failed == 0, "results": results}), ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# systemd 用户定时器
# ---------------------------------------------------------------------------


def systemd_user_dir():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home_dir(), ".config")
    return os.path.join(base, "systemd", "user")


def service_paths():
    base = systemd_user_dir()
    return os.path.join(base, f"{SERVICE_NAME}.service"), os.path.join(base, f"{SERVICE_NAME}.timer")


def systemctl(*argv):
    try:
        return subprocess.run(["systemctl", "--user", *argv], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(["systemctl"], 127, "", str(exc))


def escape_systemd_exec_arg(value):
    if "\n" in value or "\r" in value or "\x00" in value:
        raise PatchError("脚本路径包含非法控制字符，无法写入 systemd unit")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def cmd_install_timer(args):
    script = os.path.realpath(os.path.abspath(__file__))
    service, timer = service_paths()
    os.makedirs(os.path.dirname(service), exist_ok=True)
    interval = max(1, int(args.interval_minutes))

    service_body = f"""[Unit]
Description=Hakimi Linux agy/language_server region unlock auto-repair
After=default.target

[Service]
Type=oneshot
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/usr/bin/env python3 {escape_systemd_exec_arg(script)} patch --quiet
"""
    timer_body = f"""[Unit]
Description=Periodically re-apply Hakimi Linux region unlock after agy updates

[Timer]
OnBootSec=2min
OnUnitActiveSec={interval}min
AccuracySec=1min
Unit={SERVICE_NAME}.service

[Install]
WantedBy=timers.target
"""
    with open(service, "w", encoding="utf-8") as fh:
        fh.write(service_body)
    with open(timer, "w", encoding="utf-8") as fh:
        fh.write(timer_body)

    daemon = systemctl("daemon-reload")
    enable = systemctl("enable", "--now", f"{SERVICE_NAME}.timer")
    if enable.returncode != 0:
        print(f"已写入 {service} 和 {timer}", file=sys.stderr)
        print("但 systemctl --user 启用失败（当前会话可能没有 systemd 用户总线）：", file=sys.stderr)
        print(f"  {enable.stderr.strip() or enable.stdout.strip()}", file=sys.stderr)
        print("可手动执行：", file=sys.stderr)
        print(f"  systemctl --user daemon-reload && systemctl --user enable --now {SERVICE_NAME}.timer", file=sys.stderr)
        print("或改用 cron：", file=sys.stderr)
        print(f"  */{interval} * * * * /usr/bin/env python3 {shlex.quote(script)} patch --quiet", file=sys.stderr)
        return 1

    print(f"已启用 {SERVICE_NAME}.timer（每 {interval} 分钟检查一次）")
    print(f"  service: {service}")
    print(f"  timer:   {timer}")
    print("提示: 如希望未登录时也运行，可执行 loginctl enable-linger \"$USER\"")
    return 0


def cmd_uninstall_timer(args):
    service, timer = service_paths()
    systemctl("disable", "--now", f"{SERVICE_NAME}.timer")
    removed = []
    for path in (timer, service):
        if os.path.exists(path):
            try:
                os.unlink(path)
                removed.append(path)
            except OSError as exc:
                print(f"删除失败 {path}: {exc}", file=sys.stderr)
                return 1
    systemctl("daemon-reload")
    if removed:
        print("已移除: " + ", ".join(removed))
    else:
        print("没有已安装的定时器。")
    return 0


def cmd_timer_status(args):
    service, timer = service_paths()
    print(f"service: {service} {'(exists)' if os.path.exists(service) else '(missing)'}")
    print(f"timer:   {timer} {'(exists)' if os.path.exists(timer) else '(missing)'}")
    res = systemctl("status", f"{SERVICE_NAME}.timer", "--no-pager")
    if res.stdout:
        print(res.stdout.rstrip())
    elif res.stderr:
        print(res.stderr.rstrip(), file=sys.stderr)
    return 0 if os.path.exists(timer) else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--binary", action="append", default=[], metavar="PATH", help="只处理指定文件（可重复）")
    common.add_argument("--glob", action="append", default=[], metavar="PATTERN", help="额外按 glob 匹配目标（可重复）")
    common.add_argument("--no-cli", action="store_true", help="不自动扫描 agy CLI")
    common.add_argument("--no-hub", action="store_true", help="不自动扫描 ~/.antigravity-hub-server")
    common.add_argument("--no-desktop", action="store_true", help="不自动扫描 Linux 桌面版 Antigravity language_server")
    common.add_argument("--json", action="store_true", help="输出 JSON")
    common.add_argument("--quiet", action="store_true", help="只输出错误")

    parser = argparse.ArgumentParser(
        prog="hakimi-linux.py",
        description="Linux 版 Antigravity (agy CLI / language_server) 地区解锁工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  %(prog)s                       # 只读检查\n"
            "  %(prog)s patch                 # 备份并解锁\n"
            "  %(prog)s patch --dry-run       # 只看会改哪些字节\n"
            "  %(prog)s restore --force       # 从备份还原\n"
            "  %(prog)s install-timer         # 更新后自动重打\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"hakimi-linux {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", parents=[common], help="只读检查补丁状态（默认）")
    p_patch = sub.add_parser("patch", parents=[common], help="备份并解锁目标")
    p_patch.add_argument("--dry-run", action="store_true", help="只分析，不写入")
    p_restore = sub.add_parser("restore", parents=[common], help="从备份还原")
    p_restore.add_argument("--force", action="store_true", help="目标 sha256 变化时仍强制还原")
    p_install = sub.add_parser("install-timer", help="安装 systemd 用户定时器（更新后自动重打）")
    p_install.add_argument("--interval-minutes", type=int, default=10, metavar="N", help="检查间隔分钟数（默认 10）")
    sub.add_parser("uninstall-timer", help="卸载 systemd 用户定时器")
    sub.add_parser("timer-status", help="查看定时器状态")

    return parser, common


def main(argv=None):
    parser, _common = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "status"
    if command == "status":
        # 没有子命令时补齐默认值
        for key, val in (("binary", []), ("glob", []), ("no_cli", False), ("no_hub", False), ("no_desktop", False), ("json", False), ("quiet", False)):
            if not hasattr(args, key):
                setattr(args, key, val)
        return cmd_status(args)
    if command == "patch":
        return cmd_patch(args)
    if command == "restore":
        return cmd_restore(args)
    if command == "install-timer":
        return cmd_install_timer(args)
    if command == "uninstall-timer":
        return cmd_uninstall_timer(args)
    if command == "timer-status":
        return cmd_timer_status(args)
    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
