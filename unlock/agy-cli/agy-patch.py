#!/usr/bin/env python3
"""Apply adaptive region unlock to the agy CLI on macOS (arm64 Mach-O) and Linux (x86-64 / arm64 ELF64, PIE & non-PIE).

Patches authclient.ValidateAndOnboardAccount to bypass the ineligibleTiers "free-tier" check
while leaving allowedTiers untouched.

Usage:
    agy-patch.py [--binary PATH] [--dry-run] [--in-place]
    agy-patch.py [--binary PATH] --locate      # print symbols, change nothing

Without --in-place the result is written to PATH.patched (and ad-hoc signed on macOS).
"""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys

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


def parse_container(data):
    if len(data) < 64:
        raise PatchError("file too small to be a valid executable")
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return _macho_container(data)
    if data[:4] == b"\x7fELF":
        return parse_elf64_container(data, PatchError)
    if data[:2] == b"MZ":
        return _pe_container(data)
    raise PatchError("unrecognised container (want Mach-O, ELF64 or PE)")


def _macho_container(data):
    ncmds = struct.unpack_from("<I", data, 16)[0]
    cputype = struct.unpack_from("<I", data, 4)[0]
    arch = "arm64" if cputype == 0x0100000C else ("x86-64" if cputype == 0x01000007 else None)
    if arch is None:
        raise PatchError(f"unsupported Mach-O cputype {cputype:#x}")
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
                if data[sect:sect + 16].rstrip(b"\0") == b"__text":
                    addr, sz, offset = struct.unpack_from("<QQI", data, sect + 32)
                    if sz == 0:
                        raise PatchError("__text section is empty")
                    return {
                        "format": "Mach-O",
                        "arch": arch,
                        "text_va": addr,
                        "text_off": offset,
                        "text_size": sz,
                        "rela_dyn": None,
                        "sections": [],
                    }
                sect += 80
        off += size
    raise PatchError("__text section not found")


def _pe_container(data):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise PatchError("bad PE signature")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    arch = {0xAA64: "arm64", 0x8664: "x86-64"}.get(machine)
    if arch is None:
        raise PatchError(f"unsupported PE machine {machine:#x}")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    sect = opt + opt_size
    for _ in range(nsec):
        name = data[sect:sect + 8].rstrip(b"\0")
        if name == b".text":
            vsize, vaddr, _rawsize, rawptr = struct.unpack_from("<IIII", data, sect + 8)
            if vsize == 0:
                raise PatchError(".text section is empty")
            return {
                "format": "PE",
                "arch": arch,
                "text_va": image_base + vaddr,
                "text_off": rawptr,
                "text_size": vsize,
                "rela_dyn": None,
                "sections": [],
            }
        sect += 40
    raise PatchError(".text section not found")


def build_functions(data, container):
    return find_go_region_funcs(data, container, REGION_FUNCS, PatchError)


def patch_region(data, funcs, arch, container=None):
    present = [(sym, funcs[sym]) for sym in REGION_FUNCS if sym in funcs]
    if not present:
        raise PatchError(f"{' / '.join(REGION_FUNCS)}: symbol not found")
    text_off = max(0, container["text_off"]) if container else 0
    sym, fn, reg = evaluate_region_candidates(data, {"arch": arch, "text_off": text_off}, present)
    if not reg.get("ok"):
        checked = ", ".join(s for s, _ in present)
        if reg.get("status") == "ambiguous":
            raise PatchError(f"{checked}: ambiguous free-tier branch match")
        if reg.get("status") == "corrupted_allowed_tiers":
            raise PatchError(f"{checked}: {reg.get('error') or 'allowedTiers modified unexpectedly'}")
        raise PatchError(f"{checked}: present but free-tier branch pattern could not be matched safely")
    bo, st, pbytes = reg["branch_offset"], reg["status"], reg["patched_bytes"]
    if st == "patched":
        return False, f"{sym}: already patched (@ file {bo:#x})"
    data[bo:bo + len(pbytes)] = pbytes
    verify = verify_region_patch(data, arch, sym, fn, reg, text_off=text_off)
    if not verify.get("ok") or verify["branch_offset"] != bo or verify["status"] != "patched":
        raise PatchError(f"{sym}: in-memory verification failed after patching")
    kind = "stub" if reg.get("strategy") == "eligibility-stub" else "branch"
    return True, f"{sym}: patched free-tier {kind} @ file {bo:#x} ({pbytes.hex(' ')})"

def assert_not_official_antigravity(path):
    real_path = os.path.realpath(os.path.abspath(path))
    forbidden_roots = (
        "/Applications/Antigravity.app",
        "/Applications/Antigravity.app.orig",
    )
    for root in forbidden_roots:
        if real_path == root or real_path.startswith(root + "/"):
            raise PatchError(f"Refusing to access official Antigravity bundle: {real_path}")


def is_supported_executable(path):
    try:
        st = os.stat(path)
        if not os.path.isfile(path) or st.st_size < 64:
            return False
        with open(path, "rb") as fh:
            hdr = fh.read(6)
        if len(hdr) < 6:
            return False
        if hdr[:4] == b"\xcf\xfa\xed\xfe":
            return True
        if hdr[:4] == b"\x7fELF" and hdr[4] == 2 and hdr[5] == 1:
            return True
        if hdr[:2] == b"MZ":
            return True
    except OSError:
        return False
    return False


def resolve_homebrew_agy_wrapper(wrapper_path):
    """Resolve Homebrew's known wrapper format without executing shell code."""
    wrapper_dir = os.path.dirname(wrapper_path)
    version_dir = os.path.dirname(wrapper_dir)
    cask_dir = os.path.dirname(version_dir)
    if (os.path.basename(wrapper_path) != "agy"
            or os.path.basename(wrapper_dir) != ".homebrew-command-wrappers"
            or os.path.basename(cask_dir) != "antigravity-cli"
            or os.path.basename(os.path.dirname(cask_dir)) != "Caskroom"):
        return None
    try:
        if not os.path.isfile(wrapper_path) or os.stat(wrapper_path).st_size > 4096:
            return None
        with open(wrapper_path, "r", encoding="utf-8") as fh:
            source = fh.read().strip()
        match = re.fullmatch(
            r'''\#!/bin/(?:bash|sh)\n(?:AGY_CLI_DISABLE_AUTO_UPDATE=(?:"true"|'true'|true)[ \t]+)?'''
            r'''exec[ \t]+(?:"([^"$`\\\r\n]+)"|'([^'\r\n]+)')[ \t]+"\$@"[ \t]*''', source)
        if not match:
            return None
        target = match.group(1) or match.group(2)
        if (not os.path.isabs(target) or os.path.basename(target) != "antigravity"
                or os.path.realpath(os.path.dirname(target)) != version_dir
                or not os.path.exists(target)):
            return None
        return os.path.realpath(target)
    except (OSError, UnicodeError):
        return None


def detect_default_agy_binary():
    home = os.path.expanduser("~")
    candidates = []
    if os.environ.get("AGY_CLI_BIN"):
        candidates.append(os.environ["AGY_CLI_BIN"])
    candidates.extend([
        os.path.join(home, ".local", "bin", "agy"),
        os.path.join(home, ".antigravity", "antigravity", "bin", "agy"),
        os.path.join(home, ".antigravity", "bin", "agy"),
        os.path.join(home, "bin", "agy"),
    ])
    which_agy = shutil.which("agy")
    if which_agy:
        candidates.append(which_agy)
    if sys.platform == "darwin":
        candidates.append("/opt/homebrew/bin/agy")
    candidates.extend(["/usr/local/bin/agy", "/usr/bin/agy"])

    seen = set()
    for cand in candidates:
        absp = os.path.abspath(os.path.expanduser(cand))
        if absp in seen:
            continue
        seen.add(absp)
        if not os.path.exists(absp):
            continue
        realp = os.path.realpath(absp)
        realp = resolve_homebrew_agy_wrapper(realp) or realp
        try:
            assert_not_official_antigravity(realp)
        except PatchError:
            continue
        if is_supported_executable(realp):
            return realp
    return os.path.expanduser("~/.local/bin/agy")


def normalize_codesign_identifier(raw_id, fallback_id=None):
    trimmed = (raw_id or "").strip()
    if not trimmed:
        return fallback_id
    stripped = re.sub(r"-[0-9a-fA-F]{40}$", "", trimmed)
    return stripped or fallback_id


def extract_codesign_identifier(path, fallback_id=None):
    if sys.platform != "darwin":
        return fallback_id
    try:
        res = subprocess.run(["codesign", "-dv", path], capture_output=True, text=True)
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"^Identifier=(.+)$", out, re.MULTILINE)
        if m and m.group(1):
            return normalize_codesign_identifier(m.group(1), fallback_id)
    except OSError:
        pass
    return fallback_id


def resign(path, container_format, identifier=None):
    if sys.platform != "darwin" or container_format != "Mach-O":
        print("[i] non-Mach-O or non-macOS target: no ad-hoc signing step applied")
        return
    cmd = ["codesign", "--force", "--sign", "-"]
    if identifier:
        cmd.extend(["--identifier", identifier])
    cmd.extend(["--options", "runtime", path])
    subprocess.run(cmd, check=True, capture_output=True)
    subprocess.run(["codesign", "--verify", "--verbose=1", path],
                   check=True, capture_output=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None, help="path to agy CLI binary (auto-detected if omitted)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--in-place", action="store_true")
    ap.add_argument("--locate", action="store_true", help="print symbols only")
    args = ap.parse_args()

    src_arg = args.binary if args.binary else detect_default_agy_binary()
    src = os.path.abspath(os.path.expanduser(src_arg))
    assert_not_official_antigravity(src)
    if not os.path.exists(src):
        sys.exit(f"no such file: {src}")
    src_real = os.path.realpath(src)
    src_real = resolve_homebrew_agy_wrapper(src_real) or src_real
    assert_not_official_antigravity(src_real)

    with open(src_real, "rb") as fh:
        data = bytearray(fh.read())
    before = hashlib.sha256(data).hexdigest()

    container = parse_container(bytes(data))
    funcs, go_tva, go_toff, go_src, total_syms = build_functions(bytes(data), container)
    arch = container["arch"]
    print(f"[i] {src_real}\n[i] format={container['format']} arch={arch} "
          f"go_text_va={go_tva:#x} go_text_off={go_toff:#x} ({go_src}) symbols={total_syms}")

    printed_any = False
    for sym in REGION_FUNCS:
        if sym in funcs:
            print(f"[i] {sym} -> va={funcs[sym]['fn_va']:#x} off={funcs[sym]['fn_start']:#x}")
            printed_any = True
    if not printed_any:
        print(f"[i] {' / '.join(REGION_FUNCS)} -> MISSING")

    if args.locate:
        return

    ok, msg = patch_region(data, funcs, arch, container)
    print(("[*] " if ok else "[=] ") + msg)

    after = hashlib.sha256(bytes(data)).hexdigest()
    if args.dry_run:
        if before == after:
            print("[=] dry run: nothing to change")
        else:
            print(f"[*] dry run: {before[:12]} -> {after[:12]}")
        return

    dst = src_real if args.in_place else src + ".patched"
    if before != after:
        assert_not_official_antigravity(dst)
        orig_sign_id = extract_codesign_identifier(src_real, os.path.basename(src_real))
        tmp_dst = f"{dst}.hakimi_tmp_{os.getpid()}"
        try:
            with open(tmp_dst, "wb") as fh:
                fh.write(data)
            os.chmod(tmp_dst, 0o755)
            os.replace(tmp_dst, dst)
            resign(dst, container["format"], orig_sign_id)
        finally:
            if os.path.exists(tmp_dst):
                try:
                    os.unlink(tmp_dst)
                except OSError:
                    pass
        print(f"[*] wrote {dst}\n    sha256 {before[:12]} -> {after[:12]}")
    else:
        print("[=] binary already up to date")


if __name__ == "__main__":
    try:
        main()
    except PatchError as exc:
        sys.exit(f"error: {exc}")
