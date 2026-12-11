'use strict';
/**
 * Remote SSH Integration Engine for 哈基米.app
 * - Adaptive Linux ELF64 (x86-64 & arm64) Region Unlock (ValidateAndOnboardAccount)
 * - Bootstrap script decorator for dist/remote/bootstrapScript.js (auto-patches remote language_server)
 * - In-memory SSH remote session registry & Electron session-routed Connect RPC transport
 *
 * Strictly read-only toward official Antigravity.app; zero System Prompt modifications.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const {
  REGION_FUNC_CANDIDATES,
  isCheckFreeTierFn,
  sha256Buffer,
  readCString,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
  selectRegionUnlockWithStubFallback,
} = require('./binary-utils');

const TARGET_REGION_FUNC = 'authclient.ValidateAndOnboardAccount';
const TARGET_REGION_FUNCS = REGION_FUNC_CANDIDATES;
const FREE_TIE_BYTES = Buffer.from('667265652d746965', 'hex'); // "free-tie" LE

// ============================================================================
// 1. Pure Node.js Linux ELF64 (x86-64 & arm64) Adaptive Region Analyzer & Patcher
// ============================================================================

function parseElf64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error('目标文件过小，非有效 ELF64 可执行文件');
  }
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    throw new Error('非 ELF 二进制文件');
  }
  if (buf[4] !== 2 || buf[5] !== 1) {
    throw new Error(`仅支持 64-bit 小端 ELF (class=${buf[4]}, data=${buf[5]})`);
  }
  const eMachine = buf.readUInt16LE(18);
  const arch = eMachine === 62 ? 'x86-64' : eMachine === 183 ? 'arm64' : null;
  if (!arch) {
    throw new Error(`不支持的 ELF 架构 e_machine=${eMachine}`);
  }
  const eShoff = Number(buf.readBigUInt64LE(40));
  const eShentsize = buf.readUInt16LE(58);
  const eShnum = buf.readUInt16LE(60);
  const eShstrndx = buf.readUInt16LE(62);
  if (!eShoff || eShentsize < 64 || eShnum === 0 || eShstrndx >= eShnum) {
    throw new Error('ELF 缺少有效的 Section Header 表');
  }
  const shstrEntryOff = eShoff + eShstrndx * eShentsize;
  if (shstrEntryOff + 64 > buf.length) {
    throw new Error('ELF shstrtab 表项越界');
  }
  const shstrOff = Number(buf.readBigUInt64LE(shstrEntryOff + 24));
  const sections = [];
  const byName = Object.create(null);

  for (let i = 0; i < eShnum; i++) {
    const off = eShoff + i * eShentsize;
    if (off + 64 > buf.length) break;
    const shName = buf.readUInt32LE(off);
    const shType = buf.readUInt32LE(off + 4);
    const shAddr = Number(buf.readBigUInt64LE(off + 16));
    const shOffset = Number(buf.readBigUInt64LE(off + 24));
    const shSize = Number(buf.readBigUInt64LE(off + 32));
    const name = readCString(buf, shstrOff + shName, 256);
    const sec = { name, type: shType, addr: shAddr, offset: shOffset, size: shSize };
    sections.push(sec);
    if (name && !byName[name]) byName[name] = sec;
  }

  const textSec = byName['.text'];
  if (!textSec || textSec.size <= 0) {
    throw new Error('ELF 中未找到 .text 段');
  }

  return {
    format: 'ELF64',
    arch,
    textVA: textSec.addr,
    textOff: textSec.offset,
    textSize: textSec.size,
    relaDyn: byName['.rela.dyn'] || null,
    sections,
    byName,
  };
}

function fileOffToVA(elf, fileOff) {
  for (const sec of elf.sections) {
    if (sec.size > 0 && sec.addr > 0 && fileOff >= sec.offset && fileOff < sec.offset + sec.size) {
      return sec.addr + (fileOff - sec.offset);
    }
  }
  return fileOff;
}

function resolveElfGoTextBase(buf, elf, pclnOff, textStartFromHeader) {
  const { textVA, textOff, textSize } = elf;
  if (
    Number.isFinite(textStartFromHeader) &&
    textStartFromHeader >= textVA &&
    textStartFromHeader < textVA + textSize
  ) {
    return {
      goTextVA: textStartFromHeader,
      goTextOff: textOff + (textStartFromHeader - textVA),
      source: 'pclntab_header',
    };
  }

  // PIE Go ELF binaries leave pcHeader.textStart == 0 and store runtime.text via .rela.dyn in firstmoduledata
  if (elf.relaDyn && elf.relaDyn.size >= 24) {
    const pclnVA = fileOffToVA(elf, pclnOff);
    const needle = Buffer.alloc(8);
    needle.writeBigUInt64LE(BigInt(pclnVA), 0);
    const rOff = elf.relaDyn.offset;
    const rEnd = Math.min(buf.length, rOff + elf.relaDyn.size);

    let pos = rOff;
    while (pos < rEnd) {
      const hit = buf.indexOf(needle, pos);
      if (hit < 0 || hit >= rEnd) break;
      pos = hit + 8;
      if ((hit - rOff) % 24 !== 16) continue;
      const moddataVA = Number(buf.readBigUInt64LE(hit - 16));
      const candidates = new Map();
      const scanRange = (start, end) => {
        for (let p = start; p + 24 <= end; p += 24) {
          const ro = Number(buf.readBigUInt64LE(p));
          if (ro >= moddataVA && ro < moddataVA + 0x160) {
            const ra = Number(buf.readBigInt64LE(p + 16));
            if (ra >= textVA && ra < textVA + textSize) {
              candidates.set(ra, (candidates.get(ra) || 0) + 1);
            }
          }
        }
      };
      const winStart = Math.max(rOff, hit - 16 - 24 * 64);
      const winEnd = Math.min(rEnd, hit - 16 + 24 * 128);
      scanRange(winStart, winEnd);
      if (candidates.size === 0) {
        scanRange(rOff, rEnd);
      }
      if (candidates.size > 0) {
        let bestVA = null;
        let bestCount = -1;
        for (const [va, cnt] of candidates.entries()) {
          if (cnt > bestCount || (cnt === bestCount && va < bestVA)) {
            bestVA = va;
            bestCount = cnt;
          }
        }
        return {
          goTextVA: bestVA,
          goTextOff: textOff + (bestVA - textVA),
          source: 'rela_firstmoduledata',
        };
      }
    }
  }

  return {
    goTextVA: textVA,
    goTextOff: textOff,
    source: 'text_section_start',
  };
}

function findElfGoFunctions(buf, elf, targetSuffixes, options = {}) {
  const minLC = elf.arch === 'arm64' ? 0x04 : 0x01;
  return scanGopclntabBySuffix(buf, targetSuffixes, {
    minLC,
    maxNfunc: options.maxNfunc ?? 5000000,
    resolveBase: (pclnOff, textStart) => resolveElfGoTextBase(buf, elf, pclnOff, textStart),
  });
}

function decodeX64CondOrJmp(buf, off, fnEnd, jccOp) {
  if (off + 2 > fnEnd) return null;
  const b0 = buf[off];
  const b1 = buf[off + 1];
  const shortOp = jccOp - 0x10;
  if (b0 === 0x0f && b1 === jccOp && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    const patched = Buffer.alloc(6);
    patched[0] = 0x90;
    patched[1] = 0xe9;
    patched.writeInt32LE(rel32, 2);
    return { len: 6, state: 'unpatched', target: off + 6 + rel32, patched };
  }
  if (b0 === 0x90 && b1 === 0xe9 && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    return { len: 6, state: 'patched', target: off + 6 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === 0xe9 && off + 6 <= fnEnd && buf[off + 5] === 0x90) {
    const rel32 = buf.readInt32LE(off + 1);
    return { len: 6, state: 'patched', target: off + 5 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === shortOp) {
    const rel8 = buf.readInt8(off + 1);
    return { len: 2, state: 'unpatched', target: off + 2 + rel8, patched: Buffer.from([0xeb, buf[off + 1]]) };
  }
  if (b0 === 0xeb) {
    const rel8 = buf.readInt8(off + 1);
    return { len: 2, state: 'patched', target: off + 2 + rel8, patched: Buffer.from(buf.subarray(off, off + 2)) };
  }
  return null;
}

function skipX64AlignNops(buf, off, limit, allowSingle90 = false) {
  let pos = off;
  while (pos < limit) {
    let p = pos;
    let has66 = false;
    while (p < limit && buf[p] === 0x66) {
      has66 = true;
      p++;
    }
    if (p < limit && buf[p] === 0x90 && (has66 || allowSingle90)) {
      pos = p + 1;
      continue;
    }
    if (p + 2 < limit && buf[p] === 0x0f && buf[p + 1] === 0x1f) {
      const modrm = buf[p + 2];
      const mod = (modrm >> 6) & 3;
      const rm = modrm & 7;
      const len = 3 + (mod !== 3 && rm === 4 ? 1 : 0) + (mod === 1 ? 1 : mod === 2 ? 4 : 0);
      if (p + len <= limit) {
        pos = p + len;
        continue;
      }
    }
    break;
  }
  return pos;
}

function isX64EarlyReturnNil(buf, pos, fnEnd) {
  if (!Number.isInteger(pos) || pos < 0 || pos >= fnEnd) return false;
  const limit = Math.min(fnEnd, pos + 0x20);
  let i = pos;
  let hasZeroEax = false;
  while (i < limit) {
    const b0 = buf[i];
    if (b0 === 0xc3) return hasZeroEax;
    if (b0 === 0xc9 || b0 === 0x5d || b0 === 0x90) {
      i += 1;
    } else if (b0 === 0x66 && i + 1 < limit && buf[i + 1] === 0x90) {
      i += 2;
    } else if ((b0 === 0x31 || b0 === 0x33) && i + 1 < limit && buf[i + 1] === 0xc0) {
      hasZeroEax = true;
      i += 2;
    } else if (b0 === 0xb8 && i + 5 <= limit && buf.readUInt32LE(i + 1) === 0) {
      hasZeroEax = true;
      i += 5;
    } else if (b0 === 0x48 && i + 4 <= limit && buf[i + 1] === 0x83 && buf[i + 2] === 0xc4) {
      i += 4;
    } else if (b0 === 0x48 && i + 7 <= limit && buf[i + 1] === 0x81 && buf[i + 2] === 0xc4) {
      i += 7;
    } else if (b0 === 0x48 && i + 5 <= limit && buf[i + 1] === 0x8b && buf[i + 2] === 0x6c && buf[i + 3] === 0x24) {
      i += 5;
    } else if (b0 === 0x48 && i + 8 <= limit && buf[i + 1] === 0x8b && buf[i + 2] === 0xac && buf[i + 3] === 0x24) {
      i += 8;
    } else {
      return false;
    }
  }
  return false;
}

function matchX64CmpR(buf, q) {
  if (buf[q] === 0x80 && (buf[q + 1] & 0xf8) === 0x78 && buf[q + 2] === 0x08 && buf[q + 3] === 0x72) return q + 4;
  if (buf[q] === 0x80 && buf[q + 1] === 0x7c && buf[q + 3] === 0x08 && buf[q + 4] === 0x72) return q + 5;
  return -1;
}

function findX64LoopExits(buf, loopTop, limitOff, minDest, fnEnd) {
  const exits = [];
  const end = Math.min(limitOff, loopTop + 0x48) - 2;
  for (let r = loopTop; r < end; r++) {
    let dest = null;
    if (buf[r] === 0x0f && buf[r + 1] >= 0x80 && buf[r + 1] <= 0x8f && r + 6 <= fnEnd) {
      dest = r + 6 + buf.readInt32LE(r + 2);
    } else if (buf[r] >= 0x70 && buf[r] <= 0x7f) {
      dest = r + 2 + buf.readInt8(r + 1);
    }
    if (dest !== null && dest >= minDest && dest < fnEnd) exits.push(dest);
  }
  return exits;
}

function buildX64RegionResult(buf, fnName, fnStart, fnEnd, cmpOffset, jOff, jLen, state, targetOffset, patched, allowedCount, hasFreeTieConst) {
  return {
    ok: true,
    arch: 'x86-64',
    status: state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset,
    branchOffset: jOff,
    branchLength: jLen,
    targetOffset,
    currentBytes: Buffer.from(buf.subarray(jOff, jOff + jLen)),
    patchedBytes: patched,
    allowedTiersCount: allowedCount,
    hasFreeTieConst,
  };
}

function analyzeX64RegionInRange(buf, fnStart, fnEnd, fnName) {
  const hasFreeTieConst = buf.indexOf(FREE_TIE_BYTES, fnStart) >= fnStart && buf.indexOf(FREE_TIE_BYTES, fnStart) < fnEnd;
  const checkFn = isCheckFreeTierFn(fnName);
  const candidates = [];
  const forwardLoops = [];
  const seenJOff = new Set();

  for (let p = fnStart; p < fnEnd - 24; p++) {
    let cmpLen = 0;
    if ((buf[p] === 0x48 || buf[p] === 0x49) && buf[p + 1] === 0x83 && (buf[p + 2] & 0xf8) === 0xf8 && buf[p + 3] === 0x09) {
      cmpLen = 4;
    } else if (buf[p] === 0x83 && (buf[p + 1] & 0xf8) === 0xf8 && buf[p + 2] === 0x09 && !(p > fnStart && (buf[p - 1] === 0x48 || buf[p - 1] === 0x49))) {
      cmpLen = 3;
    } else {
      continue;
    }

    const jOff = p + cmpLen;
    if (seenJOff.has(jOff)) continue;
    const br = decodeX64CondOrJmp(buf, jOff, fnEnd, 0x85);
    if (!br) continue;

    const afterBr = jOff + br.len;
    const freeIdx = buf.indexOf(FREE_TIE_BYTES, afterBr);
    if (freeIdx < 0 || freeIdx > afterBr + 16) continue;

    // 1.5.28+ forward-skip "free-tier" check inside checkFreeTierEligibility
    if (checkFn && br.state === 'unpatched' && br.target > afterBr && br.target <= Math.min(fnEnd - 2, p + 0x60)) {
      const F = br.target;
      let loopBack = null;
      let loopAfter = null;
      for (let q = freeIdx + 8; q < Math.min(fnEnd - 6, F); q++) {
        let nextQ = matchX64CmpR(buf, q);
        if (nextQ < 0 || nextQ + 2 > fnEnd) continue;
        nextQ = skipX64AlignNops(buf, nextQ, Math.min(fnEnd, F), true);
        if (nextQ + 2 > fnEnd) continue;
        const jeT = buf[nextQ] === 0x0f && buf[nextQ + 1] === 0x84 && nextQ + 6 <= fnEnd
          ? nextQ + 6 + buf.readInt32LE(nextQ + 2)
          : buf[nextQ] === 0x74 ? nextQ + 2 + buf.readInt8(nextQ + 1) : null;
        const jneF = buf[nextQ] === 0x0f && buf[nextQ + 1] === 0x85 && nextQ + 6 <= fnEnd
          ? nextQ + 6 + buf.readInt32LE(nextQ + 2)
          : buf[nextQ] === 0x75 ? nextQ + 2 + buf.readInt8(nextQ + 1) : null;
        for (let r = F; r <= Math.min(fnEnd - 2, F + 0x18); r++) {
          let bt = null;
          let bend = null;
          if (buf[r] === 0xe9 && r + 5 <= fnEnd) {
            bt = r + 5 + buf.readInt32LE(r + 1);
            bend = r + 5;
          } else if (buf[r] === 0xeb && r + 2 <= fnEnd) {
            bt = r + 2 + buf.readInt8(r + 1);
            bend = r + 2;
          }
          if (bt !== null && ((jeT !== null && jeT >= fnStart && jeT < p && bt === jeT) || (jneF === F && bt >= fnStart && bt < p))) {
            loopBack = bt;
            loopAfter = bend;
            break;
          }
        }
        if (loopBack !== null) break;
      }
      if (loopBack !== null) {
        const exits = findX64LoopExits(buf, loopBack, p, loopAfter, fnEnd);
        if (exits.length > 0) {
          seenJOff.add(jOff);
          forwardLoops.push(Math.min(...exits));
        }
      }
      continue;
    }

    let tailEnd = null;
    let loopTop = null;
    for (let q = freeIdx + 8; q < Math.min(fnEnd - 6, freeIdx + 0x30); q++) {
      const nextQ = matchX64CmpR(buf, q);
      if (nextQ < 0 || nextQ + 2 > fnEnd) continue;
      let tTarget = null;
      let tEnd = null;
      if (buf[nextQ] === 0x0f && buf[nextQ + 1] === 0x85 && nextQ + 6 <= fnEnd) {
        tTarget = nextQ + 6 + buf.readInt32LE(nextQ + 2);
        tEnd = nextQ + 6;
      } else if (buf[nextQ] === 0x75) {
        tTarget = nextQ + 2 + buf.readInt8(nextQ + 1);
        tEnd = nextQ + 2;
      }
      if (tTarget !== null && tTarget >= fnStart && tTarget < p) {
        loopTop = tTarget;
        tailEnd = tEnd;
        break;
      }
    }
    if (tailEnd === null || loopTop === null) continue;

    const exits = findX64LoopExits(buf, loopTop, p, tailEnd, fnEnd);
    if (exits.length === 0) continue;

    const immediateBreakTarget = tailEnd + 2 <= fnEnd && buf[tailEnd] === 0xeb
      ? tailEnd + 2 + buf.readInt8(tailEnd + 1)
      : tailEnd + 5 <= fnEnd && buf[tailEnd] === 0xe9 ? tailEnd + 5 + buf.readInt32LE(tailEnd + 1) : null;
    const isBreakOnly = immediateBreakTarget !== null && exits.includes(immediateBreakTarget);
    const isAllowedExit = isBreakOnly || isX64EarlyReturnNil(buf, immediateBreakTarget ?? tailEnd, fnEnd);
    const hasMatchBody = !isAllowedExit && br.target === loopTop && exits.some((d) => d > tailEnd + 0x10);

    seenJOff.add(jOff);
    candidates.push({ p, jOff, jLen: br.len, state: br.state, target: br.target, patched: br.patched, hasMatchBody, isAllowedExit });
  }

  const ineligible = candidates.filter((c) => c.hasMatchBody);
  const allowed = candidates.filter((c) => c.isAllowedExit && !c.hasMatchBody);

  if (ineligible.length === 0 && forwardLoops.length > 0 && checkFn) {
    if (forwardLoops.length > 1) {
      return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, error: `在 ${fnName} 中命中 ${forwardLoops.length} 处 x86-64 前向 free-tier 候选循环` };
    }
    const loopEnd = forwardLoops[0];
    const gates = [];
    const seenGate = new Set();
    for (let q = loopEnd; q < Math.min(fnEnd - 5, loopEnd + 0x120); q++) {
      if ((buf[q] !== 0x48 && buf[q] !== 0x4d) || buf[q + 1] !== 0x85) continue;
      const modrm = buf[q + 2];
      if ((modrm & 0xc0) !== 0xc0 || ((modrm >> 3) & 7) !== (modrm & 7)) continue;
      let jOff = q + 3;
      let br = decodeX64CondOrJmp(buf, jOff, fnEnd, 0x84);
      if (!br) {
        jOff = skipX64AlignNops(buf, jOff, Math.min(fnEnd, jOff + 16), false);
        br = decodeX64CondOrJmp(buf, jOff, fnEnd, 0x84);
      }
      if (!br || seenGate.has(jOff) || br.target <= jOff + br.len + 0x10 || br.target >= fnEnd) continue;
      if (!isX64EarlyReturnNil(buf, br.target, fnEnd)) continue;
      seenGate.add(jOff);
      gates.push({ q, jOff, jLen: br.len, state: br.state, target: br.target, patched: br.patched });
    }
    if (gates.length > 1) {
      return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, error: `在 ${fnName} 中命中 ${gates.length} 处 x86-64 selected-tier 门控候选分支` };
    }
    if (gates.length === 1) {
      if (allowed.some((c) => c.state !== 'unpatched')) {
        return { ok: false, status: 'corrupted_allowed_tiers', code: 'ALLOWED_TIERS_MODIFIED', fnName, error: '检测到 allowedTiers 循环被意外修改' };
      }
      const g = gates[0];
      return buildX64RegionResult(buf, fnName, fnStart, fnEnd, g.q, g.jOff, g.jLen, g.state, g.target, g.patched, allowed.length, hasFreeTieConst);
    }
  }

  if (ineligible.length === 0) {
    return { ok: false, status: 'pattern_missing', code: 'PATTERN_NOT_FOUND', fnName, hasFreeTieConst, allowedTiersCount: allowed.length, error: '未找到 x86-64 free-tier 地区限制分支' };
  }
  if (ineligible.length > 1) {
    return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, error: `在 ${fnName || 'ValidateAndOnboardAccount'} 中命中 ${ineligible.length} 处 x86-64 候选分支` };
  }
  if (allowed.some((c) => c.state !== 'unpatched')) {
    return { ok: false, status: 'corrupted_allowed_tiers', code: 'ALLOWED_TIERS_MODIFIED', fnName, error: '检测到 allowedTiers 循环被意外修改' };
  }

  const hit = ineligible[0];
  return buildX64RegionResult(buf, fnName, fnStart, fnEnd, hit.p, hit.jOff, hit.jLen, hit.state, hit.target, hit.patched, allowed.length, hasFreeTieConst);
}

function analyzeElfRegionUnlock(filePathOrBuf) {
  const buf = Buffer.isBuffer(filePathOrBuf) ? filePathOrBuf : fs.readFileSync(String(filePathOrBuf));
  const sha256 = sha256Buffer(buf);
  let elf;
  try {
    elf = parseElf64(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_ELF', sha256, error: e.message };
  }
  const goInfo = findElfGoFunctions(buf, elf, TARGET_REGION_FUNCS);
  if (!goInfo.foundPcln) {
    return { ok: false, status: 'pclntab_missing', code: 'PCLNTAB_NOT_FOUND', sha256, error: '找不到 Go .gopclntab 符号表' };
  }
  const candidateFns = TARGET_REGION_FUNCS
    .filter((suffix) => Boolean(goInfo.funcs[suffix]))
    .map((suffix) => ({ suffix, fn: goInfo.funcs[suffix] }));
  if (candidateFns.length === 0) {
    return { ok: false, status: 'symbol_missing', code: 'SYMBOL_NOT_FOUND', sha256, error: `找不到 ${TARGET_REGION_FUNCS.join(' / ')}` };
  }
  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(elf.textOff, fn.fnStart);
    const fnEnd = Math.min(buf.length, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: { ok: false, status: 'pattern_missing', code: 'FUNCTION_TOO_SMALL', fnName: fn.name, error: '函数体过短' },
      };
    }
    const res =
      elf.arch === 'arm64'
        ? analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name)
        : analyzeX64RegionInRange(buf, fnStart, fnEnd, fn.name);
    return { suffix, result: res };
  });
  const res = selectRegionUnlockWithStubFallback(buf, candidateResults, candidateFns, {
    minOff: elf.textOff,
    arch: elf.arch,
  });
  return { ...res, format: 'ELF64', goTextSource: goInfo.goTextSource, sha256 };
}

function patchElfBuffer(inputBuf) {
  const buf = Buffer.from(inputBuf);
  const reg = analyzeElfRegionUnlock(buf);
  let regionResult = reg;
  let modified = false;

  if (reg.ok && reg.status === 'unpatched') {
    if (
      !Buffer.isBuffer(reg.patchedBytes) ||
      reg.patchedBytes.length === 0 ||
      !Number.isInteger(reg.branchOffset) ||
      reg.branchOffset < 0 ||
      reg.branchOffset + reg.patchedBytes.length > buf.length ||
      (Buffer.isBuffer(reg.currentBytes) &&
        reg.currentBytes.length === reg.patchedBytes.length &&
        !buf.subarray(reg.branchOffset, reg.branchOffset + reg.currentBytes.length).equals(reg.currentBytes))
    ) {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_SITE_CHANGED', error: 'ELF 地区分支指令与分析结果不一致，停止写入' },
      };
    }
    reg.patchedBytes.copy(buf, reg.branchOffset);
    const verified = analyzeElfRegionUnlock(buf);
    if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== reg.branchOffset) {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: 'ELF 地区补丁内存校验失败，未写入磁盘' },
      };
    }
    regionResult = { ...reg, status: 'patched', changed: true, sha256: verified.sha256 };
    modified = true;
  } else if (reg.ok) {
    regionResult = { ...reg, changed: false };
  }

  return {
    ok: Boolean(regionResult?.ok),
    modified,
    buffer: buf,
    region: regionResult,
  };
}

function patchElfBinaryFile(filePath) {
  const target = path.resolve(String(filePath || ''));
  if (!target || !fs.existsSync(target)) {
    return { ok: false, error: `找不到目标 ELF 文件: ${filePath}` };
  }
  const input = fs.readFileSync(target);
  const res = patchElfBuffer(input);
  if (res.modified) {
    const tmpPath = `${target}.hakimi_tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, res.buffer);
    fs.chmodSync(tmpPath, 0o755);
    fs.renameSync(tmpPath, target);
  }
  return {
    ok: res.ok,
    modified: res.modified,
    region: res.region,
  };
}

// ============================================================================
// 2. Embedded Self-Contained Python3 Remote ELF64 Region Patcher & Bootstrap Decorator
// ============================================================================

const REGION_UNLOCK_CORE_PY_PATH = path.join(__dirname, 'region-unlock-core.py');

function getRemotePythonPatcherSource() {
  const core = fs.readFileSync(REGION_UNLOCK_CORE_PY_PATH, 'utf8').trimEnd();
  return `import json, os, struct, sys

${core}

def main():
    args = sys.argv[1:]
    analyze_only = "--analyze" in args
    pos = [a for a in args if a != "--analyze"]
    bin_path = pos[0]
    with open(bin_path, "rb") as f:
        data = bytearray(f.read())
    container = parse_elf64_container(data)
    arch = container["arch"]
    funcs, _tva, _toff, _src, _nfunc = find_go_region_funcs(data, container, REGION_FUNCS)
    present = [(t, funcs[t]) for t in REGION_FUNCS if t in funcs]
    if not present:
        raise RuntimeError("ValidateAndOnboardAccount / checkFreeTierEligibility not found")
    sym, fn, reg = evaluate_region_candidates(data, container, present)
    if not reg.get("ok"):
        raise RuntimeError(reg.get("error") or "region free-tier branch not found")
    reg_off, reg_st, reg_bytes = reg["branch_offset"], reg["status"], reg["patched_bytes"]
    changed = False
    if not analyze_only and reg_st == "unpatched":
        data[reg_off:reg_off + len(reg_bytes)] = reg_bytes
        verify = verify_region_patch(data, arch, sym, fn, reg, text_off=max(0, container["text_off"]))
        if not verify.get("ok") or verify["branch_offset"] != reg_off or verify["status"] != "patched":
            raise RuntimeError(verify.get("error") or "region patch verification failed")
        changed = True
    if not analyze_only and changed:
        tmp_path = f"{bin_path}.hakimi_tmp.{os.getpid()}"
        with open(tmp_path, "wb") as tf:
            tf.write(data)
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, bin_path)
    print(json.dumps({
        "ok": True,
        "arch": arch,
        "analyzeOnly": analyze_only,
        "region": {
            "status": "patched" if (not analyze_only) else reg_st,
            "strategy": reg.get("strategy", "branch-bypass"),
            "offset": hex(reg_off),
        },
        "changed": changed,
    }))

if __name__ == "__main__":
    main()
`;
}

const BASE64_ONLY_RE = /^[A-Za-z0-9+/=]+$/;
const SAFE_FP_RE = /^[a-f0-9]{6,32}$/i;
const REMOTE_SWAP_TTL_MS = 120000;
const REMOTE_LAST_RESULT_TTL_MS = 180000;

function buildRemoteAccountSwapHookShell(swap) {
  if (!swap || !swap.tokenJsonB64 || !BASE64_ONLY_RE.test(swap.tokenJsonB64)) {
    throw new Error('无效的远端账号切换凭据编码');
  }
  const fp = SAFE_FP_RE.test(String(swap.tokenFingerprint || ''))
    ? String(swap.tokenFingerprint).toLowerCase()
    : 'unknown';

  // POSIX sh compatible (dash/bash/ash), strict `set -u` safe, ZERO writes to stdout,
  // ZERO secrets in process argv (decoded strictly through shell builtin printf -> stdin).
  return `
# --- Hakimi Remote SSH One-Shot Account Cold Swap ---
hakimi_tok_b64='${swap.tokenJsonB64}'
hakimi_tok_fp='${fp}'
hakimi_agy_pid=

hakimi_remote_agy_cli_running() {
  hakimi_agy_pid=
  if [ -n "\${HAKIMI_TEST_PROC_ROOT:-}" ] || [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_proc_root="\${HAKIMI_TEST_PROC_ROOT:-/proc}"
    for hakimi_p in "$hakimi_proc_root"/[0-9]*; do
      [ -r "$hakimi_p/cmdline" ] || continue
      hakimi_pid=\${hakimi_p##*/}
      [ "$hakimi_pid" != "$$" ] || continue
      hakimi_cmd=$({ tr '\\000' ' ' <"$hakimi_p/cmdline"; } 2>/dev/null) || continue
      [ -n "$hakimi_cmd" ] || continue
      hakimi_argv0=\${hakimi_cmd%% *}
      case \${hakimi_argv0##*/} in
        agy)
          hakimi_agy_pid=$hakimi_pid
          return 0
          ;;
      esac
      case " $hakimi_cmd " in
        *" --app_data_dir antigravity-cli "*|*" --app_data_dir=antigravity-cli "*)
          hakimi_agy_pid=$hakimi_pid
          return 0
          ;;
      esac
    done
    return 1
  fi
  # macOS BSD ps fallback when /proc is absent
  hakimi_ps_out=$(ps -eo pid=,args= 2>/dev/null </dev/null) || return 1
  hakimi_old_ifs=$IFS
  IFS='
'
  for hakimi_line in $hakimi_ps_out; do
    IFS=$hakimi_old_ifs
    hakimi_trimmed=\${hakimi_line#"\${hakimi_line%%[! ]*}"}
    hakimi_pid=\${hakimi_trimmed%% *}
    case $hakimi_pid in ''|*[!0-9]*) continue ;; esac
    [ "$hakimi_pid" != "$$" ] || continue
    hakimi_cmd=\${hakimi_trimmed#"$hakimi_pid"}
    hakimi_cmd=\${hakimi_cmd#"\${hakimi_cmd%%[! ]*}"}
    [ -n "$hakimi_cmd" ] || continue
    hakimi_argv0=\${hakimi_cmd%% *}
    case \${hakimi_argv0##*/} in
      agy)
        hakimi_agy_pid=$hakimi_pid
        return 0
        ;;
    esac
    case " $hakimi_cmd " in
      *" --app_data_dir antigravity-cli "*|*" --app_data_dir=antigravity-cli "*)
        hakimi_agy_pid=$hakimi_pid
        return 0
        ;;
    esac
  done
  IFS=$hakimi_old_ifs
  return 1
}

hakimi_check_remote_agy_cli() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ] && command -v hakimi_darwin_read_hub_disc >/dev/null 2>&1; then
    if hakimi_darwin_read_hub_disc; then
      hakimi_tok_b64=''
      unset hakimi_tok_b64
      agy_fail UNKNOWN "HAKIMI_REMOTE_DARWIN_DESKTOP_NO_SWAP:$agy_dpid"
    fi
  fi
  if hakimi_remote_agy_cli_running; then
    hakimi_tok_b64=''
    unset hakimi_tok_b64
    agy_fail UNKNOWN "HAKIMI_REMOTE_AGY_CLI_RUNNING:$hakimi_agy_pid"
  fi
}

hakimi_write_remote_token() {
  hakimi_check_remote_agy_cli
  hakimi_log="\${agy_datadir:-/tmp}/hakimi-patch.log"
  mkdir -p "\${agy_datadir:-/tmp}" 2>/dev/null || true
  hakimi_gem_dir="$HOME/.gemini"
  mkdir -p "$hakimi_gem_dir" 2>>"$hakimi_log" || {
    hakimi_tok_b64=''
    unset hakimi_tok_b64
    agy_fail UNKNOWN "HAKIMI_REMOTE_SWAP_WRITE_FAILED:cannot create $hakimi_gem_dir"
  }
  chmod 700 "$hakimi_gem_dir" 2>/dev/null || true
  hakimi_tok_file="$hakimi_gem_dir/jetski-standalone-oauth-token"
  hakimi_tok_tmp="$hakimi_gem_dir/.jetski-standalone-oauth-token.hakimi.$$"
  rm -f "$hakimi_tok_tmp" 2>/dev/null || true
  if printf '%s' "$hakimi_tok_b64" | base64 -d >"$hakimi_tok_tmp" 2>>"$hakimi_log" ||
     printf '%s' "$hakimi_tok_b64" | base64 -D >"$hakimi_tok_tmp" 2>>"$hakimi_log" ||
     (command -v python3 >/dev/null 2>&1 && printf '%s' "$hakimi_tok_b64" | python3 -c 'import base64,sys; open(sys.argv[1],"wb").write(base64.b64decode(sys.stdin.read()))' "$hakimi_tok_tmp" 2>>"$hakimi_log"); then
    hakimi_first_ch=$(LC_ALL=C tr -d ' \\t\\r\\n' <"$hakimi_tok_tmp" 2>/dev/null | dd bs=1 count=1 2>/dev/null) || hakimi_first_ch=
    if [ -s "$hakimi_tok_tmp" ] && [ "$hakimi_first_ch" = '{' ] &&
       chmod 600 "$hakimi_tok_tmp" 2>>"$hakimi_log" &&
       mv -f "$hakimi_tok_tmp" "$hakimi_tok_file" 2>>"$hakimi_log"; then
      hakimi_xdg_cfg="\${XDG_CONFIG_HOME:-$HOME/.config}"
      rm -f "$hakimi_xdg_cfg/Antigravity/credential-user-scope" 2>/dev/null || true
      if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
        rm -f "$HOME/Library/Application Support/Antigravity/credential-user-scope" 2>/dev/null || true
      fi
      rm -f "$hakimi_gem_dir/cache/antigravity-keyring-unavailable" 2>/dev/null || true
      printf '[hakimi-account] swapped remote token (fp=%s)\\n' "$hakimi_tok_fp" >>"$hakimi_log" 2>&1
      hakimi_tok_b64=''
      unset hakimi_tok_b64
      return 0
    fi
  fi
  rm -f "$hakimi_tok_tmp" 2>/dev/null || true
  hakimi_tok_b64=''
  unset hakimi_tok_b64
  agy_fail UNKNOWN "HAKIMI_REMOTE_SWAP_WRITE_FAILED:failed to write remote oauth token file"
}

agy_start() {
  hakimi_write_remote_token
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    hakimi_darwin_prefer_hub=0
    hakimi_darwin_mode='ssh'
  fi
  AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
  export AGY_CLI_FORCE_FILE_TOKEN_STORAGE
  hakimi_orig_agy_start
}
`;
}

function buildDarwinRemoteSupportShell(origFns = {}, options = {}) {
  const hasSwap = Boolean(options && options.swap);
  const blocks = [];

  blocks.push(`
# --- Hakimi Remote SSH macOS (Darwin) Target Support ---
hakimi_is_darwin=0
hakimi_darwin_mode=''
hakimi_darwin_bin=''
hakimi_darwin_hub_disc=''
hakimi_darwin_prefer_hub=1

hakimi_proc_cmdline() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    ps -p "$1" -o args= 2>/dev/null </dev/null
    return $?
  fi
  tr '\\000' ' ' <"/proc/$1/cmdline" 2>/dev/null
}

hakimi_darwin_bin_ok() {
  [ "\${agy_binchk:-1}" = 1 ] || return 0
  [ -f "$1" ] && [ -x "$1" ] || return 1
  hakimi_m=$(od -An -tu1 -N4 "$1" 2>/dev/null </dev/null) || return 1
  set -- $hakimi_m
  [ "$#" -eq 4 ] || return 1
  case "$1.$2.$3.$4" in
    207.250.237.254|254.237.250.207|202.254.186.190|190.186.254.202|202.254.186.191|191.186.254.202) return 0 ;;
    *) return 1 ;;
  esac
}

hakimi_darwin_find_bin() {
  hakimi_darwin_bin=''
  if [ -n "\${agy_serverpath:-}" ]; then
    hakimi_darwin_bin=$agy_serverpath
    return 0
  fi
  if [ -n "\${HAKIMI_DARWIN_LS_CANDIDATES:-}" ]; then
    hakimi_old_ifs=$IFS
    IFS=':'
    for hakimi_cand in $HAKIMI_DARWIN_LS_CANDIDATES; do
      IFS=$hakimi_old_ifs
      if [ -n "$hakimi_cand" ] && [ -f "$hakimi_cand" ] && [ -x "$hakimi_cand" ] && hakimi_darwin_bin_ok "$hakimi_cand"; then
        hakimi_darwin_bin=$hakimi_cand
        return 0
      fi
    done
    IFS=$hakimi_old_ifs
    return 1
  fi
  for hakimi_cand in \
    "/Applications/哈基米.app/Contents/Resources/bin/language_server" \
    "$HOME/Applications/哈基米.app/Contents/Resources/bin/language_server" \
    "/Applications/Antigravity.app/Contents/Resources/bin/language_server" \
    "$HOME/Applications/Antigravity.app/Contents/Resources/bin/language_server"; do
    if [ -f "$hakimi_cand" ] && [ -x "$hakimi_cand" ] && hakimi_darwin_bin_ok "$hakimi_cand"; then
      hakimi_darwin_bin=$hakimi_cand
      return 0
    fi
  done
  return 1
}

hakimi_darwin_is_hub_pid() {
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$1" 2>/dev/null || return 1
  hakimi_hc=$(hakimi_proc_cmdline "$1") || { kill -0 "$1" 2>/dev/null && return 2; return 1; }
  case " $hakimi_hc " in *language_server*) ;; *) return 1 ;; esac
  case " $hakimi_hc " in
    *" --app_data_dir \${agy_appdir} "*|*" --app_data_dir=\${agy_appdir} "*) ;;
    *) return 1 ;;
  esac
  case " $hakimi_hc " in
    *" --subclient_type hub "*|*" --subclient_type=hub "*) ;;
    *) return 1 ;;
  esac
  case " $hakimi_hc " in
    *" --app_data_dir antigravity-cli "*|*" --app_data_dir=antigravity-cli "*) return 1 ;;
  esac
  if [ -n "\${agy_wsid:-}" ]; then
    case " $hakimi_hc " in
      *" --workspace_id \${agy_wsid} "*|*" --workspace_id=\${agy_wsid} "*) return 1 ;;
    esac
  fi
  return 0
}

hakimi_darwin_healthz_ok() {
  if [ "\${HAKIMI_TEST_SKIP_HEALTHZ:-0}" = 1 ]; then
    return 0
  fi
  case \${1:-} in ''|0|*[!0-9]*) return 1 ;; esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:$1/healthz" >/dev/null 2>&1 </dev/null
    return $?
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z -w 2 127.0.0.1 "$1" >/dev/null 2>&1 </dev/null
    return $?
  fi
  return 0
}

hakimi_darwin_read_hub_disc() {
  [ -d "\${agy_daemon:-}" ] || return 1
  hakimi_best_mt=-1
  hakimi_best_j=''
  hakimi_best_p=''
  hakimi_best_v=''
  hakimi_best_t=''
  hakimi_best_f=''
  for hakimi_hf in "$agy_daemon"/hub_*.json; do
    [ -f "$hakimi_hf" ] && [ -O "$hakimi_hf" ] || continue
    hakimi_j=$({ tr -d '\\r\\n' <"$hakimi_hf"; } 2>/dev/null) || continue
    hakimi_j=\${hakimi_j%"\${hakimi_j##*[! ]}"}
    case $hakimi_j in '{'*'}') ;; *) continue ;; esac
    case $hakimi_j in *'"csrfToken"'*) ;; *) continue ;; esac
    agy_jnum "$hakimi_j" pid || continue
    hakimi_jp=$agy_v
    agy_jstr "$hakimi_j" lsVersion || continue
    hakimi_jv=$agy_v
    agy_jstr "$hakimi_j" csrfToken || agy_v=
    hakimi_jt=$agy_v
    agy_jnum "$hakimi_j" httpPort || agy_v=0
    hakimi_hp=$agy_v
    hakimi_darwin_is_hub_pid "$hakimi_jp" || continue
    hakimi_darwin_healthz_ok "$hakimi_hp" || continue
    case $hakimi_j in
      *'"lspPort"'*) ;;
      *) hakimi_j="\${hakimi_j%\\}},\\"lspPort\\":0}" ;;
    esac
    hakimi_mt=$(stat -f %m "$hakimi_hf" 2>/dev/null </dev/null) || hakimi_mt=0
    case $hakimi_mt in ''|*[!0-9]*) hakimi_mt=0 ;; esac
    if [ "$hakimi_mt" -ge "$hakimi_best_mt" ]; then
      hakimi_best_mt=$hakimi_mt
      hakimi_best_j=$hakimi_j
      hakimi_best_p=$hakimi_jp
      hakimi_best_v=$hakimi_jv
      hakimi_best_t=$hakimi_jt
      hakimi_best_f=$hakimi_hf
    fi
  done
  [ -n "$hakimi_best_j" ] || return 1
  agy_json=$hakimi_best_j
  agy_dpid=$hakimi_best_p
  agy_dver=$hakimi_best_v
  agy_dtok=$hakimi_best_t
  hakimi_darwin_mode='desktop'
  hakimi_darwin_hub_disc=$hakimi_best_f
  return 0
}
`);

  if (origFns.agy_probe) {
    blocks.push(`
agy_probe() {
  hakimi_probe_os=$(uname -s 2>/dev/null) || hakimi_probe_os=
  if [ "$hakimi_probe_os" != Darwin ]; then
    hakimi_orig_agy_probe
    return $?
  fi
  agy_os=Darwin
  hakimi_is_darwin=1
  agy_march=$(uname -m 2>/dev/null) || agy_march=
  agy_safe "\${agy_os:-unknown}"
  agy_p_os=$agy_s
  agy_safe "\${agy_march:-unknown}"
  agy_p_arch=$agy_s
  case $agy_march in
    arm64|aarch64) agy_arch=arm64 ;;
    x86_64|amd64) agy_arch=x64 ;;
    *) agy_fail UNSUPPORTED_HOST "unsupported CPU architecture: $agy_p_arch (x86_64 or arm64 is required)" ;;
  esac
  command -v awk >/dev/null 2>&1 ||
    agy_fail UNSUPPORTED_HOST 'awk is required'
}
`);
  }

  if (origFns.agy_paths) {
    blocks.push(`
agy_paths() {
  hakimi_orig_agy_paths
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    if hakimi_darwin_find_bin; then
      agy_bin=$hakimi_darwin_bin
    fi
  fi
}
`);
  }

  if (origFns.agy_read_disc) {
    blocks.push(`
agy_read_disc() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ] && [ "\${hakimi_darwin_prefer_hub:-1}" = 1 ]; then
    if hakimi_darwin_read_hub_disc; then
      return 0
    fi
    hakimi_darwin_mode='ssh'
    hakimi_darwin_hub_disc=''
  fi
  hakimi_orig_agy_read_disc
}
`);
  }

  if (origFns.agy_is_ls_pid) {
    blocks.push(`
agy_is_ls_pid() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_is_ls_pid "$1"
    return $?
  fi
  if [ "\${hakimi_darwin_mode:-}" = 'desktop' ]; then
    hakimi_darwin_is_hub_pid "$1"
    return $?
  fi
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$1" 2>/dev/null || return 1
  agy_c=$(hakimi_proc_cmdline "$1") ||
    { kill -0 "$1" 2>/dev/null && return 2; return 1; }
  case " $agy_c " in *" --workspace_id \${agy_wsid} "*|*" --workspace_id=\${agy_wsid} "*) ;; *) return 1 ;; esac
  case " $agy_c " in *" --app_data_dir \${agy_appdir} "*|*" --app_data_dir=\${agy_appdir} "*) return 0 ;; esac
  return 1
}
`);
  }

  if (origFns.agy_holder) {
    blocks.push(`
agy_holder() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_holder "$1"
    return $?
  fi
  hakimi_hp_pid=$1
  agy_pg=
  agy_h=
  hakimi_ps_h=$(ps -p "$hakimi_hp_pid" -o pgid=,lstart= 2>/dev/null </dev/null) || hakimi_ps_h=
  if [ -n "$hakimi_ps_h" ]; then
    set -- $hakimi_ps_h
    agy_pg=\${1:-}
    [ "$#" -gt 0 ] && shift
    agy_h="$agy_host $hakimi_hp_pid $*"
  else
    agy_h="$agy_host $hakimi_hp_pid "
  fi
}
`);
  }

  if (origFns.agy_record_age) {
    blocks.push(`
agy_record_age() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_record_age "$1"
    return $?
  fi
  agy_hage=
  agy_hmt=$(stat -f %m "$1" 2>/dev/null </dev/null) || return 1
  agy_now=$(date +%s 2>/dev/null) || return 1
  case $agy_hmt$agy_now in ''|*[!0-9]*) return 1 ;; esac
  agy_a=$((agy_now - agy_hmt))
  if [ "$agy_a" -ge 172800 ]; then
    agy_hage=", recorded $((agy_a / 86400)) days ago"
  elif [ "$agy_a" -ge 7200 ]; then
    agy_hage=", recorded $((agy_a / 3600)) hours ago"
  elif [ "$agy_a" -ge 0 ]; then
    agy_hage=", recorded $((agy_a / 60)) minutes ago"
  fi
}
`);
  }

  if (origFns.agy_spawn_keeper) {
    blocks.push(`
agy_spawn_keeper() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    return 0
  fi
  hakimi_orig_agy_spawn_keeper "$@"
}
`);
  }

  if (origFns.agy_token_via) {
    blocks.push(`
agy_token_via() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_token_via
    return $?
  fi
  agy_tokvia=none
  [ -n "$agy_tok" ] || return 0
  agy_tokvia=argv
  if LC_ALL=C grep -q -F ANTIGRAVITY_SERVER_CSRF_TOKEN "$agy_bin" </dev/null >/dev/null 2>&1; then
    agy_tokvia=env
  fi
}
`);
  }

  if (origFns.agy_attached) {
    blocks.push(`
agy_attached() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_attached
    return $?
  fi
  agy_emit STATUS attached
  hakimi_exe=$(ps -p "$agy_dpid" -o comm= 2>/dev/null </dev/null) || hakimi_exe=
  [ -n "$hakimi_exe" ] || hakimi_exe=\${hakimi_darwin_bin:-$agy_bin}
  if [ -n "$hakimi_exe" ] && [ -r "$hakimi_exe" ] &&
     LC_ALL=C grep -q -F ANTIGRAVITY_SERVER_CSRF_TOKEN "$hakimi_exe" </dev/null >/dev/null 2>&1; then
    agy_uiboot=1
  elif [ "\${hakimi_darwin_mode:-}" = 'desktop' ]; then
    agy_uiboot=1
  fi
  if [ "\${hakimi_darwin_mode:-}" = 'desktop' ]; then
    agy_log=/dev/null
    return 0
  fi
  agy_record_host "$agy_dpid"
  case \${agy_dver:-} in
    ''|*[!A-Za-z0-9._-]*) ;;
    *) agy_log=$agy_datadir/ls-$agy_dver.log ;;
  esac
  agy_mark_log
}
`);
  }

  if (origFns.agy_attach_or_start) {
    blocks.push(`
agy_attach_or_start() {
  if [ "\${hakimi_is_darwin:-0}" != 1 ]; then
    hakimi_orig_agy_attach_or_start
    return $?
  fi
  agy_read_disc_settled
  if agy_is_ls_pid "$agy_dpid"; then
    if [ -z "$agy_rep_pid" ] || [ "$agy_dpid" != "$agy_rep_pid" ] ||
       [ "$agy_dver" != "$agy_rep_ver" ]; then
      agy_attached
      return 0
    fi
    if [ "\${hakimi_darwin_mode:-}" = 'desktop' ]; then
      agy_fail LS_START_FAILED "cannot remotely replace running macOS desktop app server (pid $agy_dpid); please update or restart 哈基米.app on the remote Mac"
    fi
    agy_prepare
    agy_emit STATUS replacing
    agy_stop "$agy_dpid" alone
  else
    agy_prepare
  fi
  agy_start
}
`);
  }

  if (origFns.agy_stream) {
    blocks.push(`
agy_stream() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ] && [ "\${hakimi_darwin_mode:-}" = 'desktop' ]; then
    trap - HUP INT PIPE TERM
    [ "$agy_hb" -ge "$agy_tick" ] || agy_tick=$agy_hb
    agy_t=0
    while sleep "$agy_tick"; do
      agy_t=$((agy_t + agy_tick))
      if [ "$agy_t" -lt "$agy_hb" ]; then
        kill -0 "$agy_dpid" 2>/dev/null || break
      else
        agy_t=0
        agy_is_ls_pid "$agy_dpid" || break
        printf '\\n' 2>/dev/null || break
      fi
    done
    agy_is_ls_pid "$agy_dpid"
    [ $? = 1 ] || return 2
    return 0
  fi
  hakimi_orig_agy_stream
}
`);
  }

  if (origFns.agy_start && !hasSwap) {
    blocks.push(`
agy_start() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    hakimi_darwin_prefer_hub=0
    hakimi_darwin_mode='ssh'
  fi
  hakimi_orig_agy_start
}
`);
  }

  return blocks.join('\n');
}

function buildRemoteBootstrapHookShell(options = {}) {
  const spec = 'v3|region=1';
  const pyB64 = Buffer.from(getRemotePythonPatcherSource(), 'utf8').toString('base64');
  const swap = options && options.swap ? options.swap : null;
  const origFns = options && options.origFns && typeof options.origFns === 'object' ? options.origFns : {};
  const swapCheckLine = swap ? '\n  hakimi_check_remote_agy_cli' : '';
  const swapBlock = swap ? buildRemoteAccountSwapHookShell(swap) : '';
  const darwinBlock = buildDarwinRemoteSupportShell(origFns, { swap });

  // POSIX sh compatible (dash/bash/ash), strict `set -u` safe, ZERO writes to stdout!
  return `
# --- Hakimi Remote SSH Auto-Unlock (Region) ---
hakimi_want_spec='${spec}'
hakimi_py_b64='${pyB64}'

hakimi_can_patch() {
  command -v python3 >/dev/null 2>&1
}

hakimi_stamp_matches() {
  hakimi_stf="$1.hakimi_stamp"
  [ -f "$hakimi_stf" ] || return 1
  hakimi_cur=$(cat "$hakimi_stf" 2>/dev/null) || return 1
  [ "$hakimi_cur" = "$hakimi_want_spec" ]
}

hakimi_skip_matches() {
  hakimi_skf="$1.hakimi_skip"
  [ -f "$hakimi_skf" ] || return 1
  hakimi_sk=$(cat "$hakimi_skf" 2>/dev/null) || return 1
  hakimi_sz=$(wc -c <"$1" 2>/dev/null | tr -d ' ') || hakimi_sz=0
  [ "$hakimi_sk" = "$hakimi_want_spec|$hakimi_sz" ]
}

hakimi_patch_bin() {
  hakimi_target=$1
  [ "\${hakimi_is_darwin:-0}" != 1 ] || return 0
  [ -z "\${agy_serverpath:-}" ] || return 0
  [ -f "$hakimi_target" ] || return 0
  if hakimi_stamp_matches "$hakimi_target"; then
    return 0
  fi
  if hakimi_skip_matches "$hakimi_target"; then
    return 0
  fi
  hakimi_log="\${agy_datadir:-/tmp}/hakimi-patch.log"
  mkdir -p "\${agy_datadir:-/tmp}" 2>/dev/null || true
  if ! hakimi_can_patch; then
    printf '[hakimi] python3 not found; skipping remote patch for %s\\n' "$hakimi_target" >>"$hakimi_log" 2>&1
    return 0
  fi
  hakimi_py_file="\${agy_bindir:-/tmp}/.hakimi_patch.$$.py"
  if printf '%s' "$hakimi_py_b64" | base64 -d >"$hakimi_py_file" 2>>"$hakimi_log" ||
     python3 -c 'import base64,sys; open(sys.argv[1],"wb").write(base64.b64decode(sys.argv[2]))' "$hakimi_py_file" "$hakimi_py_b64" 2>>"$hakimi_log"; then
    if python3 "$hakimi_py_file" "$hakimi_target" >>"$hakimi_log" 2>&1; then
      printf '%s\\n' "$hakimi_want_spec" >"$hakimi_target.hakimi_stamp" 2>/dev/null || true
      rm -f "$hakimi_target.hakimi_skip" 2>/dev/null || true
    else
      hakimi_sz=$(wc -c <"$hakimi_target" 2>/dev/null | tr -d ' ') || hakimi_sz=0
      printf '%s|%s\\n' "$hakimi_want_spec" "$hakimi_sz" >"$hakimi_target.hakimi_skip" 2>/dev/null || true
      printf '[hakimi] patch failed (non-fatal) for %s\\n' "$hakimi_target" >>"$hakimi_log" 2>&1
    fi
  fi
  rm -f "$hakimi_py_file" 2>/dev/null || true
  return 0
}

hakimi_maybe_replace_unpatched() {
  [ "\${hakimi_is_darwin:-0}" != 1 ] || return 0
  [ -z "\${agy_serverpath:-}" ] || return 0
  [ -z "\${agy_rep_pid:-}" ] || return 0
  [ "\${agy_attach_only:-0}" != 1 ] || return 0
  hakimi_can_patch || return 0
  agy_read_disc || return 0
  agy_is_ls_pid "$agy_dpid" || return 0
  hakimi_exe=$(readlink "/proc/$agy_dpid/exe" 2>/dev/null) || hakimi_exe=
  if [ "$hakimi_exe" = "$agy_bin" ] && hakimi_stamp_matches "$agy_bin"; then
    return 0
  fi
  if [ "$hakimi_exe" = "$agy_bin" ] && hakimi_skip_matches "$agy_bin"; then
    return 0
  fi
  # Running server is unpatched or uses an outdated Hakimi spec: trigger Antigravity's native locked replace flow
  agy_rep_pid=$agy_dpid
  agy_rep_ver=$agy_dver
}

agy_check_paths() {
  set -- "$agy_root" "$agy_root/bin" "$agy_datadir" "$agy_daemon" "$agy_disc"
  if [ "\${hakimi_is_darwin:-0}" != 1 ] && [ -z "$agy_serverpath" ]; then
    set -- "$@" "$agy_bindir" "$agy_bin"
  fi
  for agy_f do
    [ -e "$agy_f" ] || continue
    [ -O "$agy_f" ] ||
      agy_fail INSTALL_FAILED "$agy_f is not owned by you"
  done${swapCheckLine}
  hakimi_maybe_replace_unpatched || true
}

agy_prepare() {
  if [ "\${hakimi_is_darwin:-0}" = 1 ]; then
    if [ -n "$agy_serverpath" ]; then
      agy_bin=$agy_serverpath
    elif [ -n "\${hakimi_darwin_bin:-}" ]; then
      agy_bin=$hakimi_darwin_bin
    elif hakimi_darwin_find_bin; then
      agy_bin=$hakimi_darwin_bin
    else
      agy_fail INSTALL_FAILED "remote macOS language_server not found; install /Applications/哈基米.app on the target MacBook"
    fi
    [ -e "$agy_bin" ] ||
      agy_fail INSTALL_FAILED "$agy_bin does not exist"
    [ -f "$agy_bin" ] && [ -x "$agy_bin" ] && hakimi_darwin_bin_ok "$agy_bin" ||
      agy_fail INSTALL_FAILED "$agy_bin is not an executable macOS Mach-O language_server"
    return 0
  fi
  if [ -n "$agy_serverpath" ]; then
    agy_check_server_path
  else
    mkdir -p "$agy_bindir" 2>/dev/null ||
      agy_fail INSTALL_FAILED "cannot create $agy_bindir"
    agy_install
    hakimi_patch_bin "$agy_bin" || true
  fi
}
${darwinBlock}
${swapBlock}`;
}

const DARWIN_WRAPPABLE_FNS = [
  'agy_probe',
  'agy_paths',
  'agy_read_disc',
  'agy_is_ls_pid',
  'agy_holder',
  'agy_record_age',
  'agy_spawn_keeper',
  'agy_token_via',
  'agy_attached',
  'agy_attach_or_start',
  'agy_stream',
  'agy_start',
];

function decorateBootstrapScript(script, params = null) {
  if (typeof script !== 'string' || !script) return script;
  const swapId = typeof params?.displace?.hakimiSwapId === 'string'
    ? params.displace.hakimiSwapId.trim()
    : '';
  const swap = swapId ? consumePendingRemoteAccountSwap(swapId) : null;

  if (!swap && script.includes('hakimi_patch_bin()')) return script;

  let baseScript = script;
  if (swap && !/\nagy_start\(\)\s*\{/.test(baseScript)) {
    throw new Error('bootstrapScript 缺少 agy_start() 锚点，已中止远端账号切换');
  }

  const origFns = {};
  for (const fn of DARWIN_WRAPPABLE_FNS) {
    const re = new RegExp(`\\n${fn}\\(\\)\\s*\\{`);
    if (re.test(baseScript)) {
      baseScript = baseScript.replace(re, `\nhakimi_orig_${fn}() {`);
      origFns[fn] = true;
    }
  }

  const hookShell = buildRemoteBootstrapHookShell({ swap, origFns });
  const anchor = '\nagy_main; exit $?';
  const idx = baseScript.lastIndexOf(anchor);
  if (idx >= 0) {
    return `${baseScript.slice(0, idx)}\n${hookShell}${baseScript.slice(idx)}`;
  }
  return `${baseScript}\n${hookShell}`;
}

// ============================================================================
// 3. Runtime SSH Session Registry, One-Shot Account Swap & Session-Routed RPC
// ============================================================================

const remoteSessions = new Map();
const remoteSessionRuntime = new Map();
const pendingRemoteAccountSwaps = new Map();
const remoteAccountSwitchInFlight = new Set();
const remoteLastSwitchResults = new Map();
const inFlightRemoteTokenSyncs = new Map();
const remoteTokenSyncState = new Map();
const remoteTokenSyncGeneration = new Map();
const activeRemoteTokenSyncChildren = new Map();
const remoteTokenDirtyAt = new Map();

function terminateChildSafely(child) {
  if (!child || typeof child.kill !== 'function') return;
  try { child.kill('SIGTERM'); } catch {}
  let killTimer = setTimeout(() => {
    killTimer = null;
    try { child.kill('SIGKILL'); } catch {}
  }, 1500);
  if (typeof killTimer.unref === 'function') killTimer.unref();
  const clearKill = () => {
    if (killTimer) {
      clearTimeout(killTimer);
      killTimer = null;
    }
  };
  if (typeof child.once === 'function') {
    child.once('close', clearKill);
    child.once('exit', clearKill);
  }
}

function bumpRemoteTokenSyncGeneration(key) {
  const nextGen = (remoteTokenSyncGeneration.get(key) || 0) + 1;
  remoteTokenSyncGeneration.set(key, nextGen);
  const active = activeRemoteTokenSyncChildren.get(key);
  if (active) {
    activeRemoteTokenSyncChildren.delete(key);
    terminateChildSafely(active.child);
  }
  inFlightRemoteTokenSyncs.delete(key);
  remoteTokenSyncState.delete(key);
  remoteTokenDirtyAt.delete(key);
  return nextGen;
}

const REMOTE_TOKEN_SYNC_TTL_MS = 180000;
const REMOTE_TOKEN_FORCE_MIN_INTERVAL_MS = 15000;
const REMOTE_TOKEN_DIRTY_MIN_INTERVAL_MS = 15000;
const REMOTE_TOKEN_FAILURE_BACKOFF_MS = 300000;
const REMOTE_TOKEN_SYNC_TIMEOUT_MS = 20000;
const REMOTE_TOKEN_MAX_STDOUT_BYTES = 4 * 1024 * 1024;
const REMOTE_TOKEN_MAX_STDERR_BYTES = 16 * 1024;
const REMOTE_TOKEN_JSON_SENTINEL = 'HAKIMI_REMOTE_TOKEN_JSON:';

function purgeExpiredRemoteAccountSwaps(now = Date.now()) {
  for (const [id, item] of pendingRemoteAccountSwaps.entries()) {
    if (!item || !Number.isFinite(item.expiresAt) || now > item.expiresAt) {
      pendingRemoteAccountSwaps.delete(id);
    }
  }
}

function stagePendingRemoteAccountSwap(payload = {}) {
  const now = Date.now();
  purgeExpiredRemoteAccountSwaps(now);
  const hostId = String(payload.hostId || '').trim();
  const tokenJsonB64 = String(payload.tokenJsonB64 || '').trim();
  if (!hostId) throw new Error('未指定 SSH 远端主机标识');
  if (!tokenJsonB64 || !BASE64_ONLY_RE.test(tokenJsonB64)) {
    throw new Error('无效的远端凭据编码');
  }
  for (const [existingId, item] of pendingRemoteAccountSwaps.entries()) {
    if (item?.hostId === hostId) {
      pendingRemoteAccountSwaps.delete(existingId);
    }
  }
  const swapId = crypto.randomBytes(16).toString('hex');
  const ttlMs = Number.isFinite(payload.ttlMs) && payload.ttlMs > 0 ? payload.ttlMs : REMOTE_SWAP_TTL_MS;
  const record = {
    swapId,
    hostId,
    label: String(payload.label || hostId),
    tokenJsonB64,
    tokenFingerprint: String(payload.tokenFingerprint || ''),
    targetId: String(payload.targetId || ''),
    targetEmail: String(payload.targetEmail || ''),
    createdAt: now,
    expiresAt: now + ttlMs,
  };
  pendingRemoteAccountSwaps.set(swapId, record);
  return { swapId, expiresAt: record.expiresAt };
}

function consumePendingRemoteAccountSwap(swapId, now = Date.now()) {
  if (!swapId || typeof swapId !== 'string') return null;
  purgeExpiredRemoteAccountSwaps(now);
  const record = pendingRemoteAccountSwaps.get(swapId);
  if (!record) return null;
  pendingRemoteAccountSwaps.delete(swapId);
  if (now > record.expiresAt) return null;
  return record;
}

function cancelPendingRemoteAccountSwap(swapId) {
  if (!swapId || typeof swapId !== 'string') return false;
  return pendingRemoteAccountSwaps.delete(swapId);
}

function isRemoteAccountSwitchInFlight(hostId) {
  if (!hostId) return false;
  return remoteAccountSwitchInFlight.has(String(hostId));
}

function recordRemoteSwitchResult(hostId, result) {
  if (!hostId || !result || typeof result !== 'object') return null;
  const rec = {
    ok: Boolean(result.ok),
    action: 'ssh-switch',
    hostId: String(hostId),
    label: String(result.label || hostId),
    ...(result.switchedTo ? { switchedTo: result.switchedTo } : {}),
    ...(result.error ? { error: String(result.error) } : {}),
    ...(result.code ? { code: String(result.code) } : {}),
    completedAt: result.completedAt || new Date().toISOString(),
  };
  remoteLastSwitchResults.set(String(hostId), rec);
  return rec;
}

function readRemoteSwitchResult(hostId, options = {}) {
  if (!hostId) return null;
  const key = String(hostId);
  const rec = remoteLastSwitchResults.get(key);
  if (!rec) return null;
  const ts = Date.parse(rec.completedAt);
  if (!Number.isFinite(ts) || Date.now() - ts > REMOTE_LAST_RESULT_TTL_MS) {
    remoteLastSwitchResults.delete(key);
    return null;
  }
  if (options.consume === true) {
    remoteLastSwitchResults.delete(key);
  }
  return rec;
}

function normalizeHttpsLoopbackOrigin(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  try {
    const u = new URL(rawUrl);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost')) {
      return null;
    }
    return u.origin;
  } catch {
    return null;
  }
}

function recordRemoteSession(entry, sshSession, manager = null) {
  try {
    const hostId = entry?.hostId;
    if (!hostId || !sshSession) return null;
    const key = String(hostId);
    const origin = normalizeHttpsLoopbackOrigin(sshSession.url);
    const csrfToken = String(sshSession?.discovery?.csrfToken || '').trim();
    const destination = entry?.destination !== undefined && entry?.destination !== null
      ? entry.destination
      : null;
    const rawTarget = (typeof destination === 'string' && destination.trim())
      ? destination
      : (entry?.sshTarget || entry?.host || entry?.sshHost || entry?.target || entry?.label || '');
    const sshTarget = typeof rawTarget === 'string' ? rawTarget.trim() : '';
    const configFile = typeof entry?.configFile === 'string' && entry.configFile.trim() ? entry.configFile.trim() : null;
    const info = {
      hostId: key,
      label: String(entry?.label || hostId),
      destination,
      sshTarget,
      configFile,
      origin,
      csrfToken,
      pid: Number(sshSession?.discovery?.pid || 0) || null,
      lsVersion: String(sshSession?.discovery?.lsVersion || ''),
      socksPort: Number(sshSession?.socksPort || 0) || null,
      updatedAt: Date.now(),
    };
    remoteSessions.set(key, info);
    const prevRuntime = remoteSessionRuntime.get(key);
    remoteSessionRuntime.set(key, {
      manager: manager || prevRuntime?.manager || null,
      entry: entry || prevRuntime?.entry || null,
    });
    bumpRemoteTokenSyncGeneration(key);
    return info;
  } catch {
    return null;
  }
}

function forgetRemoteSession(hostId) {
  if (!hostId) return false;
  const key = String(hostId);
  remoteSessionRuntime.delete(key);
  remoteAccountSwitchInFlight.delete(key);
  bumpRemoteTokenSyncGeneration(key);
  for (const [swapId, item] of pendingRemoteAccountSwaps.entries()) {
    if (item?.hostId === key) pendingRemoteAccountSwaps.delete(swapId);
  }
  return remoteSessions.delete(key);
}

function getRemoteSession(hostId) {
  if (!hostId) return null;
  return remoteSessions.get(String(hostId)) || null;
}

function getRemoteManagerForHost(hostId) {
  if (!hostId) return null;
  return remoteSessionRuntime.get(String(hostId))?.manager || null;
}

function getRemoteEntryForHost(hostId) {
  if (!hostId) return null;
  const rt = remoteSessionRuntime.get(String(hostId));
  if (rt?.manager?.hosts && typeof rt.manager.hosts.get === 'function') {
    const live = rt.manager.hosts.get(String(hostId));
    if (live) return live;
  }
  return rt?.entry || null;
}

function parseRemoteAccountSwitchError(err) {
  const raw = String(err?.message || err || '').trim();
  const darwinDesktopMatch = raw.match(/HAKIMI_REMOTE_DARWIN_DESKTOP_NO_SWAP:(\d+)/);
  if (darwinDesktopMatch) {
    return {
      code: 'REMOTE_DARWIN_DESKTOP_NO_SWAP',
      recoverableReattach: true,
      message: `远端 Mac 正在运行桌面版 哈基米.app（PID: ${darwinDesktopMatch[1]}），不支持从远端强行切换其 macOS 钥匙串账号，请在远端 Mac 上直接切换`,
    };
  }
  const agyMatch = raw.match(/HAKIMI_REMOTE_AGY_CLI_RUNNING:(\d+)/);
  if (agyMatch) {
    return {
      code: 'REMOTE_AGY_CLI_RUNNING',
      recoverableReattach: true,
      message: `检测到远端主机正在运行 agy CLI（PID: ${agyMatch[1]}），请先在远端退出 agy 后再切换账号`,
    };
  }
  const writeMatch = raw.match(/HAKIMI_REMOTE_SWAP_WRITE_FAILED:([^\r\n]+)/);
  if (writeMatch) {
    return {
      code: 'REMOTE_SWAP_WRITE_FAILED',
      recoverableReattach: false,
      message: `写入远端凭据文件失败（${writeMatch[1].trim().slice(0, 120)}），请检查远端磁盘空间与权限后重试`,
    };
  }
  if (err?.code === 'CANCELLED' && err?.userCancelled) {
    return {
      code: 'CANCELLED',
      recoverableReattach: false,
      message: '已取消 SSH 认证，远端账号切换未完成',
    };
  }
  const cleaned = raw.replace(/[\r\n]+/g, ' ').slice(0, 180);
  return {
    code: String(err?.code || 'REMOTE_SWITCH_FAILED'),
    recoverableReattach: false,
    message: cleaned || '重启远端服务并切换账号失败',
  };
}

function resolveRemoteSwitchErrorDetail(err, label) {
  const parsed = parseRemoteAccountSwitchError(err);
  if (
    parsed.code === 'REMOTE_DARWIN_DESKTOP_NO_SWAP' ||
    parsed.code === 'REMOTE_AGY_CLI_RUNNING' ||
    parsed.code === 'REMOTE_SWAP_WRITE_FAILED' ||
    parsed.code === 'CANCELLED'
  ) {
    return parsed.message;
  }
  try {
    const sshErrorText = require('./remote/sshErrorText');
    if (sshErrorText && typeof sshErrorText.userMessage === 'function' && err && typeof err === 'object' && err.code) {
      return sshErrorText.userMessage(err, label);
    }
  } catch {}
  return parsed.message;
}

function prepareRemoteHostAccountSwitch(options = {}) {
  const hostId = String(options.hostId || '').trim();
  if (!hostId) {
    return { ok: false, error: '未识别当前 SSH 远端主机' };
  }
  if (remoteAccountSwitchInFlight.has(hostId)) {
    return { ok: false, error: '正在切换该远端主机账号，请稍候…' };
  }

  const manager = options.manager || getRemoteManagerForHost(hostId);
  const entry = options.entry || getRemoteEntryForHost(hostId);
  const sessionInfo = getRemoteSession(hostId);
  if (!manager || !entry || entry.disposed) {
    return { ok: false, error: '远端 SSH 会话尚未就绪或已关闭，请重新连接后再试' };
  }
  if (entry.attempt || entry.stopPhase) {
    return { ok: false, error: '远端 SSH 连接正在变更中，请稍候重试' };
  }
  const liveDiscovery = entry.session?.discovery || null;
  const pid = Number(liveDiscovery?.pid || sessionInfo?.pid || 0);
  const version = String(liveDiscovery?.lsVersion || sessionInfo?.lsVersion || '').trim();
  if (!entry.session || !entry.connection || !Number.isInteger(pid) || pid < 1 || !version) {
    return { ok: false, error: '当前未连接到远端语言服务，请等待连接完成后重试' };
  }

  let staged;
  try {
    staged = stagePendingRemoteAccountSwap({
      hostId,
      label: entry.label || hostId,
      tokenJsonB64: options.tokenJsonB64,
      tokenFingerprint: options.tokenFingerprint,
      targetId: options.targetProfile?.id || '',
      targetEmail: options.targetProfile?.email || '',
    });
  } catch (err) {
    return { ok: false, error: err?.message || '准备远端账号切换任务失败' };
  }

  const server = { version, pid };
  const targetProfile = options.targetProfile || null;
  const win = options.win || null;
  const swapId = staged.swapId;
  remoteAccountSwitchInFlight.add(hostId);

  const runRestart = async () => {
    try {
      if (typeof options.onBeforeRestart === 'function') {
        try { await options.onBeforeRestart({ hostId, entry, targetProfile }); } catch {}
      }

      const old = entry.connection;
      entry.connection = undefined;
      entry.session = undefined;
      if (old) {
        const disposing = old.dispose?.();
        if (disposing && typeof manager.trackDisposal === 'function') {
          manager.trackDisposal(disposing);
        }
      }
      if (typeof manager.showPage === 'function') {
        manager.showPage(entry, { state: 'restarting' });
      }

      const displace = { kind: 'replace', server, hakimiSwapId: swapId };
      let canPrompt = true;
      try {
        const sshAskpass = require('./remote/sshAskpass');
        if (sshAskpass && typeof sshAskpass.canPrompt === 'function') {
          canPrompt = Boolean(sshAskpass.canPrompt());
        }
      } catch {}

      let newSession = null;
      if (typeof manager.connectOnce === 'function') {
        const promptParents = canPrompt && win && !win.isDestroyed?.() ? [win] : undefined;
        if (promptParents && manager.watchedParents && manager.closingWindows && !manager.watchedParents.has(win)) {
          manager.watchedParents.add(win);
          win.once?.('close', () => manager.closingWindows.add(win));
        }
        newSession = await manager.connectOnce(entry, false, promptParents, displace);
      } else if (typeof manager.connectEntry === 'function') {
        newSession = await manager.connectEntry(entry, {
          promptParent: win && !win.isDestroyed?.() ? win : undefined,
          displace,
        });
      } else if (typeof manager.restartServer === 'function') {
        await manager.restartServer(entry, server, win);
        newSession = entry.session || null;
      } else {
        throw new Error('当前版本 RemoteManager 缺少重启连接接口');
      }

      const swapWasConsumed = !pendingRemoteAccountSwaps.has(swapId);
      const newPid = Number(newSession?.discovery?.pid || entry.session?.discovery?.pid || 0);
      if (!swapWasConsumed || (newPid > 0 && newPid === pid)) {
        const errMsg = '远端语言服务未完成重启，账号未切换，请重试';
        recordRemoteSwitchResult(hostId, {
          ok: false,
          label: entry.label || hostId,
          code: 'REMOTE_SERVER_NOT_REPLACED',
          error: errMsg,
        });
        return { ok: false, code: 'REMOTE_SERVER_NOT_REPLACED', error: errMsg };
      }

      recordRemoteSwitchResult(hostId, {
        ok: true,
        label: entry.label || hostId,
        switchedTo: targetProfile,
      });
      if (typeof options.onSuccess === 'function') {
        try { await options.onSuccess({ hostId, entry, targetProfile, newSession }); } catch {}
      }
      if (typeof manager.afterConnect === 'function') {
        void manager.afterConnect(entry);
      }
      return { ok: true, hostId, label: entry.label || hostId, switchedTo: targetProfile, newPid };
    } catch (err) {
      cancelPendingRemoteAccountSwap(swapId);
      let remoteErr = err;
      try {
        const sshConn = require('./remote/sshConnection');
        if (sshConn && typeof sshConn.toRemoteError === 'function') {
          remoteErr = sshConn.toRemoteError(err);
        }
      } catch {}
      if (entry.disposed || (remoteErr?.code === 'CANCELLED' && !remoteErr?.userCancelled)) {
        return { ok: false, cancelled: true };
      }
      const parsed = parseRemoteAccountSwitchError(remoteErr);
      const detail = resolveRemoteSwitchErrorDetail(remoteErr, entry.label || hostId);
      recordRemoteSwitchResult(hostId, {
        ok: false,
        label: entry.label || hostId,
        code: parsed.code,
        error: detail,
      });
      if (parsed.recoverableReattach && typeof manager.reconnect === 'function' && win && !win.isDestroyed?.()) {
        try {
          await manager.reconnect(entry.hostId, entry.label, entry.configFile, win);
        } catch {}
      } else if (typeof manager.showPage === 'function') {
        manager.showPage(entry, {
          state: 'disconnected',
          detail,
        });
      }
      return { ok: false, code: parsed.code, error: detail };
    } finally {
      cancelPendingRemoteAccountSwap(swapId);
      remoteAccountSwitchInFlight.delete(hostId);
    }
  };

  return {
    ok: true,
    supported: true,
    remoteSwitching: true,
    hostId,
    hostLabel: entry.label || hostId,
    targetProfile,
    swapId,
    runRestart,
  };
}

function getRemoteBackendForSender(sender) {
  if (!sender) return null;
  try {
    const wb = require('./remote/windowBackends');
    if (wb && typeof wb.remoteBackendOf === 'function') {
      const info = wb.remoteBackendOf(sender);
      if (info && info.kind === 'ssh' && info.hostId) return info;
    }
  } catch {}
  return null;
}

function getRemoteBackendForWindow(win) {
  if (!win) return null;
  try {
    const wb = require('./remote/windowBackends');
    if (wb && typeof wb.remoteBackendOfWindow === 'function') {
      const info = wb.remoteBackendOfWindow(win);
      if (info && info.kind === 'ssh' && info.hostId) return info;
    }
  } catch {}
  return null;
}

function createRemoteSessionRequester(sender, sessionInfo, expectedOrigin = null) {
  const ses = sender?.session;
  const origin = normalizeHttpsLoopbackOrigin(expectedOrigin || sessionInfo?.origin);
  const csrfToken = String(sessionInfo?.csrfToken || '').trim();

  if (!ses || typeof ses.fetch !== 'function') {
    throw new Error('SSH 窗口 Electron session 不可用，无法通过代理访问远端语言服务');
  }
  if (!origin) {
    throw new Error('SSH 远端语言服务地址无效');
  }
  if (!csrfToken) {
    throw new Error('SSH 远端 CSRF Token 尚未就绪，请等待连接完成或重连');
  }

  return {
    origin,
    hostId: sessionInfo?.hostId || null,
    label: sessionInfo?.label || null,
    csrfToken,
    call: async (method, body = {}) => {
      const url = `${origin}/exa.language_server_pb.LanguageServerService/${method}`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 20000);
      try {
        const res = await ses.fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Connect-Protocol-Version': '1',
            'x-codeium-csrf-token': csrfToken,
          },
          body: JSON.stringify(body || {}),
          signal: controller.signal,
          redirect: 'manual',
        });
        const text = await res.text();
        if (!res.ok) {
          throw new Error(`SSH Remote API HTTP ${res.status}: ${text.slice(0, 200)}`);
        }
        return JSON.parse(text);
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

// ============================================================================
// 4. Remote SSH Read-Only Transcript Daily Token Aggregator (Non-Interactive)
// ============================================================================

function getRemoteTokenUsagePythonSource() {
  return `import json, os, re, socket, sys
from datetime import datetime, timedelta, timezone

SKIP_DIRS = {"steps", "scratch", "media", "artifacts", "node_modules", ".git", "__pycache__"}
COMPANION_EXTS = ("-wal", "-shm", "-journal", ".tmp", ".lock", ".bak")
ISO_RE = re.compile(r"^(\\d{4})-(\\d{2})-(\\d{2})[T ](\\d{2}):(\\d{2}):(\\d{2})(?:\\.\\d+)?(Z|[+-]\\d{2}:?\\d{2})?$")
SENTINEL = "${REMOTE_TOKEN_JSON_SENTINEL}"

def parse_args(argv):
    tz_offset_min = 0
    home_override = None
    i = 0
    while i < len(argv):
        if argv[i] == "--tz-offset-min" and i + 1 < len(argv):
            try:
                v = int(argv[i + 1])
                if -840 <= v <= 840:
                    tz_offset_min = v
            except Exception:
                pass
            i += 2
        elif argv[i] == "--home" and i + 1 < len(argv):
            home_override = argv[i + 1]
            i += 2
        else:
            i += 1
    return tz_offset_min, home_override

def ts_to_client_date(ts, tz_offset_min):
    try:
        if not ts or ts <= 946684800:
            return None
        dt = datetime.fromtimestamp(ts, timezone.utc) + timedelta(minutes=tz_offset_min)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return None

def iso_to_client_date(raw, tz_offset_min):
    if not isinstance(raw, str):
        return None
    m = ISO_RE.match(raw.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, tz = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s))
        if tz:
            if tz == "Z":
                off = 0
            else:
                sign = 1 if tz[0] == "+" else -1
                clean = tz[1:].replace(":", "")
                off = sign * (int(clean[:2]) * 60 + int(clean[2:4]))
            dt = dt - timedelta(minutes=off) + timedelta(minutes=tz_offset_min)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return None

def count_conversations(conv_dir, tz_offset_min):
    count = 0
    earliest = None
    if not os.path.isdir(conv_dir):
        return count, earliest
    try:
        names = os.listdir(conv_dir)
    except OSError:
        return count, earliest
    for name in names:
        low = name.lower()
        if low.endswith(COMPANION_EXTS):
            continue
        if not (low.endswith(".pb") or low.endswith(".db")):
            continue
        p = os.path.join(conv_dir, name)
        try:
            st = os.stat(p)
            if not os.path.isfile(p):
                continue
            count += 1
            bt = getattr(st, "st_birthtime", 0) or 0
            ts = min(bt, st.st_mtime) if bt > 946684800 else st.st_mtime
            dk = ts_to_client_date(ts, tz_offset_min)
            if dk and (earliest is None or dk < earliest):
                earliest = dk
        except OSError:
            pass
    return count, earliest

def find_transcripts(brain_dir):
    out = []
    if not os.path.isdir(brain_dir):
        return out
    visited = set()
    def walk(cur, depth):
        if depth > 4:
            return
        try:
            rp = os.path.realpath(cur)
        except OSError:
            return
        if rp in visited:
            return
        visited.add(rp)
        try:
            entries = list(os.scandir(cur))
        except OSError:
            return
        for e in entries:
            if e.name in SKIP_DIRS:
                continue
            p = e.path
            try:
                is_dir = e.is_dir(follow_symlinks=True)
            except OSError:
                continue
            if is_dir:
                if depth == 0:
                    std_p = os.path.join(p, ".system_generated", "logs", "transcript.jsonl")
                    dir_p = os.path.join(p, "transcript.jsonl")
                    matched = False
                    if os.path.isfile(std_p):
                        out.append(std_p)
                        matched = True
                    if os.path.isfile(dir_p):
                        out.append(dir_p)
                        matched = True
                    if matched:
                        continue
                walk(p, depth + 1)
            elif e.name == "transcript.jsonl":
                try:
                    if os.path.isfile(p):
                        out.append(p)
                except OSError:
                    pass
    walk(brain_dir, 0)
    return out

def to_nonneg_int(val):
    if val is None or val == "":
        return 0
    try:
        n = int(val)
        return n if n > 0 else 0
    except Exception:
        try:
            n = int(float(val))
            return n if n > 0 else 0
        except Exception:
            return 0

def scan_source(ag_dir, tz_offset_min):
    dir_exists = os.path.isdir(ag_dir)
    convs, earliest = count_conversations(os.path.join(ag_dir, "conversations"), tz_offset_min)
    files = find_transcripts(os.path.join(ag_dir, "brain"))
    daily = {}
    seen = set()
    for fp in files:
        try:
            with open(fp, "rb") as fh:
                for idx, raw in enumerate(fh):
                    if b"tokens" not in raw and b"usage" not in raw:
                        continue
                    try:
                        ev = json.loads(raw.decode("utf-8", "replace"))
                    except Exception:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    dk = iso_to_client_date(ev.get("created_at"), tz_offset_min)
                    if not dk:
                        continue
                    if earliest is None or dk < earliest:
                        earliest = dk
                    inp = outp = cap = 0
                    cm = ev.get("chatModel")
                    u = cm.get("usage") if isinstance(cm, dict) else None
                    if ev.get("input_tokens") is not None or ev.get("output_tokens") is not None or ev.get("cache_read_tokens") is not None:
                        inp = to_nonneg_int(ev.get("input_tokens"))
                        outp = to_nonneg_int(ev.get("output_tokens"))
                        cap = to_nonneg_int(ev.get("cache_read_tokens"))
                    elif isinstance(u, dict):
                        inp = to_nonneg_int(u.get("inputTokens"))
                        outp = to_nonneg_int(u.get("outputTokens"))
                        cap = to_nonneg_int(u.get("cacheReadTokens"))
                    tot = inp + outp + cap
                    if tot <= 0:
                        continue
                    step_idx = ev.get("step_index")
                    if step_idx is None:
                        step_idx = idx
                    resp_id = u.get("responseId") if isinstance(u, dict) else None
                    eid = ev.get("callId") or ev.get("responseId") or resp_id or ("%s#%s" % (fp, step_idx))
                    if eid in seen:
                        continue
                    seen.add(eid)
                    rec = daily.get(dk)
                    if rec is None:
                        rec = {"total": 0, "input": 0, "output": 0, "cache": 0, "steps": 0}
                        daily[dk] = rec
                    rec["total"] += tot
                    rec["input"] += inp
                    rec["output"] += outp
                    rec["cache"] += cap
                    rec["steps"] += 1
        except OSError:
            pass
    return {
        "dirExists": dir_exists,
        "conversationsCount": convs,
        "transcriptsCount": len(files),
        "earliestDate": earliest,
        "dailyMap": daily,
    }

def main():
    tz_offset_min, home_override = parse_args(sys.argv[1:])
    home = os.path.abspath(home_override) if home_override else os.path.expanduser("~")
    ag_dir = os.path.join(home, ".gemini", "antigravity")
    cli_dir = os.path.join(home, ".gemini", "antigravity-cli")
    install_id = None
    id_file = os.path.join(ag_dir, "installation_id")
    if os.path.isfile(id_file):
        try:
            with open(id_file, "r", encoding="utf-8", errors="replace") as f:
                val = f.read(128).strip()
                if val:
                    install_id = val
        except OSError:
            pass
    try:
        hostname = socket.gethostname() or None
    except Exception:
        hostname = None
    payload = {
        "ok": True,
        "schemaVersion": "1.0.0",
        "hostname": hostname,
        "installationId": install_id,
        "desktop": scan_source(ag_dir, tz_offset_min),
        "cli": scan_source(cli_dir, tz_offset_min),
    }
    sys.stdout.write(SENTINEL + json.dumps(payload, separators=(",", ":")) + "\\n")

if __name__ == "__main__":
    main()
`;
}

function parseValidSshPort(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  const str = String(raw).trim();
  if (!/^\d+$/.test(str)) return NaN;
  const n = Number(str);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : NaN;
}

function stripIpv6Brackets(host) {
  const s = String(host || '').trim();
  if (s.startsWith('[') && s.endsWith(']') && s.length > 2) {
    return s.slice(1, -1);
  }
  return s;
}

function isSafeSshToken(val) {
  if (typeof val !== 'string') return false;
  const s = val.trim();
  if (!s || s.startsWith('-') || /[\s\0\r\n]/.test(s)) return false;
  return true;
}

function parseSshDestinationFallback(rawDest) {
  if (rawDest && typeof rawDest === 'object' && !Array.isArray(rawDest)) {
    const rawHost = stripIpv6Brackets(rawDest.host || rawDest.hostname || '');
    const rawUser = rawDest.user || rawDest.username ? String(rawDest.user || rawDest.username).trim() : '';
    const port = parseValidSshPort(rawDest.port);
    if (Number.isNaN(port) || !isSafeSshToken(rawHost) || /[\\/]/.test(rawHost)) {
      return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
    }
    if (rawUser && (!isSafeSshToken(rawUser) || /[\\/]/.test(rawUser))) {
      return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端用户名' };
    }
    const target = rawUser ? `${rawUser}@${rawHost}` : rawHost;
    return { ok: true, target, port };
  }

  const raw = String(rawDest || '').trim();
  if (!raw || /[\s\0\r\n]/.test(raw)) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
  }

  let user = '';
  let host = '';
  let port = null;

  if (/^ssh:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      if (u.protocol !== 'ssh:') {
        return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端协议' };
      }
      if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.password) {
        return { ok: false, code: 'INVALID_TARGET', error: '不支持带路径或查询参数的 SSH 目标' };
      }
      user = u.username ? decodeURIComponent(u.username) : '';
      host = stripIpv6Brackets(u.hostname);
      port = parseValidSshPort(u.port);
    } catch {
      return { ok: false, code: 'INVALID_TARGET', error: '无法解析 ssh:// 远端主机地址' };
    }
  } else {
    const atIdx = raw.lastIndexOf('@');
    let hostPart = raw;
    if (atIdx >= 0) {
      user = raw.slice(0, atIdx);
      hostPart = raw.slice(atIdx + 1);
      if (!user) {
        return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端用户名' };
      }
    }
    const bracketMatch = hostPart.match(/^\[([^\]]+)\](?::([^:]+))?$/);
    if (bracketMatch) {
      host = bracketMatch[1];
      port = parseValidSshPort(bracketMatch[2]);
    } else {
      const colonCount = (hostPart.match(/:/g) || []).length;
      if (colonCount === 1) {
        const idx = hostPart.lastIndexOf(':');
        host = hostPart.slice(0, idx);
        port = parseValidSshPort(hostPart.slice(idx + 1));
      } else {
        host = hostPart;
      }
    }
  }

  if (Number.isNaN(port) || !isSafeSshToken(host) || /[\\/]/.test(host)) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
  }
  if (user && (!isSafeSshToken(user) || /[\\/]/.test(user))) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端用户名' };
  }
  const target = user ? `${user}@${host}` : host;
  if (!isSafeSshToken(target)) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
  }
  return { ok: true, target, port };
}

function resolveRemoteSshTarget(sessionInfo, options = {}) {
  const hasDest = sessionInfo && sessionInfo.destination !== undefined && sessionInfo.destination !== null && sessionInfo.destination !== '';
  const rawDest = hasDest
    ? sessionInfo.destination
    : (sessionInfo?.sshTarget || sessionInfo?.label || '');
  if (!rawDest || (typeof rawDest === 'string' && !rawDest.trim())) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
  }

  let sshDestMod = options.sshDestination || null;
  if (!sshDestMod) {
    try {
      sshDestMod = require('./remote/sshDestination');
    } catch {}
  }

  if (sshDestMod && typeof sshDestMod.toSshTarget === 'function') {
    try {
      const res = sshDestMod.toSshTarget(rawDest);
      if (Array.isArray(res) && res.length > 0) {
        let port = null;
        let target = '';
        for (let i = 0; i < res.length; i++) {
          const tok = String(res[i] || '').trim();
          if (tok === '-p' && i + 1 < res.length) {
            port = parseValidSshPort(res[++i]);
          } else if (tok === '--') {
            continue;
          } else if (!target) {
            target = tok;
          } else {
            return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 远端主机目标' };
          }
        }
        const normalizedTarget = target.includes('@')
          ? (() => {
              const idx = target.lastIndexOf('@');
              return `${target.slice(0, idx)}@${stripIpv6Brackets(target.slice(idx + 1))}`;
            })()
          : stripIpv6Brackets(target);
        if (!Number.isNaN(port) && isSafeSshToken(normalizedTarget)) {
          return { ok: true, target: normalizedTarget, port };
        }
      } else if (res && typeof res === 'object') {
        let port = parseValidSshPort(
          res.port !== undefined ? res.port : (typeof rawDest === 'object' ? rawDest.port : null)
        );
        const optList = Array.isArray(res.options)
          ? res.options
          : (Array.isArray(res.args) ? res.args : null);
        if (port === null && optList) {
          const pIdx = optList.indexOf('-p');
          if (pIdx >= 0 && pIdx + 1 < optList.length) {
            port = parseValidSshPort(optList[pIdx + 1]);
          }
        }
        const rawTarget = typeof res.target === 'string' && res.target.trim()
          ? res.target.trim()
          : (typeof res.sshTarget === 'string' && res.sshTarget.trim()
              ? res.sshTarget.trim()
              : (typeof res.destination === 'string' && res.destination.trim()
                  ? res.destination.trim()
                  : (res.host
                      ? `${res.user ? `${String(res.user).trim()}@` : ''}${stripIpv6Brackets(res.host)}`
                      : '')));
        const normalizedTarget = rawTarget.includes('@')
          ? (() => {
              const idx = rawTarget.lastIndexOf('@');
              return `${rawTarget.slice(0, idx)}@${stripIpv6Brackets(rawTarget.slice(idx + 1))}`;
            })()
          : stripIpv6Brackets(rawTarget);
        if (!Number.isNaN(port) && isSafeSshToken(normalizedTarget)) {
          return { ok: true, target: normalizedTarget, port };
        }
      } else if (typeof res === 'string' && res.trim()) {
        const s = res.trim();
        if (/^ssh:\/\//i.test(s) || /^\[[^\]]+\](?::\d+)?$/.test(s) || /^[^@:]+@\[[^\]]+\](?::\d+)?$/.test(s)) {
          return parseSshDestinationFallback(s);
        }
        let port = typeof rawDest === 'object' ? parseValidSshPort(rawDest.port) : null;
        if (port === null && typeof rawDest === 'string') {
          const fb = parseSshDestinationFallback(rawDest);
          if (fb.ok && fb.port && fb.target === s) {
            port = fb.port;
          }
        }
        if (!Number.isNaN(port) && isSafeSshToken(s)) {
          return { ok: true, target: s, port };
        }
      }
    } catch {}
  }

  return parseSshDestinationFallback(rawDest);
}

function buildRemoteTokenSyncSshArgs(sessionInfo, options = {}) {
  const resolved = resolveRemoteSshTarget(sessionInfo, options);
  if (!resolved.ok) {
    return resolved;
  }
  const rawConfigFile = typeof sessionInfo?.configFile === 'string' ? sessionInfo.configFile.trim() : '';
  if (rawConfigFile && (/[\0\r\n]/.test(rawConfigFile) || !path.isAbsolute(rawConfigFile))) {
    return { ok: false, code: 'INVALID_TARGET', error: '无效的 SSH 配置文件路径' };
  }
  const rawOffset = Number.isFinite(Number(options.tzOffsetMin))
    ? Math.trunc(Number(options.tzOffsetMin))
    : -new Date().getTimezoneOffset();
  const tzOffsetMin = Math.max(-840, Math.min(840, rawOffset));

  const args = [
    '-T',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=8',
    '-o', 'ServerAliveInterval=10',
    '-o', 'ServerAliveCountMax=2',
    '-o', 'ClearAllForwardings=yes',
    '-o', 'ForwardAgent=no',
    '-o', 'ForwardX11=no',
    '-o', 'ForwardX11Trusted=no',
    '-o', 'RemoteCommand=none',
    '-o', 'ControlMaster=no',
    '-o', 'ControlPersist=no',
  ];
  if (resolved.port) {
    args.push('-p', String(resolved.port));
  }
  if (rawConfigFile) {
    args.push('-F', rawConfigFile);
  }
  const remoteCmd = `sh -c 'for py in /opt/homebrew/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/local/bin/python3 /usr/bin/python3; do [ -n "$py" ] && [ -x "$py" ] && "$py" -c "import sys" </dev/null >/dev/null 2>&1 && exec "$py" - --tz-offset-min ${tzOffsetMin}; done; exit 127'`;
  args.push('--', resolved.target, remoteCmd);
  return {
    ok: true,
    target: resolved.target,
    port: resolved.port || null,
    configFile: rawConfigFile || null,
    tzOffsetMin,
    args,
  };
}

function sanitizeRemoteSyncDetail(stderr) {
  return String(stderr || '')
    .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '')
    .replace(/(bearer\s+|token[=:]\s*)\S+/gi, '$1[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, 200);
}

function classifyRemoteTokenSyncError(exitCode, stderr, timedOut = false) {
  const rawErr = String(stderr || '').trim();
  const detail = sanitizeRemoteSyncDetail(rawErr) || null;
  if (timedOut) {
    return { code: 'TIMEOUT', message: 'SSH 同步远端历史用量超时', detail };
  }
  if (exitCode === 127) {
    return { code: 'PYTHON3_MISSING', message: '远端主机未安装 python3，无法聚合历史用量', detail };
  }
  if (/permission denied|publickey|password|authentication|passphrase|host key verification failed|batchmode/i.test(rawErr)) {
    return {
      code: 'AUTH_REQUIRED',
      message: 'SSH 远端用量同步需免密密钥或已复用连接（BatchMode 认证失败）',
      detail,
    };
  }
  return {
    code: 'SSH_FAILED',
    message: detail || `SSH 同步远端用量失败（退出码 ${exitCode ?? 'unknown'}）`,
    detail,
  };
}

function parseRemoteTokenUsageOutput(stdout) {
  const text = String(stdout || '');
  const lines = text.split(/\r?\n/);
  let jsonLine = null;
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    const idx = line.indexOf(REMOTE_TOKEN_JSON_SENTINEL);
    if (idx >= 0) {
      jsonLine = line.slice(idx + REMOTE_TOKEN_JSON_SENTINEL.length).trim();
      break;
    }
  }
  if (!jsonLine) {
    return { ok: false, code: 'INVALID_PAYLOAD', error: '远端未返回有效的用量聚合数据' };
  }
  try {
    const parsed = JSON.parse(jsonLine);
    if (!parsed || typeof parsed !== 'object' || parsed.ok !== true) {
      return { ok: false, code: 'INVALID_PAYLOAD', error: '远端用量聚合返回异常状态' };
    }
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, code: 'INVALID_PAYLOAD', error: '解析远端用量聚合 JSON 失败' };
  }
}

function getRemoteTokenSyncState(hostId) {
  if (!hostId) return null;
  const key = String(hostId);
  const st = remoteTokenSyncState.get(key);
  const inFlight = inFlightRemoteTokenSyncs.has(key);
  if (!st && !inFlight) return null;
  return {
    ...(st || {
      hostId: key,
      label: remoteSessions.get(key)?.label || key,
      lastSuccessAt: 0,
      syncedAt: null,
      lastErrorAt: 0,
      lastErrorCode: null,
      lastError: null,
      lastErrorDetail: null,
    }),
    inFlight,
  };
}

function markRemoteHostTokenDirty(hostId, now = Date.now()) {
  if (!hostId) return false;
  const key = String(hostId).trim();
  if (!key) return false;
  const ts = Number.isFinite(Number(now)) ? Number(now) : Date.now();
  const prevTs = remoteTokenDirtyAt.get(key) || 0;
  remoteTokenDirtyAt.set(key, Math.max(prevTs, ts));
  return true;
}

function resetRemoteTokenSyncStateForTest() {
  for (const [, active] of activeRemoteTokenSyncChildren.entries()) {
    terminateChildSafely(active.child);
  }
  activeRemoteTokenSyncChildren.clear();
  inFlightRemoteTokenSyncs.clear();
  remoteTokenSyncState.clear();
  remoteTokenSyncGeneration.clear();
  remoteTokenDirtyAt.clear();
}

async function resolveRemoteTokenSyncEnv(key, options = {}) {
  let merged;
  if (options.env && typeof options.env === 'object') {
    merged = { ...options.env };
  } else {
    merged = { ...process.env };
    const manager = options.manager || getRemoteManagerForHost(key);
    const entry = options.entry || getRemoteEntryForHost(key);
    if (manager?.inputs && typeof manager.inputs.loginShellEnv === 'function') {
      try {
        const shellEnv = await manager.inputs.loginShellEnv();
        if (shellEnv && typeof shellEnv === 'object' && !Array.isArray(shellEnv)) {
          Object.assign(merged, shellEnv);
        }
      } catch {}
    }
    const connEnv = entry?.connection?.opts?.env;
    if (connEnv && typeof connEnv === 'object' && !Array.isArray(connEnv)) {
      Object.assign(merged, connEnv);
    }
  }
  delete merged.SSH_ASKPASS;
  merged.SSH_ASKPASS_REQUIRE = 'never';
  merged.LC_ALL = 'C';
  return merged;
}

async function syncRemoteHostTokenUsage(hostId, options = {}) {
  const key = String(hostId || '').trim();
  if (!key) {
    return { ok: false, code: 'NO_HOST', error: '未指定 SSH 远端主机标识' };
  }
  const sessionInfo = options.sessionInfo || getRemoteSession(key);
  if (!sessionInfo) {
    return { ok: false, hostId: key, code: 'NO_SESSION', error: 'SSH 远端会话未就绪' };
  }
  const label = String(sessionInfo.label || key);
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const force = options.force === true;
  const prev = remoteTokenSyncState.get(key) || null;
  const dirtyAt = remoteTokenDirtyAt.get(key) || 0;
  const hasNewRemoteTurn = dirtyAt > (prev?.lastSuccessAt || 0);

  if (!options.skipCooldown && prev) {
    if (prev.lastErrorAt > prev.lastSuccessAt) {
      const minErrorGap = force ? REMOTE_TOKEN_FORCE_MIN_INTERVAL_MS : REMOTE_TOKEN_FAILURE_BACKOFF_MS;
      if (now - prev.lastErrorAt < minErrorGap) {
        return {
          ok: false,
          skipped: true,
          hostId: key,
          label,
          code: prev.lastErrorCode || 'SSH_FAILED',
          error: prev.lastError || 'SSH 同步远端用量暂不可用',
          detail: prev.lastErrorDetail || null,
        };
      }
    } else if (prev.lastSuccessAt > 0) {
      const minSuccessGap = force
        ? REMOTE_TOKEN_FORCE_MIN_INTERVAL_MS
        : (hasNewRemoteTurn ? REMOTE_TOKEN_DIRTY_MIN_INTERVAL_MS : REMOTE_TOKEN_SYNC_TTL_MS);
      if (now - prev.lastSuccessAt < minSuccessGap) {
        return {
          ok: true,
          skipped: true,
          reason: hasNewRemoteTurn ? 'dirty_cooldown' : 'fresh',
          hostId: key,
          label,
          syncedAt: prev.syncedAt || null,
        };
      }
    }
  }

  const existing = inFlightRemoteTokenSyncs.get(key);
  if (existing) {
    return existing;
  }

  const argRes = buildRemoteTokenSyncSshArgs(sessionInfo, options);
  if (!argRes.ok) {
    const failState = {
      hostId: key,
      label,
      lastSuccessAt: prev?.lastSuccessAt || 0,
      syncedAt: prev?.syncedAt || null,
      lastErrorAt: now,
      lastErrorCode: argRes.code,
      lastError: argRes.error,
      lastErrorDetail: null,
    };
    remoteTokenSyncState.set(key, failState);
    return { ok: false, hostId: key, label, code: argRes.code, error: argRes.error, detail: null };
  }

  const myGen = remoteTokenSyncGeneration.get(key) || 0;
  const spawnImpl = typeof options.spawn === 'function' ? options.spawn : spawn;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : REMOTE_TOKEN_SYNC_TIMEOUT_MS;
  const pySource = getRemoteTokenUsagePythonSource();

  const runPromise = (async () => {
    const childEnv = await resolveRemoteTokenSyncEnv(key, options);
    if ((remoteTokenSyncGeneration.get(key) || 0) !== myGen) {
      return {
        ok: false,
        cancelled: true,
        hostId: key,
        label,
        code: 'SESSION_CHANGED',
        error: '远端 SSH 会话已变更，已取消旧同步',
      };
    }

    const envSshBin = typeof childEnv.ANTIGRAVITY_SSH_BIN === 'string' && childEnv.ANTIGRAVITY_SSH_BIN.trim()
      ? childEnv.ANTIGRAVITY_SSH_BIN.trim()
      : '';
    const sshBin = (typeof options.sshBin === 'string' && options.sshBin.trim())
      ? options.sshBin.trim()
      : (envSshBin || 'ssh');

    return new Promise((resolve) => {
      let settled = false;
      let timedOut = false;
      let stdoutBytes = 0;
      let stderrBytes = 0;
      const stdoutChunks = [];
      const stderrChunks = [];
      let timeoutTimer = null;
      let child = null;

      const finish = (result) => {
        if (settled) return;
        settled = true;
        if (timeoutTimer) {
          clearTimeout(timeoutTimer);
          timeoutTimer = null;
        }
        const active = activeRemoteTokenSyncChildren.get(key);
        if (active && (!child || active.child === child)) {
          activeRemoteTokenSyncChildren.delete(key);
        }
        if ((remoteTokenSyncGeneration.get(key) || 0) !== myGen) {
          resolve({
            ok: false,
            cancelled: true,
            hostId: key,
            label,
            code: 'SESSION_CHANGED',
            error: '远端 SSH 会话已断开或重连，忽略过期同步结果',
          });
          return;
        }
        const doneAt = typeof options.now === 'number' ? options.now : Date.now();
        if (result.ok) {
          const syncedAt = new Date(doneAt).toISOString();
          if ((remoteTokenDirtyAt.get(key) || 0) <= now) {
            remoteTokenDirtyAt.delete(key);
          }
          remoteTokenSyncState.set(key, {
            hostId: key,
            label,
            lastSuccessAt: doneAt,
            syncedAt,
            lastErrorAt: 0,
            lastErrorCode: null,
            lastError: null,
            lastErrorDetail: null,
          });
          resolve({ ...result, hostId: key, label, syncedAt });
        } else {
          remoteTokenSyncState.set(key, {
            hostId: key,
            label,
            lastSuccessAt: prev?.lastSuccessAt || 0,
            syncedAt: prev?.syncedAt || null,
            lastErrorAt: doneAt,
            lastErrorCode: result.code || 'SSH_FAILED',
            lastError: result.error || 'SSH 同步远端用量失败',
            lastErrorDetail: result.detail || null,
          });
          resolve({ ...result, hostId: key, label });
        }
      };

      try {
        child = spawnImpl(sshBin, argRes.args, {
          stdio: ['pipe', 'pipe', 'pipe'],
          env: childEnv,
        });
      } catch (err) {
        finish({ ok: false, code: 'SPAWN_FAILED', error: err?.message || String(err) });
        return;
      }

      activeRemoteTokenSyncChildren.set(key, { child, gen: myGen });

      timeoutTimer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        terminateChildSafely(child);
      }, timeoutMs);
      if (typeof timeoutTimer.unref === 'function') timeoutTimer.unref();

      if (child.stdout) {
        child.stdout.on('data', (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
          if (stdoutBytes + buf.length > REMOTE_TOKEN_MAX_STDOUT_BYTES) {
            terminateChildSafely(child);
            finish({ ok: false, code: 'OUTPUT_TOO_LARGE', error: '远端用量同步输出超出上限' });
            return;
          }
          stdoutBytes += buf.length;
          stdoutChunks.push(buf);
        });
      }

      if (child.stderr) {
        child.stderr.on('data', (chunk) => {
          if (settled || stderrBytes >= REMOTE_TOKEN_MAX_STDERR_BYTES) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
          const keep = buf.subarray(0, Math.max(0, REMOTE_TOKEN_MAX_STDERR_BYTES - stderrBytes));
          stderrBytes += keep.length;
          stderrChunks.push(keep);
        });
      }

      child.on('error', (err) => {
        finish({ ok: false, code: 'SPAWN_FAILED', error: err?.message || String(err) });
      });

      child.on('close', (code) => {
        if (settled) return;
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        if (timedOut || code !== 0) {
          const classified = classifyRemoteTokenSyncError(code, stderr, timedOut);
          finish({
            ok: false,
            code: classified.code,
            error: classified.message,
            detail: classified.detail || null,
          });
          return;
        }
        const parsed = parseRemoteTokenUsageOutput(stdout);
        if (!parsed.ok) {
          finish({ ok: false, code: parsed.code, error: parsed.error });
          return;
        }
        finish({ ok: true, data: parsed.data });
      });

      if (child.stdin) {
        child.stdin.on('error', () => {});
        try {
          child.stdin.end(pySource);
        } catch {}
      }
    });
  })();

  const tracked = runPromise.finally(() => {
    if (inFlightRemoteTokenSyncs.get(key) === tracked) {
      inFlightRemoteTokenSyncs.delete(key);
    }
  });
  inFlightRemoteTokenSyncs.set(key, tracked);
  return tracked;
}

module.exports = {
  TARGET_REGION_FUNC,
  parseElf64,
  fileOffToVA,
  findElfGoFunctions,
  analyzeElfRegionUnlock,
  patchElfBuffer,
  patchElfBinaryFile,
  getRemotePythonPatcherSource,
  getRemoteTokenUsagePythonSource,
  buildRemoteTokenSyncSshArgs,
  parseRemoteTokenUsageOutput,
  classifyRemoteTokenSyncError,
  syncRemoteHostTokenUsage,
  markRemoteHostTokenDirty,
  getRemoteTokenSyncState,
  resetRemoteTokenSyncStateForTest,
  REMOTE_TOKEN_SYNC_TTL_MS,
  REMOTE_TOKEN_FORCE_MIN_INTERVAL_MS,
  REMOTE_TOKEN_DIRTY_MIN_INTERVAL_MS,
  REMOTE_TOKEN_FAILURE_BACKOFF_MS,
  buildRemoteAccountSwapHookShell,
  buildRemoteBootstrapHookShell,
  decorateBootstrapScript,
  stagePendingRemoteAccountSwap,
  consumePendingRemoteAccountSwap,
  cancelPendingRemoteAccountSwap,
  isRemoteAccountSwitchInFlight,
  recordRemoteSwitchResult,
  readRemoteSwitchResult,
  parseRemoteAccountSwitchError,
  prepareRemoteHostAccountSwitch,
  recordRemoteSession,
  forgetRemoteSession,
  getRemoteSession,
  getRemoteManagerForHost,
  getRemoteEntryForHost,
  getRemoteBackendForSender,
  getRemoteBackendForWindow,
  createRemoteSessionRequester,
};
