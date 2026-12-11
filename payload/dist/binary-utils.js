'use strict';
/**
 * Shared low-level binary helpers for 哈基米.app region unlock engines
 * (Mach-O / ELF64 Go .gopclntab scanning and adaptive ARM64 ValidateAndOnboardAccount branch analysis).
 */

const crypto = require('crypto');

const REGION_FUNC_CANDIDATES = [
  'authclient.checkFreeTierEligibility',
  'authclient.ValidateAndOnboardAccount',
];

function isCheckFreeTierFn(fnName) {
  const s = String(fnName || '');
  return (
    s === 'authclient.checkFreeTierEligibility' ||
    s.endsWith('/authclient.checkFreeTierEligibility') ||
    s.endsWith('.checkFreeTierEligibility')
  );
}

// In agy 1.5.28+ Go binaries, checkFreeTierEligibility may be compiled without the legacy
// `ineligibleTiers` loop or `selected == nil` gate shape. For that fallback case we
// short-circuit `checkFreeTierEligibility` at entry (`return nil` == "free tier eligible").
const ELIGIBILITY_STUB_FUNC = 'authclient.checkFreeTierEligibility';
const REGION_FREE_TIE_BYTES = Buffer.from('667265652d746965', 'hex'); // "free-tie"

// xor eax, eax; xor ebx, ebx; ret  -> nil Go error interface (type, data)
const X64_ELIGIBILITY_STUB_BYTES = Buffer.from([0x31, 0xc0, 0x31, 0xdb, 0xc3]);
// mov x0, xzr; mov x1, xzr; ret  -> nil Go error interface (type, data)
const ARM64_ELIGIBILITY_STUB_WORDS = [0xaa1f03e0, 0xaa1f03e1, 0xd65f03c0];
const ARM64_ELIGIBILITY_STUB_BYTES = Buffer.from(
  ARM64_ELIGIBILITY_STUB_WORDS.flatMap((w) => [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >>> 24) & 0xff])
);

function getEligibilityStubBytes(arch) {
  return arch === 'arm64' ? ARM64_ELIGIBILITY_STUB_BYTES : X64_ELIGIBILITY_STUB_BYTES;
}

function getEligibilityStubWords(arch) {
  return arch === 'arm64' ? ARM64_ELIGIBILITY_STUB_WORDS.slice() : null;
}

/**
 * Require the `free-tier` literal to appear inside the function body so the entry stub
 * cannot target an unrelated Go symbol.
 */
function hasEligibilityFreeTieAnchor(buf, fnStart, fnEnd, arch) {
  if (!Number.isInteger(fnStart) || !Number.isInteger(fnEnd) || fnStart < 0 || fnEnd > buf.length) return false;
  if (arch === 'arm64') {
    for (let p = fnStart; p + 4 <= fnEnd; p += 4) {
      const w = buf.readUInt32LE(p);
      if (((w & 0x7fffffe0) >>> 0) === 0x528e4cc0) return true; // movz wN, #0x7266 ("fr")
    }
    return false;
  }
  const idx = buf.indexOf(REGION_FREE_TIE_BYTES, fnStart);
  return idx >= fnStart && idx + REGION_FREE_TIE_BYTES.length <= fnEnd;
}

/**
 * Fallback strategy for binaries whose free-tier gate no longer matches loop/cbz patterns.
 * Short-circuits `authclient.checkFreeTierEligibility` at entry (`return nil`).
 * @param {Buffer} buf
 * @param {{ fnStart: number, fnEnd: number, fnName?: string|null, arch?: 'arm64'|'x86-64' }} opts
 */
function analyzeEligibilityFuncStub(buf, opts = {}) {
  const arch = opts.arch === 'arm64' ? 'arm64' : 'x86-64';
  const fnName = opts.fnName || ELIGIBILITY_STUB_FUNC;
  const fnStart = Number(opts.fnStart);
  const fnEnd = Math.min(Number(opts.fnEnd), buf.length);
  const stub = getEligibilityStubBytes(arch);

  if (!Number.isInteger(fnStart) || fnStart < 0 || !Number.isInteger(fnEnd) || fnEnd - fnStart < stub.length) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'FUNCTION_TOO_SMALL',
      arch,
      fnName,
      fnStart,
      fnEnd,
      error: `${fnName} 函数体过短，无法安全写入入口短路补丁`,
    };
  }

  if (!hasEligibilityFreeTieAnchor(buf, fnStart, fnEnd, arch)) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      arch,
      fnName,
      fnStart,
      fnEnd,
      hasFreeTieConst: false,
      error: `${fnName} 中找不到 free-tier 字面量锚点，拒绝写入入口短路补丁`,
    };
  }

  const currentBytes = Buffer.from(buf.subarray(fnStart, fnStart + stub.length));
  const status = currentBytes.equals(stub) ? 'patched' : 'unpatched';
  const words = getEligibilityStubWords(arch);

  return {
    ok: true,
    strategy: 'eligibility-stub',
    arch,
    status,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: null,
    branchOffset: fnStart,
    branchLength: stub.length,
    relOffsetInFn: 0,
    targetOffset: null,
    currentBytes,
    patchedBytes: Buffer.from(stub),
    ...(words ? { currentWord: Buffer.from(currentBytes).readUInt32LE(0) >>> 0, patchedWord: words[0] >>> 0 } : {}),
    hasFreeTieConst: true,
    allowedTiersCount: 0,
  };
}

/** True only for soft pattern/size failures; preserves fail-closed errors like AMBIGUOUS_MATCH. */
function isEligibilityStubFallbackAllowed(result) {
  return Boolean(result) && result.ok === false && (result.code === 'PATTERN_NOT_FOUND' || result.code === 'FUNCTION_TOO_SMALL');
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function signExtend(val, bits) {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function readCString(buf, start, maxLen = 2048) {
  if (start < 0 || start >= buf.length) return '';
  let end = buf.indexOf(0, start);
  if (end < 0 || end - start > maxLen) {
    end = Math.min(buf.length, start + maxLen);
  }
  return buf.subarray(start, end).toString('utf8');
}

function decodeArm64CondBranchTarget(word, instrOffset, cond = null) {
  if (((word & 0xff000010) >>> 0) !== 0x54000000) return null;
  if (cond !== null && (word & 0x0f) !== cond) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64BneTarget(word, instrOffset) {
  return decodeArm64CondBranchTarget(word, instrOffset, 1);
}

function decodeArm64BeqTarget(word, instrOffset) {
  return decodeArm64CondBranchTarget(word, instrOffset, 0);
}

function decodeArm64CbzTarget(word, instrOffset) {
  if (((word & 0xff000000) >>> 0) !== 0xb4000000) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64UncondBranchTarget(word, instrOffset) {
  if (((word & 0xfc000000) >>> 0) !== 0x14000000) return null;
  const imm26 = signExtend(word & 0x03ffffff, 26);
  return instrOffset + imm26 * 4;
}

/**
 * Detect a short ARM64 early `return nil` epilogue at `startOff` (or reached via a
 * single unconditional `b` at `startOff` unless `options.followBranch === false`), as emitted
 * inside `authclient.checkFreeTierEligibility`:
 *   mov x0, xzr; ldur/ldp x29, ...; ldr/add sp, ...; ret
 */
function isArm64EarlyReturnNil(buf, startOff, fnEnd, options = {}) {
  if (!Number.isInteger(startOff) || startOff < 0 || startOff + 4 > fnEnd) return false;
  let pos = startOff;
  if (options.followBranch !== false) {
    const jmpTarget = decodeArm64UncondBranchTarget(buf.readUInt32LE(pos), pos);
    if (jmpTarget !== null && jmpTarget >= 0 && jmpTarget + 4 <= fnEnd) {
      pos = jmpTarget;
    }
  }
  const limit = Math.min(fnEnd, pos + 0x20);
  let hasZeroX0 = false;
  for (let off = pos; off + 4 <= limit; off += 4) {
    const w = buf.readUInt32LE(off);
    if (((w & 0x7c000000) >>> 0) === 0x14000000) return false; // b / bl
    if (((w & 0xff000010) >>> 0) === 0x54000000) return false; // b.cond
    if (((w & 0x7e000000) >>> 0) === 0x34000000) return false; // cbz / cbnz
    if (((w & 0x7e000000) >>> 0) === 0x36000000) return false; // tbz / tbnz
    if (((w & 0xfffffc1f) >>> 0) === 0xd61f0000 || ((w & 0xfffffc1f) >>> 0) === 0xd63f0000) return false; // br / blr
    if (w === 0xaa1f03e0 || w === 0x2a1f03e0 || w === 0xd2800000 || w === 0x52800000) {
      hasZeroX0 = true;
    }
    if (w === 0xd65f03c0) {
      return hasZeroX0;
    }
  }
  return false;
}

/**
 * Select a single safe region-unlock match across candidate Go functions
 * (e.g. extracted `checkFreeTierEligibility` vs legacy inline `ValidateAndOnboardAccount`).
 * Fails closed if multiple candidates match or if any candidate hits a safety violation.
 * @param {Array<{ suffix: string, result: object }>} candidateResults
 */
function selectRegionUnlockCandidate(candidateResults) {
  const okHits = candidateResults.filter((item) => item.result && item.result.ok);
  if (okHits.length === 1) {
    return okHits[0].result;
  }
  if (okHits.length > 1) {
    const names = okHits.map((h) => h.result.fnName || h.suffix).join(', ');
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName: names,
      error: `在多个候选函数 (${names}) 中同时命中 free-tier 分支，为安全起见停止处理`,
    };
  }
  const hardFailure = candidateResults.find(
    (item) =>
      item.result &&
      item.result.code &&
      item.result.code !== 'PATTERN_NOT_FOUND' &&
      item.result.code !== 'FUNCTION_TOO_SMALL'
  );
  if (hardFailure) return hardFailure.result;
  return candidateResults[0]?.result || {
    ok: false,
    status: 'pattern_missing',
    code: 'PATTERN_NOT_FOUND',
    error: '未找到 free-tier 地区限制分支',
  };
}

/**
 * Scan Go .gopclntab (Go 1.18+ 0xFFFFFFF0 / Go 1.20+ 0xFFFFFFF1) for target function suffixes.
 * @param {Buffer} buf
 * @param {string[]} targetSuffixes
 * @param {{ minLC?: number, maxNfunc?: number, resolveBase?: (pclnOff: number, textStart: number) => { goTextOff: number, goTextVA?: number, source?: string } }} [options]
 */
function scanGopclntabBySuffix(buf, targetSuffixes, options = {}) {
  const minLC = options.minLC ?? 0x04;
  const maxNfunc = options.maxNfunc ?? 5000000;
  const suffixes = Array.isArray(targetSuffixes) ? targetSuffixes : [targetSuffixes];
  const magics = [
    Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
    Buffer.from([0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
  ];

  let foundPcln = false;
  for (const pat of magics) {
    let pos = 0;
    while (pos >= 0 && pos < buf.length) {
      const i = buf.indexOf(pat, pos);
      if (i < 0) break;
      pos = i + 4;
      if (i + 72 > buf.length) continue;

      const nfunc = Number(buf.readBigUInt64LE(i + 8));
      const textStart = Number(buf.readBigUInt64LE(i + 24));
      const fnOff = Number(buf.readBigUInt64LE(i + 32));
      const pclnOff = Number(buf.readBigUInt64LE(i + 64));

      if (!(nfunc >= 1 && nfunc < maxNfunc)) continue;
      const functab = i + pclnOff;
      const fnname = i + fnOff;
      if (pclnOff <= 0 || fnOff <= 0 || functab + (nfunc + 1) * 8 > buf.length || fnname >= buf.length) {
        continue;
      }

      foundPcln = true;
      const base =
        typeof options.resolveBase === 'function'
          ? options.resolveBase(i, textStart)
          : { goTextOff: options.textOff || 0, goTextVA: options.textVA || 0, source: 'explicit' };
      const found = Object.create(null);
      let foundCount = 0;

      for (let k = 0; k < nfunc; k++) {
        const entryOff = buf.readUInt32LE(functab + k * 8);
        const funcOff = buf.readUInt32LE(functab + k * 8 + 4);
        const fo = functab + funcOff;
        if (fo + 8 > buf.length) continue;
        const nameOff = buf.readInt32LE(fo + 4);
        if (nameOff < 0 || fnname + nameOff >= buf.length) continue;
        const name = readCString(buf, fnname + nameOff);

        for (const suf of suffixes) {
          if (
            !found[suf] &&
            (name === suf || name.endsWith('/' + suf) || name.endsWith('.' + suf))
          ) {
            const nextEntryOff = buf.readUInt32LE(functab + (k + 1) * 8);
            const size = nextEntryOff > entryOff ? nextEntryOff - entryOff : 0;
            found[suf] = {
              name,
              entryOff,
              nextEntryOff,
              size,
              fnStart: base.goTextOff + entryOff,
              fnEnd: base.goTextOff + nextEntryOff,
              fnVA: (base.goTextVA || 0) + entryOff,
            };
            foundCount++;
          }
        }
        if (foundCount >= suffixes.length) break;
      }

      return {
        foundPcln: true,
        pclnOff: i,
        nfunc,
        goTextVA: base.goTextVA || 0,
        goTextOff: base.goTextOff,
        goTextSource: base.source || 'explicit',
        funcs: found,
      };
    }
  }

  return { foundPcln, funcs: Object.create(null) };
}

function findArm64LoopExits(buf, loopTop, limitOff, minDest, fnEnd, span) {
  const exits = [];
  const end = Math.min(limitOff, loopTop + span);
  for (let r = loopTop; r < end; r += 4) {
    const dest = decodeArm64CondBranchTarget(buf.readUInt32LE(r), r);
    if (dest !== null && dest >= minDest && dest < fnEnd) exits.push(dest);
  }
  return exits;
}

function buildArm64RegionResult(buf, fnName, fnStart, fnEnd, cmpOffset, branchOffset, state, targetOffset, allowedCount, hasFreeTieConst) {
  const off26 = (targetOffset - branchOffset) / 4;
  if (!Number.isInteger(off26) || off26 < -(1 << 25) || off26 >= (1 << 25)) {
    return { ok: false, status: 'out_of_range', code: 'BRANCH_OUT_OF_RANGE', fnName, error: '地区解锁跳转分支距离超出 ARM64 b 指令范围' };
  }
  const patchedWord = (0x14000000 | (off26 & 0x03ffffff)) >>> 0;
  const patchedBytes = Buffer.alloc(4);
  patchedBytes.writeUInt32LE(patchedWord, 0);
  return {
    ok: true,
    arch: 'arm64',
    status: state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset,
    branchOffset,
    branchLength: 4,
    relOffsetInFn: cmpOffset - fnStart,
    targetOffset,
    currentWord: buf.readUInt32LE(branchOffset) >>> 0,
    patchedWord,
    currentBytes: Buffer.from(buf.subarray(branchOffset, branchOffset + 4)),
    patchedBytes,
    allowedTiersCount: allowedCount,
    hasFreeTieConst,
  };
}

/**
 * Shared adaptive ARM64 analyzer for checkFreeTierEligibility / ValidateAndOnboardAccount.
 * Supports both legacy/1.5.27 backward-jump ineligibleTiers loops and 1.5.28+ forward-skip
 * loops converging at the `selected == nil` (`cbz xN, retNil`) gate.
 */
function analyzeArm64RegionInRange(buf, fnStart, fnEnd, fnName) {
  let hasFreeTieConst = false;
  for (let p = fnStart; p <= fnEnd - 4; p += 4) {
    if (((buf.readUInt32LE(p) & 0x7fffffe0) >>> 0) === 0x528e4cc0) {
      hasFreeTieConst = true;
      break;
    }
  }

  const checkFn = isCheckFreeTierFn(fnName);
  const candidates = [];
  const forwardLoops = [];

  for (let p = fnStart; p <= fnEnd - 20; p += 4) {
    if (((buf.readUInt32LE(p) & 0x7ffffc1f) >>> 0) !== 0x7100241f) continue; // cmp xN/wN, #9

    const w1 = buf.readUInt32LE(p + 4);
    let T = decodeArm64BneTarget(w1, p + 4);
    let state = T !== null ? 'unpatched' : null;
    if (T === null) {
      T = decodeArm64UncondBranchTarget(w1, p + 4);
      if (T !== null) state = 'patched';
    }
    if (T === null) continue;

    // 1.5.28+ forward-skip "free-tier" check inside checkFreeTierEligibility
    if (checkFn && state === 'unpatched' && T > p + 8 && T <= Math.min(fnEnd - 4, p + 0x60)) {
      const F = T;
      let inter = 0;
      let loopBack = null;
      let loopAfter = null;
      for (let q = p + 8; q <= Math.min(fnEnd - 8, F - 8); q += 4) {
        const wq0 = buf.readUInt32LE(q);
        const wq1 = buf.readUInt32LE(q + 4);
        if (((wq0 & 0x7ffffc1f) >>> 0) === 0x7101c81f) {
          const beqT = decodeArm64BeqTarget(wq1, q + 4);
          const bneF = decodeArm64BneTarget(wq1, q + 4);
          for (let r = F; r <= Math.min(fnEnd - 4, F + 0x14); r += 4) {
            const bt = decodeArm64UncondBranchTarget(buf.readUInt32LE(r), r);
            if (bt !== null && ((beqT !== null && beqT >= fnStart && beqT < p && bt === beqT) || (bneF === F && bt >= fnStart && bt < p))) {
              loopBack = bt;
              loopAfter = r + 4;
              break;
            }
          }
          if (loopBack !== null) break;
        }
        if (decodeArm64BneTarget(wq0, q) === F) inter++;
      }
      if (loopBack !== null && inter >= 1) {
        const exits = findArm64LoopExits(buf, loopBack, p, loopAfter, fnEnd, 0x40);
        if (exits.length > 0) forwardLoops.push(Math.min(...exits));
      }
      continue;
    }

    if (T < fnStart || T >= p) continue;

    let tailEnd = null;
    let inter = 0;
    for (let q = p + 8; q <= Math.min(fnEnd - 8, p + 0x48); q += 4) {
      const wq0 = buf.readUInt32LE(q);
      const wq1 = buf.readUInt32LE(q + 4);
      if (((wq0 & 0x7ffffc1f) >>> 0) === 0x7101c81f && decodeArm64BneTarget(wq1, q + 4) === T) {
        tailEnd = q + 8;
        break;
      }
      if (decodeArm64BneTarget(wq0, q) === T) inter++;
    }
    if (tailEnd === null || inter < 1) continue;

    const exits = findArm64LoopExits(buf, T, p, tailEnd, fnEnd, 0x30);
    if (exits.length === 0) continue;

    const isBreakOnly = exits.every((d) => d === tailEnd);
    const isAllowedExit = isBreakOnly || isArm64EarlyReturnNil(buf, tailEnd, fnEnd);
    const hasMatchBody = !isAllowedExit && exits.some((d) => d > tailEnd);
    candidates.push({ p, T, state, hasMatchBody, isAllowedExit });
  }

  const ineligible = candidates.filter((c) => c.hasMatchBody);
  const allowed = candidates.filter((c) => c.isAllowedExit && !c.hasMatchBody);

  if (ineligible.length === 0 && forwardLoops.length > 0 && checkFn) {
    if (forwardLoops.length > 1) {
      return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, fnStart, fnEnd, error: `在 ${fnName} 中命中 ${forwardLoops.length} 处候选前向 free-tier 循环，为安全起见停止处理` };
    }
    const loopEnd = forwardLoops[0];
    const gates = [];
    for (let g = loopEnd; g <= Math.min(fnEnd - 4, loopEnd + 0x100); g += 4) {
      const wg = buf.readUInt32LE(g);
      let E = decodeArm64CbzTarget(wg, g);
      let state = E !== null ? 'unpatched' : null;
      if (E === null) {
        E = decodeArm64UncondBranchTarget(wg, g);
        if (E !== null) state = 'patched';
      }
      if (E !== null && E > g + 0x10 && E < fnEnd && isArm64EarlyReturnNil(buf, E, fnEnd, { followBranch: false })) {
        gates.push({ g, E, state });
      }
    }
    if (gates.length > 1) {
      return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, fnStart, fnEnd, error: `在 ${fnName} 中命中 ${gates.length} 处候选 selected-tier 门控分支，为安全起见停止处理` };
    }
    if (gates.length === 1) {
      if (allowed.some((c) => c.state !== 'unpatched')) {
        return { ok: false, status: 'corrupted_allowed_tiers', code: 'ALLOWED_TIERS_MODIFIED', fnName, error: '检测到 allowedTiers 循环被意外修改' };
      }
      return buildArm64RegionResult(buf, fnName, fnStart, fnEnd, gates[0].g, gates[0].g, gates[0].state, gates[0].E, allowed.length, hasFreeTieConst);
    }
  }

  if (ineligible.length === 0) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      fnName,
      fnStart,
      fnEnd,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      error: `在 ${fnName} 中未找到 free-tier 地区限制分支，新版反重力可能已移除或重构该逻辑`,
    };
  }
  if (ineligible.length > 1) {
    return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, fnStart, fnEnd, error: `在 ${fnName || 'ValidateAndOnboardAccount'} 中命中 ${ineligible.length} 处候选分支，为安全起见停止处理` };
  }
  if (allowed.some((c) => c.state !== 'unpatched')) {
    return { ok: false, status: 'corrupted_allowed_tiers', code: 'ALLOWED_TIERS_MODIFIED', fnName, error: '检测到 allowedTiers 循环被意外修改' };
  }

  const hit = ineligible[0];
  return buildArm64RegionResult(buf, fnName, fnStart, fnEnd, hit.p, hit.p + 4, hit.state, hit.T, allowed.length, hasFreeTieConst);
}

/**
 * Select loop/selected-tier candidate first; fall back to `eligibility-stub` only when matching
 * failed softly and `authclient.checkFreeTierEligibility` has a valid `free-tier` anchor.
 */
function selectRegionUnlockWithStubFallback(buf, candidateResults, candidateFns, opts = {}) {
  let analyzed = selectRegionUnlockCandidate(candidateResults);
  if (!analyzed.ok && isEligibilityStubFallbackAllowed(analyzed)) {
    const checkCandidate = candidateFns.find(({ suffix }) => isCheckFreeTierFn(suffix));
    if (checkCandidate) {
      const minOff = Number.isInteger(opts.minOff) ? opts.minOff : 0;
      const fnStart = Math.max(minOff, checkCandidate.fn.fnStart);
      const fnEnd = Math.min(buf.length, checkCandidate.fn.fnEnd);
      const stubRes = analyzeEligibilityFuncStub(buf, {
        fnStart,
        fnEnd,
        fnName: checkCandidate.fn.name,
        arch: opts.arch || 'arm64',
      });
      if (stubRes.ok) {
        analyzed = stubRes;
      }
    }
  }
  return analyzed;
}

module.exports = {
  REGION_FUNC_CANDIDATES,
  ELIGIBILITY_STUB_FUNC,
  REGION_FREE_TIE_BYTES,
  X64_ELIGIBILITY_STUB_BYTES,
  ARM64_ELIGIBILITY_STUB_WORDS,
  ARM64_ELIGIBILITY_STUB_BYTES,
  isCheckFreeTierFn,
  getEligibilityStubBytes,
  getEligibilityStubWords,
  hasEligibilityFreeTieAnchor,
  analyzeEligibilityFuncStub,
  isEligibilityStubFallbackAllowed,
  selectRegionUnlockWithStubFallback,
  sha256Buffer,
  signExtend,
  readCString,
  decodeArm64BneTarget,
  decodeArm64BeqTarget,
  decodeArm64CbzTarget,
  decodeArm64CondBranchTarget,
  decodeArm64UncondBranchTarget,
  isArm64EarlyReturnNil,
  selectRegionUnlockCandidate,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
};
