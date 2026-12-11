#!/usr/bin/env node
'use strict';

const fs = require('fs');
const { assertNotOfficialAntigravityApp } = require('./asar-engine');
const {
  REGION_FUNC_CANDIDATES,
  sha256Buffer,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
  selectRegionUnlockWithStubFallback,
} = require('./binary-utils');

const MH_MAGIC_64 = 0xfeedfacf;
const CPU_TYPE_ARM64 = 0x0100000c;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;

const TARGET_FUNC_SUFFIX = 'authclient.ValidateAndOnboardAccount';

/**
 * Parse Mach-O 64-bit ARM64 __TEXT,__text section and LC_UUID.
 * @param {Buffer} buf
 */
function parseMachOTextSection(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error('目标文件不是有效的 Mach-O 二进制 (长度不足)');
  }
  const magic = buf.readUInt32LE(0);
  if (magic !== MH_MAGIC_64) {
    throw new Error(`非 64-bit Mach-O 文件 (magic=0x${magic.toString(16)})`);
  }
  const cputype = buf.readUInt32LE(4);
  if (cputype !== CPU_TYPE_ARM64) {
    throw new Error(`仅支持 Apple Silicon ARM64 Mach-O (cputype=0x${cputype.toString(16)})`);
  }

  const ncmds = buf.readUInt32LE(16);
  const sizeofcmds = buf.readUInt32LE(20);
  if (32 + sizeofcmds > buf.length) {
    throw new Error('Mach-O load commands 超出文件边界');
  }

  let off = 32;
  let uuid = null;
  let textSection = null;

  for (let i = 0; i < ncmds && off + 8 <= buf.length; i++) {
    const cmd = buf.readUInt32LE(off);
    const cmdsize = buf.readUInt32LE(off + 4);
    if (cmdsize < 8 || off + cmdsize > buf.length) break;

    if (cmd === LC_UUID && cmdsize >= 24) {
      uuid = buf.subarray(off + 8, off + 24).toString('hex');
    } else if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const nsects = buf.readUInt32LE(off + 64);
      let sectOff = off + 72;
      for (let s = 0; s < nsects && sectOff + 80 <= off + cmdsize; s++) {
        const sectname = buf.subarray(sectOff, sectOff + 16).toString('ascii').replace(/\0.*$/, '');
        const segname = buf.subarray(sectOff + 16, sectOff + 32).toString('ascii').replace(/\0.*$/, '');
        if (segname === '__TEXT' && sectname === '__text') {
          const textVA = Number(buf.readBigUInt64LE(sectOff + 32));
          const textSize = Number(buf.readBigUInt64LE(sectOff + 40));
          const textOff = buf.readUInt32LE(sectOff + 48);
          textSection = { textVA, textSize, textOff };
        }
        sectOff += 80;
      }
    }
    off += cmdsize;
  }

  if (!textSection) {
    throw new Error('Mach-O 中未找到 __TEXT,__text 段');
  }

  return {
    ...textSection,
    uuid,
    arch: 'arm64',
    format: 'Mach-O',
  };
}

/**
 * Scan Go .gopclntab to locate a function's [fnStart, fnEnd) file offsets.
 * @param {Buffer} buf
 * @param {number} textOff
 * @param {string} targetSuffix
 */
function findGoFunction(buf, textOff, targetSuffix = TARGET_FUNC_SUFFIX) {
  const res = scanGopclntabBySuffix(buf, [targetSuffix], { minLC: 0x04, textOff });
  if (!res.foundPcln) return { foundPcln: false, name: null };
  const hit = res.funcs[targetSuffix];
  if (!hit) return { foundPcln: true, name: null };
  return {
    foundPcln: true,
    name: hit.name,
    entryOff: hit.entryOff,
    nextEntryOff: hit.nextEntryOff,
    fnStart: hit.fnStart,
    fnEnd: hit.fnEnd,
    nfunc: res.nfunc,
  };
}

/**
 * Analyze authclient.ValidateAndOnboardAccount using adaptive instruction-pattern matching.
 * Distinguishes allowedTiers (BREAK_ONLY) vs ineligibleTiers (HAS_MATCH_BODY) loops without
 * hardcoding SHA-256 or fixed offset +0x294.
 * @param {string|Buffer} filePathOrBuf
 */
function analyzeRegionUnlock(filePathOrBuf) {
  let buf;
  let targetPath = null;
  if (Buffer.isBuffer(filePathOrBuf)) {
    buf = filePathOrBuf;
  } else {
    targetPath = String(filePathOrBuf || '');
    if (!targetPath || !fs.existsSync(targetPath)) {
      return {
        ok: false,
        status: 'missing_file',
        code: 'FILE_NOT_FOUND',
        error: `找不到目标文件: ${targetPath}`,
      };
    }
    buf = fs.readFileSync(targetPath);
  }

  const sha256 = sha256Buffer(buf);

  let macho;
  try {
    macho = parseMachOTextSection(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_MACHO', sha256, error: e.message };
  }

  const goInfo = scanGopclntabBySuffix(buf, REGION_FUNC_CANDIDATES, {
    minLC: 0x04,
    textOff: macho.textOff,
    textVA: macho.textVA,
  });
  if (!goInfo.foundPcln) {
    return {
      ok: false,
      status: 'pclntab_missing',
      code: 'PCLNTAB_NOT_FOUND',
      sha256,
      error: '找不到 Go .gopclntab 符号表，二进制格式可能已变更',
    };
  }

  const candidateFns = REGION_FUNC_CANDIDATES
    .filter((suffix) => Boolean(goInfo.funcs[suffix]))
    .map((suffix) => ({ suffix, fn: goInfo.funcs[suffix] }));

  if (candidateFns.length === 0) {
    return {
      ok: false,
      status: 'symbol_missing',
      code: 'SYMBOL_NOT_FOUND',
      sha256,
      error: `函数表中找不到 ${REGION_FUNC_CANDIDATES.join(' / ')}，新版可能已重命名或重构`,
    };
  }

  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(macho.textOff, fn.fnStart);
    const fnEnd = Math.min(buf.length, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: {
          ok: false,
          status: 'pattern_missing',
          code: 'FUNCTION_TOO_SMALL',
          fnName: fn.name,
          error: `${fn.name} 函数体过短，无法安全匹配`,
        },
      };
    }
    return { suffix, result: analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name) };
  });

  const analyzed = selectRegionUnlockWithStubFallback(buf, candidateResults, candidateFns, {
    minOff: macho.textOff,
    arch: 'arm64',
  });
  if (!analyzed.ok) {
    return { ...analyzed, sha256 };
  }

  return {
    ok: true,
    strategy: analyzed.strategy || 'branch-bypass',
    arch: analyzed.arch || 'arm64',
    status: analyzed.status,
    fnName: analyzed.fnName,
    fnStart: analyzed.fnStart,
    fnEnd: analyzed.fnEnd,
    cmpOffset: Number.isInteger(analyzed.cmpOffset) ? analyzed.cmpOffset : null,
    branchOffset: analyzed.branchOffset,
    branchLength: analyzed.branchLength || 4,
    relOffsetInFn: Number.isInteger(analyzed.relOffsetInFn) ? analyzed.relOffsetInFn : 0,
    targetOffset: analyzed.targetOffset ?? null,
    currentWord: analyzed.currentWord,
    patchedWord: analyzed.patchedWord,
    currentBytes: analyzed.currentBytes,
    patchedBytes: analyzed.patchedBytes,
    allowedTiersCount: analyzed.allowedTiersCount,
    hasFreeTieConst: analyzed.hasFreeTieConst,
    uuid: macho.uuid,
    sha256,
  };
}

/**
 * Apply unconditional branch or entry-stub patch in language_server.
 * Refuses official Antigravity.app paths.
 * @param {string} targetPath
 */
function applyRegionUnlock(targetPath) {
  assertNotOfficialAntigravityApp(targetPath, 'apply region unlock');
  const analysis = analyzeRegionUnlock(targetPath);
  if (!analysis.ok) return analysis;

  if (analysis.status === 'patched') {
    return { ...analysis, alreadyPatched: true };
  }

  const stat = fs.statSync(targetPath);
  const data = fs.readFileSync(targetPath);
  if (
    Buffer.isBuffer(analysis.patchedBytes) &&
    analysis.patchedBytes.length > 0 &&
    Buffer.isBuffer(analysis.currentBytes) &&
    analysis.currentBytes.length === analysis.patchedBytes.length &&
    data.subarray(analysis.branchOffset, analysis.branchOffset + analysis.currentBytes.length).equals(analysis.currentBytes)
  ) {
    analysis.patchedBytes.copy(data, analysis.branchOffset);
  } else if (
    Number.isInteger(analysis.patchedWord) &&
    data.readUInt32LE(analysis.branchOffset) === (analysis.currentWord >>> 0)
  ) {
    data.writeUInt32LE(analysis.patchedWord >>> 0, analysis.branchOffset);
  } else {
    return {
      ok: false,
      code: 'REGION_SITE_CHANGED',
      error: '地区分支指令与分析结果不一致，停止写入以防止破坏二进制',
    };
  }

  const verified = analyzeRegionUnlock(data);
  if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== analysis.branchOffset) {
    return {
      ok: false,
      code: 'REGION_VERIFY_FAILED',
      error: '地区补丁内存校验失败，未写入磁盘',
    };
  }

  const tmpPath = `${targetPath}.region_tmp_${process.pid}`;
  fs.writeFileSync(tmpPath, data);
  fs.chmodSync(tmpPath, stat.mode & 0o777);
  fs.renameSync(tmpPath, targetPath);

  return {
    ...analysis,
    status: 'patched',
    alreadyPatched: false,
    sha256: verified.sha256,
  };
}

function formatHex32(word) {
  return `0x${(word >>> 0).toString(16).padStart(8, '0')}`;
}

function runCli(args = process.argv.slice(2)) {
  let mode = null;
  let target = null;
  let jsonOut = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--analyze') {
      mode = 'analyze';
      target = args[++i];
    } else if (args[i] === '--apply') {
      mode = 'apply';
      target = args[++i];
    } else if (args[i] === '--json') {
      jsonOut = true;
    } else if (args[i] === '-h' || args[i] === '--help') {
      console.log('Usage: node scripts/region-unlock.js <--analyze|--apply> <language_server> [--json]');
      return 0;
    } else if (!target) {
      target = args[i];
    }
  }

  if (!mode || !target) {
    console.error('Usage: node scripts/region-unlock.js <--analyze|--apply> <language_server> [--json]');
    return 2;
  }

  try {
    const res = mode === 'apply' ? applyRegionUnlock(target) : analyzeRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      const fnShort = String(res.fnName || TARGET_FUNC_SUFFIX).split('/').pop();
      if (mode === 'analyze') {
        const extra = res.strategy === 'eligibility-stub' ? ', strategy=eligibility-stub' : '';
        console.log(
          `  [${res.status}] ${fnShort} @ 0x${res.fnStart.toString(16)} (rel +0x${(res.relOffsetInFn ?? 0).toString(16)}, allowedTiers=${res.allowedTiersCount}${extra})`
        );
      } else if (res.alreadyPatched) {
        const detail = res.strategy === 'eligibility-stub'
          ? `eligibility-stub, ${res.branchLength || 12} bytes`
          : formatHex32(res.currentWord);
        console.log(`  already patched: ${fnShort} @ file 0x${res.branchOffset.toString(16)} (${detail})`);
      } else {
        console.log(
          `  找到 ${fnShort} @ file offset 0x${res.fnStart.toString(16)} (len 0x${(res.fnEnd - res.fnStart).toString(16)}, allowedTiers=${res.allowedTiersCount})`
        );
        if (res.strategy === 'eligibility-stub') {
          const hexBytes = Buffer.isBuffer(res.patchedBytes) ? res.patchedBytes.toString('hex') : '';
          console.log(
            `  patched: file 0x${res.branchOffset.toString(16)}  eligibility-stub (${res.branchLength || 12} bytes${hexBytes ? `: ${hexBytes}` : ''})`
          );
        } else {
          const origOp = (((res.currentWord >>> 0) & 0xff000000) >>> 0) === 0xb4000000 ? 'cbz' : 'b.ne';
          console.log(
            `  patched: file 0x${res.branchOffset.toString(16)}  ${formatHex32(res.currentWord)}(${origOp}) -> ${formatHex32(res.patchedWord)}(b)  target 0x${res.targetOffset.toString(16)}`
          );
        }
      }
    } else {
      console.error(res.error || '地区解锁分析失败');
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message }, null, 2));
    } else {
      console.error(err.message);
    }
    return 1;
  }
}

if (require.main === module) {
  process.exit(runCli(process.argv.slice(2)));
}

module.exports = {
  TARGET_FUNC_SUFFIX,
  REGION_FUNC_CANDIDATES,
  parseMachOTextSection,
  findGoFunction,
  analyzeRegionUnlock,
  applyRegionUnlock,
  runCli,
};
