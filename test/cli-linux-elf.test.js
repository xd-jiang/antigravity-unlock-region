'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const cli = require(path.join(ROOT, 'payload', 'dist', 'meter-cli-unlock.js'));

function writeElfSectionHeader(buf, offset, { nameOff, type, flags, addr, fileOff, size, entsize = 0 }) {
  buf.writeUInt32LE(nameOff, offset + 0);
  buf.writeUInt32LE(type, offset + 4);
  buf.writeBigUInt64LE(BigInt(flags), offset + 8);
  buf.writeBigUInt64LE(BigInt(addr), offset + 16);
  buf.writeBigUInt64LE(BigInt(fileOff), offset + 24);
  buf.writeBigUInt64LE(BigInt(size), offset + 32);
  buf.writeUInt32LE(0, offset + 40);
  buf.writeUInt32LE(0, offset + 44);
  buf.writeBigUInt64LE(8n, offset + 48);
  buf.writeBigUInt64LE(BigInt(entsize), offset + 56);
}

/**
 * Build a synthetic Linux ELF64 x86-64 PIE agy CLI binary with:
 * - .text at 0x1000, Go runtime.text at 0x1080 resolved via .rela.dyn firstmoduledata (textStart=0)
 * - authclient.ValidateAndOnboardAccount (allowedTiers BREAK_ONLY + ineligibleTiers HAS_MATCH_BODY)
 * - canary code bytes elsewhere in .text that must remain untouched
 */
function buildSyntheticLinuxCliX64Pie() {
  const buf = Buffer.alloc(0x7000, 0);

  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16); // ET_DYN (PIE)
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x6000n, 40); // e_shoff
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(5, 60);
  buf.writeUInt16LE(4, 62);

  const textOff = 0x1000;
  const textVA = 0x1000;
  const goTextOff = 0x1080; // PIE +0x80 offset inside .text
  const goTextVA = 0x1080;

  // fn1: canary function @ entryOff 0x040
  const canaryEntry = 0x040;
  const canaryOff = goTextOff + canaryEntry;
  Buffer.from('4883ec1031c04883c410c3', 'hex').copy(buf, canaryOff);

  // fn2: ValidateAndOnboardAccount @ entryOff 0x100
  const regEntry = 0x100;
  const regStart = goTextOff + regEntry;

  // Loop 1: allowedTiers (BREAK_ONLY)
  const alwTop = regStart + 0x20;
  buf[alwTop] = 0x48; buf[alwTop + 1] = 0xff; buf[alwTop + 2] = 0xc1;
  buf[alwTop + 3] = 0x7e; buf[alwTop + 4] = 0x29;
  const alwExit = alwTop + 0x2e;
  const alwCmp = alwTop + 0x10;
  Buffer.from('4983fa09', 'hex').copy(buf, alwCmp);
  buf[alwCmp + 4] = 0x75; buf[alwCmp + 5] = 0x18;
  Buffer.from('49ba667265652d746965', 'hex').copy(buf, alwCmp + 6);
  Buffer.from('41807b0872', 'hex').copy(buf, alwCmp + 16);
  buf[alwCmp + 21] = 0x75; buf.writeInt8(alwTop - (alwCmp + 23), alwCmp + 22);
  buf[alwCmp + 23] = 0xeb; buf.writeInt8(alwExit - (alwCmp + 25), alwCmp + 24);

  // Loop 2: ineligibleTiers (HAS_MATCH_BODY)
  const inelTop = regStart + 0x80;
  const inelExit = regStart + 0x180;
  buf[inelTop] = 0x48; buf[inelTop + 1] = 0xff; buf[inelTop + 2] = 0xc0;
  buf[inelTop + 3] = 0x0f; buf[inelTop + 4] = 0x8e; buf.writeInt32LE(inelExit - (inelTop + 9), inelTop + 5);
  const inelCmp = regStart + 0x100;
  const inelBranchOff = inelCmp + 4;
  Buffer.from('4983fb09', 'hex').copy(buf, inelCmp);
  buf[inelBranchOff] = 0x0f; buf[inelBranchOff + 1] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 6), inelBranchOff + 2);
  Buffer.from('49bb667265652d746965', 'hex').copy(buf, inelBranchOff + 6);
  Buffer.from('4d391a', 'hex').copy(buf, inelBranchOff + 16);
  buf[inelBranchOff + 19] = 0x0f; buf[inelBranchOff + 20] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 25), inelBranchOff + 21);
  Buffer.from('41807a0872', 'hex').copy(buf, inelBranchOff + 25);
  buf[inelBranchOff + 30] = 0x0f; buf[inelBranchOff + 31] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 36), inelBranchOff + 32);
  buf[inelBranchOff + 36] = 0x4d; buf[inelBranchOff + 37] = 0x85; buf[inelBranchOff + 38] = 0xe4;

  // .gopclntab at 0x2800 (textStart=0 -> exercises .rela.dyn firstmoduledata resolution)
  const pclnOff = 0x2800;
  const pclnVA = 0x2800;
  const fnNameOff = 0x100;
  const ftOff = 0x600;
  const funcs = [
    { eo: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
    { eo: canaryEntry, name: 'google3/third_party/jetski/cli/model.SelectorModel.canaryFn' },
    { eo: regEntry, name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount' },
  ];
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]).copy(buf, pclnOff);
  buf.writeBigUInt64LE(BigInt(funcs.length), pclnOff + 8);
  buf.writeBigUInt64LE(0n, pclnOff + 24);
  buf.writeBigUInt64LE(BigInt(fnNameOff), pclnOff + 32);
  buf.writeBigUInt64LE(BigInt(ftOff), pclnOff + 64);

  const fnStart = pclnOff + fnNameOff;
  const ft = pclnOff + ftOff;
  const recBase = (funcs.length + 1) * 8 + 16;
  let nc = 0;
  for (let i = 0; i < funcs.length; i++) {
    const nb = Buffer.from(`${funcs[i].name}\0`, 'utf8');
    nb.copy(buf, fnStart + nc);
    const fo = recBase + i * 8;
    buf.writeUInt32LE(funcs[i].eo, ft + i * 8);
    buf.writeUInt32LE(fo, ft + i * 8 + 4);
    buf.writeUInt32LE(funcs[i].eo, ft + fo);
    buf.writeInt32LE(nc, ft + fo + 4);
    nc += nb.length;
  }
  buf.writeUInt32LE(0x980, ft + funcs.length * 8);

  // .rela.dyn at 0x4000
  const relaOff = 0x4000;
  const moddataVA = 0x9000;
  buf.writeBigUInt64LE(BigInt(moddataVA), relaOff + 0);
  buf.writeBigUInt64LE(8n, relaOff + 8);
  buf.writeBigInt64LE(BigInt(pclnVA), relaOff + 16);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xa0), relaOff + 24);
  buf.writeBigUInt64LE(8n, relaOff + 32);
  buf.writeBigInt64LE(BigInt(goTextVA), relaOff + 40);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xb0), relaOff + 48);
  buf.writeBigUInt64LE(8n, relaOff + 56);
  buf.writeBigInt64LE(BigInt(goTextVA), relaOff + 64);

  const shstrOff = 0x5000;
  const shstr = '\0.text\0.lrodata\0.rela.dyn\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');

  writeElfSectionHeader(buf, 0x6000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x6000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x6000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: pclnVA, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x6000 + 3 * 64, { nameOff: 16, type: 4, flags: 2, addr: relaOff, fileOff: relaOff, size: 72, entsize: 24 });
  writeElfSectionHeader(buf, 0x6000 + 4 * 64, { nameOff: 26, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, canaryOff, regStart, alwCmp, inelBranchOff };
}

/**
 * Build a synthetic Linux ELF64 arm64 agy CLI binary with ValidateAndOnboardAccount.
 */
function buildSyntheticLinuxCliArm64() {
  const buf = Buffer.alloc(0x8000, 0);

  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x7000n, 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(4, 60);
  buf.writeUInt16LE(3, 62);

  const textOff = 0x1000;
  const textVA = 0x400000;

  const encBCond = (cond, from, to) => {
    const imm19 = ((to - from) / 4) & 0x7ffff;
    return (0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0;
  };

  // fn1: canary @ 0x040
  const canaryEntry = 0x040;
  const canaryOff = textOff + canaryEntry;
  buf.writeUInt32LE(0xf9400b90, canaryOff);
  buf.writeUInt32LE(0xd65f03c0, canaryOff + 4);

  // fn2: ValidateAndOnboardAccount @ 0x100
  const regEntry = 0x100;
  const regStart = textOff + regEntry;
  const alwT = regStart + 0x20;
  const alwP = regStart + 0x30;
  const alwTailEnd = alwP + 0x18;
  buf.writeUInt32LE(encBCond(0xd, alwT + 4, alwTailEnd), alwT + 4);
  buf.writeUInt32LE(0xf100251f, alwP);
  buf.writeUInt32LE(encBCond(1, alwP + 4, alwT), alwP + 4);
  buf.writeUInt32LE(0x528e4cc9, alwP + 8);
  buf.writeUInt32LE(encBCond(1, alwP + 12, alwT), alwP + 12);
  buf.writeUInt32LE(0x7101c91f, alwP + 16);
  buf.writeUInt32LE(encBCond(1, alwP + 20, alwT), alwP + 20);

  const inelT = regStart + 0x80;
  const inelP = regStart + 0x90;
  const inelTailEnd = inelP + 0x18;
  const inelExit = inelTailEnd + 0x40;
  buf.writeUInt32LE(encBCond(0xd, inelT + 4, inelExit), inelT + 4);
  buf.writeUInt32LE(0xf100251f, inelP);
  const inelBranchOff = inelP + 4;
  buf.writeUInt32LE(encBCond(1, inelBranchOff, inelT), inelBranchOff);
  buf.writeUInt32LE(0x528e4cc9, inelP + 8);
  buf.writeUInt32LE(encBCond(1, inelP + 12, inelT), inelP + 12);
  buf.writeUInt32LE(0x7101c91f, inelP + 16);
  buf.writeUInt32LE(encBCond(1, inelP + 20, inelT), inelP + 20);

  // .gopclntab at 0x2800
  const pclnOff = 0x2800;
  const fnNameOff = 0x100;
  const ftOff = 0x700;
  const funcs = [
    { eo: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
    { eo: canaryEntry, name: 'exa.google/cli/model.SelectorModel.canaryFn' },
    { eo: regEntry, name: 'exa.google/authclient.ValidateAndOnboardAccount' },
  ];
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08]).copy(buf, pclnOff);
  buf.writeBigUInt64LE(BigInt(funcs.length), pclnOff + 8);
  buf.writeBigUInt64LE(BigInt(textVA), pclnOff + 24);
  buf.writeBigUInt64LE(BigInt(fnNameOff), pclnOff + 32);
  buf.writeBigUInt64LE(BigInt(ftOff), pclnOff + 64);

  const fnStart = pclnOff + fnNameOff;
  const ft = pclnOff + ftOff;
  const recBase = (funcs.length + 1) * 8 + 16;
  let nc = 0;
  for (let i = 0; i < funcs.length; i++) {
    const nb = Buffer.from(`${funcs[i].name}\0`, 'utf8');
    nb.copy(buf, fnStart + nc);
    const fo = recBase + i * 8;
    buf.writeUInt32LE(funcs[i].eo, ft + i * 8);
    buf.writeUInt32LE(fo, ft + i * 8 + 4);
    buf.writeUInt32LE(funcs[i].eo, ft + fo);
    buf.writeInt32LE(nc, ft + fo + 4);
    nc += nb.length;
  }
  buf.writeUInt32LE(0x880, ft + funcs.length * 8);

  const shstrOff = 0x6000;
  const shstr = '\0.text\0.gopclntab\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');
  writeElfSectionHeader(buf, 0x7000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x7000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: 0x500000, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 3 * 64, { nameOff: 18, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, canaryOff, alwP, inelBranchOff };
}

test('meter-cli-unlock detects & patches Linux ELF64 x86-64 PIE agy CLI region unlock cleanly', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-cli-x64-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(tmp, 'backups');
    const cliBin = path.join(homeDir, '.local', 'bin', 'agy');
    fs.mkdirSync(path.dirname(cliBin), { recursive: true });

    const fx = buildSyntheticLinuxCliX64Pie();
    const origAllowed = Buffer.from(fx.buf.subarray(fx.alwCmp, fx.alwCmp + 25));
    const origCanary = Buffer.from(fx.buf.subarray(fx.canaryOff, fx.canaryOff + 11));
    fs.writeFileSync(cliBin, fx.buf, { mode: 0o755 });

    // Auto-detect via homeDir (~/.local/bin/agy)
    const pre = cli.analyzeAgyCli(null, { homeDir, stateDir, backupDir });
    assert.equal(pre.ok, true);
    assert.equal(pre.found, true);
    assert.equal(pre.format, 'ELF64');
    assert.equal(pre.arch, 'x86-64');
    assert.equal(pre.goTextSource, 'rela_firstmoduledata');
    assert.equal(pre.status, 'unpatched');
    assert.equal(pre.regionUnlock.status, 'unpatched');

    const res = cli.applyAgyCliUnlock({
      homeDir,
      stateDir,
      backupDir,
      skipCodesign: true,
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.changed, true);
    assert.equal(res.format, 'ELF64');
    assert.equal(res.arch, 'x86-64');
    assert.deepEqual(res.patchedHooks, ['ValidateAndOnboardAccount']);
    assert.equal(res.analysis.status, 'patched');

    const disk = fs.readFileSync(cliBin);
    assert.equal(disk[fx.inelBranchOff], 0x90);
    assert.equal(disk[fx.inelBranchOff + 1], 0xe9);
    assert.deepEqual(disk.subarray(fx.alwCmp, fx.alwCmp + 25), origAllowed);
    assert.deepEqual(disk.subarray(fx.canaryOff, fx.canaryOff + 11), origCanary);
    assert.equal(fs.existsSync(path.join(homeDir, '.gemini', 'config', 'config.json')), false);

    // Idempotent re-apply
    const resAgain = cli.applyAgyCliUnlock({
      homeDir,
      stateDir,
      backupDir,
      skipCodesign: true,
    });
    assert.equal(resAgain.ok, true);
    assert.equal(resAgain.changed, false);
    assert.equal(resAgain.alreadyPatched, true);

    // Fail-closed when ValidateAndOnboardAccount exists but pattern is unrecognised
    const brokenBin = path.join(tmp, 'agy-broken-region');
    const brokenBuf = Buffer.from(fx.buf);
    brokenBuf.fill(0, fx.regStart, fx.regStart + 0x200);
    fs.writeFileSync(brokenBin, brokenBuf, { mode: 0o755 });
    const brokenRes = cli.applyAgyCliUnlock({
      binaryPath: brokenBin,
      homeDir: path.join(tmp, 'broken-home'),
      stateDir,
      backupDir,
      skipBackup: true,
      skipCodesign: true,
    });
    assert.equal(brokenRes.ok, false);
    assert.equal(brokenRes.code, 'PATTERN_NOT_FOUND');
    assert.deepEqual(fs.readFileSync(brokenBin), brokenBuf);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('meter-cli-unlock patches Linux ELF64 arm64 agy CLI region unlock cleanly', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-cli-a64-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(tmp, 'backups');
    const cliBin = path.join(homeDir, '.local', 'bin', 'agy');
    fs.mkdirSync(path.dirname(cliBin), { recursive: true });

    const fx = buildSyntheticLinuxCliArm64();
    const origAllowedWord = fx.buf.readUInt32LE(fx.alwP + 4);
    const origCanary = Buffer.from(fx.buf.subarray(fx.canaryOff, fx.canaryOff + 8));
    fs.writeFileSync(cliBin, fx.buf, { mode: 0o755 });

    const res = cli.applyAgyCliUnlock({
      binaryPath: cliBin,
      homeDir,
      stateDir,
      backupDir,
      skipCodesign: true,
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.changed, true);
    assert.deepEqual(res.patchedHooks, ['ValidateAndOnboardAccount']);
    assert.equal(res.analysis.format, 'ELF64');
    assert.equal(res.analysis.arch, 'arm64');
    assert.equal(res.analysis.status, 'patched');

    const disk = fs.readFileSync(cliBin);
    assert.equal(disk.readUInt32LE(fx.alwP + 4), origAllowedWord);
    assert.equal(((disk.readUInt32LE(fx.inelBranchOff) & 0xfc000000) >>> 0), 0x14000000);
    assert.deepEqual(disk.subarray(fx.canaryOff, fx.canaryOff + 8), origCanary);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('unlock/agy-cli/agy-patch.py matches Node ELF64 CLI region unlock on both x86-64 PIE and arm64', (t) => {
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (pyCheck.status !== 0) {
    t.skip('python3 not available in test environment');
    return;
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-agy-py-'));
  try {
    const pyScript = path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py');
    for (const [label, fx] of [
      ['x64', buildSyntheticLinuxCliX64Pie()],
      ['arm64', buildSyntheticLinuxCliArm64()],
    ]) {
      const binPath = path.join(tmp, `agy_${label}`);
      fs.writeFileSync(binPath, fx.buf, { mode: 0o755 });

      const rPatch = spawnSync(
        'python3',
        [pyScript, '--binary', binPath, '--in-place'],
        { encoding: 'utf8' }
      );
      assert.equal(rPatch.status, 0, `agy-patch.py ${label} failed: ${rPatch.stderr}\n${rPatch.stdout}`);

      const analyzed = cli.analyzeAgyCli(binPath, { homeDir: path.join(tmp, `home_${label}`), stateDir: tmp });
      assert.equal(analyzed.status, 'patched');
      assert.equal(analyzed.regionUnlock.status, 'patched');

      const rAgain = spawnSync(
        'python3',
        [pyScript, '--binary', binPath, '--in-place'],
        { encoding: 'utf8' }
      );
      assert.equal(rAgain.status, 0, `agy-patch.py ${label} idempotent re-run failed: ${rAgain.stderr}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('build-hakimi.sh --cli-only patches Linux ELF64 agy CLI without requiring macOS desktop bundle or codesign', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-sh-cli-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const cliBin = path.join(homeDir, '.local', 'bin', 'agy');
    fs.mkdirSync(path.dirname(cliBin), { recursive: true });
    const fx = buildSyntheticLinuxCliX64Pie();
    fs.writeFileSync(cliBin, fx.buf, { mode: 0o755 });

    const res = spawnSync(
      'bash',
      [path.join(ROOT, 'build-hakimi.sh'), '--cli-only', '--cli-bin', cliBin],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          HOME: homeDir,
          HAKIMI_STATE_DIR: stateDir,
        },
      }
    );
    assert.equal(res.status, 0, `build-hakimi.sh --cli-only failed: ${res.stderr}\n${res.stdout}`);
    const after = cli.analyzeAgyCli(cliBin, { homeDir, stateDir });
    assert.equal(after.status, 'patched');
    assert.equal(after.regionUnlock.status, 'patched');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('linux/hakimi-linux.py and hakimi-linux.sh pass syntax check, patch/restore agy + hub language_server, and enforce guards', (t) => {
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (pyCheck.status !== 0) {
    t.skip('python3 not available in test environment');
    return;
  }

  const pyScript = path.join(ROOT, 'linux', 'hakimi-linux.py');
  const shScript = path.join(ROOT, 'linux', 'hakimi-linux.sh');

  // 1. Syntax checks for both Python script and bash wrapper
  const astCheck = spawnSync(
    'python3',
    ['-c', 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1])', pyScript],
    { encoding: 'utf8' }
  );
  assert.equal(astCheck.status, 0, `hakimi-linux.py AST parse failed: ${astCheck.stderr}`);

  const bashCheck = spawnSync('bash', ['-n', shScript], { encoding: 'utf8' });
  assert.equal(bashCheck.status, 0, `hakimi-linux.sh bash -n failed: ${bashCheck.stderr}`);

  // Verify systemd ExecStart escaping handles %, quotes, backslashes, and rejects newlines
  const escCheck = spawnSync(
    'python3',
    [
      '-c',
      [
        'import importlib.util, sys',
        'spec = importlib.util.spec_from_file_location("hl", sys.argv[1])',
        'mod = importlib.util.module_from_spec(spec)',
        'spec.loader.exec_module(mod)',
        'assert mod.escape_systemd_exec_arg(\'/tmp/a%b"c\\\\d\') == \'"/tmp/a%%b\\\\"c\\\\\\\\d"\'',
        'try:',
        '    mod.escape_systemd_exec_arg("/tmp/bad\\npath")',
        '    raise AssertionError("expected newline rejection")',
        'except mod.PatchError:',
        '    pass',
      ].join('\n'),
      pyScript,
    ],
    { encoding: 'utf8' }
  );
  assert.equal(escCheck.status, 0, `escape_systemd_exec_arg check failed: ${escCheck.stderr}`);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-linux-tool-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const agyBin = path.join(homeDir, '.local', 'bin', 'agy');
    const agyRealBin = path.join(homeDir, '.local', 'bin', 'agy.real');
    const hubLsBin = path.join(homeDir, '.antigravity-hub-server', 'bin', '2.35.0-linux-arm64', 'language_server');
    fs.mkdirSync(path.dirname(agyBin), { recursive: true });
    fs.mkdirSync(path.dirname(hubLsBin), { recursive: true });

    const fxX64 = buildSyntheticLinuxCliX64Pie();
    const fxA64 = buildSyntheticLinuxCliArm64();
    const origX64Buf = Buffer.from(fxX64.buf);
    const origA64Buf = Buffer.from(fxA64.buf);
    const origX64Allowed = Buffer.from(fxX64.buf.subarray(fxX64.alwCmp, fxX64.alwCmp + 25));
    const origX64Canary = Buffer.from(fxX64.buf.subarray(fxX64.canaryOff, fxX64.canaryOff + 11));
    const origA64AllowedWord = fxA64.buf.readUInt32LE(fxA64.alwP + 4);
    const origA64Canary = Buffer.from(fxA64.buf.subarray(fxA64.canaryOff, fxA64.canaryOff + 8));

    fs.writeFileSync(agyBin, fxX64.buf, { mode: 0o755 });
    fs.writeFileSync(agyRealBin, fxX64.buf, { mode: 0o755 });
    fs.writeFileSync(hubLsBin, fxA64.buf, { mode: 0o755 });

    const env = {
      ...process.env,
      HOME: homeDir,
      HAKIMI_LINUX_STATE_DIR: stateDir,
      AGY_CLI_BIN: '',
    };
    const runTool = (args, useShell = false) =>
      spawnSync(useShell ? 'bash' : 'python3', [useShell ? shScript : pyScript, ...args], {
        encoding: 'utf8',
        env,
      });

    // 2. Empty manifest restore --json still emits valid JSON error
    const emptyRestore = runTool(['restore', '--json']);
    assert.equal(emptyRestore.status, 1);
    const emptyRestoreJson = JSON.parse(emptyRestore.stdout);
    assert.equal(emptyRestoreJson.ok, false);
    assert.ok(Array.isArray(emptyRestoreJson.results));

    // 3. Auto-discovery via bash wrapper picks up agy, agy.real, and hub language_server
    const autoStatus = runTool(['status', '--json'], true);
    assert.equal(autoStatus.status, 1, 'unpatched targets should return exit code 1');
    const autoJson = JSON.parse(autoStatus.stdout);
    assert.equal(autoJson.ok, true);
    const byPath = new Map(autoJson.targets.map((item) => [item.path, item]));
    assert.equal(byPath.get(agyBin)?.kind, 'agy');
    assert.equal(byPath.get(agyBin)?.status, 'unpatched');
    assert.equal(byPath.get(agyRealBin)?.kind, 'agy');
    assert.equal(byPath.get(hubLsBin)?.kind, 'language_server');
    assert.equal(byPath.get(hubLsBin)?.arch, 'arm64');
    assert.equal(byPath.get(hubLsBin)?.status, 'unpatched');

    // 4. Dry-run reports would_patch without modifying binaries or creating backups
    const dryRun = runTool(['patch', '--dry-run', '--json', '--binary', agyBin, '--binary', hubLsBin]);
    assert.equal(dryRun.status, 0, dryRun.stderr);
    const dryJson = JSON.parse(dryRun.stdout);
    assert.equal(dryJson.ok, true);
    assert.deepEqual(dryJson.results.map((r) => r.status), ['would_patch', 'would_patch']);
    assert.deepEqual(fs.readFileSync(agyBin), origX64Buf);
    assert.deepEqual(fs.readFileSync(hubLsBin), origA64Buf);
    assert.equal(fs.existsSync(path.join(stateDir, 'backups', 'manifest.json')), false);

    // 5. Apply patch to both x86-64 PIE and arm64 targets, verify consistency with Node analyzer
    const patched = runTool(['patch', '--json', '--binary', agyBin, '--binary', hubLsBin]);
    assert.equal(patched.status, 0, patched.stderr);
    const patchJson = JSON.parse(patched.stdout);
    assert.equal(patchJson.ok, true);
    assert.deepEqual(patchJson.results.map((r) => [r.status, r.changed]), [
      ['patched', true],
      ['patched', true],
    ]);

    const diskX64 = fs.readFileSync(agyBin);
    assert.equal(diskX64[fxX64.inelBranchOff], 0x90);
    assert.equal(diskX64[fxX64.inelBranchOff + 1], 0xe9);
    assert.deepEqual(diskX64.subarray(fxX64.alwCmp, fxX64.alwCmp + 25), origX64Allowed);
    assert.deepEqual(diskX64.subarray(fxX64.canaryOff, fxX64.canaryOff + 11), origX64Canary);

    const diskA64 = fs.readFileSync(hubLsBin);
    assert.equal(diskA64.readUInt32LE(fxA64.alwP + 4), origA64AllowedWord);
    assert.equal(((diskA64.readUInt32LE(fxA64.inelBranchOff) & 0xfc000000) >>> 0), 0x14000000);
    assert.deepEqual(diskA64.subarray(fxA64.canaryOff, fxA64.canaryOff + 8), origA64Canary);

    // Cross-check with Node engine
    assert.equal(cli.analyzeAgyCli(agyBin, { homeDir, stateDir }).status, 'patched');
    assert.equal(cli.analyzeAgyCli(hubLsBin, { homeDir, stateDir }).status, 'patched');

    // Status now returns 0 for patched targets; re-patch is idempotent
    const postStatus = runTool(['status', '--json', '--binary', agyBin, '--binary', hubLsBin]);
    assert.equal(postStatus.status, 0, postStatus.stderr);
    const postJson = JSON.parse(postStatus.stdout);
    assert.equal(postJson.summary.patched, 2);
    assert.equal(postJson.summary.unpatched, 0);

    const repatch = runTool(['patch', '--json', '--binary', agyBin, '--binary', hubLsBin]);
    assert.equal(repatch.status, 0);
    const repatchJson = JSON.parse(repatch.stdout);
    assert.deepEqual(repatchJson.results.map((r) => r.changed), [false, false]);

    // 6. Restore guards against externally replaced binary unless --force is passed
    const modifiedAgy = Buffer.from(diskX64);
    modifiedAgy[0x3f] ^= 0xff;
    fs.writeFileSync(agyBin, modifiedAgy, { mode: 0o755 });

    const blockedRestore = runTool(['restore', '--json', '--binary', agyBin]);
    assert.equal(blockedRestore.status, 1);
    const blockedJson = JSON.parse(blockedRestore.stdout);
    assert.equal(blockedJson.ok, false);
    assert.match(blockedJson.results[0].error, /--force/);
    assert.deepEqual(fs.readFileSync(agyBin), modifiedAgy);

    const forcedRestore = runTool(['restore', '--json', '--force', '--binary', agyBin]);
    assert.equal(forcedRestore.status, 0, forcedRestore.stderr);
    assert.deepEqual(fs.readFileSync(agyBin), origX64Buf);

    // Normal restore of unmodified patched hub language_server restores exact original bytes
    const normalRestore = runTool(['restore', '--json', '--binary', hubLsBin]);
    assert.equal(normalRestore.status, 0, normalRestore.stderr);
    const normalRestoreJson = JSON.parse(normalRestore.stdout);
    assert.equal(normalRestoreJson.ok, true);
    assert.equal(normalRestoreJson.results[0].status, 'unpatched');
    assert.deepEqual(fs.readFileSync(hubLsBin), origA64Buf);

    // 7. Official /Applications/Antigravity.app guard on patch & restore
    const officialPath = '/Applications/Antigravity.app/Contents/Resources/bin/language_server';
    const officialPatch = runTool(['patch', '--json', '--binary', officialPath]);
    assert.equal(officialPatch.status, 1);
    const officialPatchJson = JSON.parse(officialPatch.stdout);
    assert.equal(officialPatchJson.ok, false);
    assert.match(officialPatchJson.results[0].error, /Antigravity\.app/);

    const poisonedManifestPath = path.join(stateDir, 'backups', 'manifest.json');
    const manifestObj = JSON.parse(fs.readFileSync(poisonedManifestPath, 'utf8'));
    manifestObj.entries[officialPath] = {
      backup: path.join(stateDir, 'backups', 'fake.orig'),
      original_sha256: '0'.repeat(64),
      patched_sha256: '0'.repeat(64),
    };
    fs.writeFileSync(poisonedManifestPath, JSON.stringify(manifestObj, null, 2));

    const officialRestore = runTool(['restore', '--json', '--force', '--binary', officialPath]);
    assert.equal(officialRestore.status, 1);
    const officialRestoreJson = JSON.parse(officialRestore.stdout);
    assert.equal(officialRestoreJson.ok, false);
    assert.match(officialRestoreJson.results[0].error, /Antigravity\.app/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

/**
 * Build synthetic Linux ELF64 x86-64 PIE binary matching agy CLI 1.5.25+ layout:
 * - ValidateAndOnboardAccount is a thin caller without free-tier loops
 * - checkFreeTierEligibility holds Loop 1 (allowedTiers early `xor eax,eax; leave; ret`)
 *   and Loop 2 (ineligibleTiers match body)
 */
function buildSyntheticLinuxCliX64ExtractedCheck({ duplicateInValidate = false } = {}) {
  const buf = Buffer.alloc(0x8000, 0);

  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16); // ET_DYN (PIE)
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x7000n, 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(5, 60);
  buf.writeUInt16LE(4, 62);

  const textOff = 0x1000;
  const textVA = 0x1000;
  const goTextOff = 0x1080;
  const goTextVA = 0x1080;

  const valEntry = 0x100;
  const valStart = goTextOff + valEntry;
  if (duplicateInValidate) {
    const dupTop = valStart + 0x20;
    const dupExit = valStart + 0x120;
    buf[dupTop] = 0x48; buf[dupTop + 1] = 0xff; buf[dupTop + 2] = 0xc0;
    buf[dupTop + 3] = 0x0f; buf[dupTop + 4] = 0x8e; buf.writeInt32LE(dupExit - (dupTop + 9), dupTop + 5);
    const dupCmp = valStart + 0x80;
    const dupBr = dupCmp + 4;
    Buffer.from('4883ff09', 'hex').copy(buf, dupCmp);
    buf[dupBr] = 0x0f; buf[dupBr + 1] = 0x85; buf.writeInt32LE(dupTop - (dupBr + 6), dupBr + 2);
    Buffer.from('48bf667265652d746965', 'hex').copy(buf, dupBr + 6);
    Buffer.from('48393e', 'hex').copy(buf, dupBr + 16);
    buf[dupBr + 19] = 0x0f; buf[dupBr + 20] = 0x85; buf.writeInt32LE(dupTop - (dupBr + 25), dupBr + 21);
    Buffer.from('807e0872', 'hex').copy(buf, dupBr + 25);
    buf[dupBr + 29] = 0x0f; buf[dupBr + 30] = 0x85; buf.writeInt32LE(dupTop - (dupBr + 35), dupBr + 31);
    buf[dupBr + 35] = 0x48; buf[dupBr + 36] = 0x85; buf[dupBr + 37] = 0xd2;
  } else {
    Buffer.from('e8000200004885c0c9c3', 'hex').copy(buf, valStart);
  }

  const chkEntry = 0x300;
  const chkStart = goTextOff + chkEntry;

  // Loop 1: allowedTiers with direct loopTop jne AND early `xor eax,eax; leave; ret` (exercises isX64EarlyReturnNil!)
  const alwTop = chkStart + 0x20;
  const alwCmp = chkStart + 0x38;
  const alwRet = alwCmp + 28; // jmp -> alwRet (31 c0 c9 c3)
  const alwExit = alwRet + 4;
  buf[alwTop] = 0x48; buf[alwTop + 1] = 0xff; buf[alwTop + 2] = 0xc7;
  buf[alwTop + 3] = 0x7e; buf.writeInt8(alwExit - (alwTop + 5), alwTop + 4);
  Buffer.from('4983f809', 'hex').copy(buf, alwCmp);
  buf[alwCmp + 4] = 0x75; buf.writeInt8(alwTop - (alwCmp + 6), alwCmp + 5); // jne alwTop (even without trampoline!)
  Buffer.from('49b8667265652d746965', 'hex').copy(buf, alwCmp + 6);
  Buffer.from('4180790872', 'hex').copy(buf, alwCmp + 16);
  buf[alwCmp + 21] = 0x75; buf.writeInt8(alwTop - (alwCmp + 23), alwCmp + 22);
  buf[alwCmp + 23] = 0xeb; buf.writeInt8(alwRet - (alwCmp + 25), alwCmp + 24);
  Buffer.from('31c0c9c3', 'hex').copy(buf, alwRet); // xor eax, eax; leave; ret

  // Loop 2: ineligibleTiers (HAS_MATCH_BODY)
  const inelTop = chkStart + 0xa0;
  const inelExit = chkStart + 0x1a0;
  buf[inelTop] = 0x48; buf[inelTop + 1] = 0xff; buf[inelTop + 2] = 0xc0;
  buf[inelTop + 3] = 0x0f; buf[inelTop + 4] = 0x8e; buf.writeInt32LE(inelExit - (inelTop + 9), inelTop + 5);
  const inelCmp = chkStart + 0x120;
  const inelBranchOff = inelCmp + 4;
  Buffer.from('4883ff09', 'hex').copy(buf, inelCmp);
  buf[inelBranchOff] = 0x0f; buf[inelBranchOff + 1] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 6), inelBranchOff + 2);
  Buffer.from('48bf667265652d746965', 'hex').copy(buf, inelBranchOff + 6);
  Buffer.from('48393e', 'hex').copy(buf, inelBranchOff + 16);
  buf[inelBranchOff + 19] = 0x0f; buf[inelBranchOff + 20] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 25), inelBranchOff + 21);
  Buffer.from('807e0872', 'hex').copy(buf, inelBranchOff + 25);
  buf[inelBranchOff + 29] = 0x0f; buf[inelBranchOff + 30] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 35), inelBranchOff + 31);
  buf[inelBranchOff + 35] = 0x48; buf[inelBranchOff + 36] = 0x85; buf[inelBranchOff + 37] = 0xd2;

  const pclnOff = 0x3800;
  const pclnVA = 0x3800;
  const fnNameOff = 0x100;
  const ftOff = 0x600;
  const funcs = [
    { eo: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
    { eo: valEntry, name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount' },
    { eo: chkEntry, name: 'google3/third_party/jetski/language_server/auth_client/authclient.checkFreeTierEligibility' },
  ];
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]).copy(buf, pclnOff);
  buf.writeBigUInt64LE(BigInt(funcs.length), pclnOff + 8);
  buf.writeBigUInt64LE(0n, pclnOff + 24);
  buf.writeBigUInt64LE(BigInt(fnNameOff), pclnOff + 32);
  buf.writeBigUInt64LE(BigInt(ftOff), pclnOff + 64);

  const fnStart = pclnOff + fnNameOff;
  const ft = pclnOff + ftOff;
  const recBase = (funcs.length + 1) * 8 + 16;
  let nc = 0;
  for (let i = 0; i < funcs.length; i++) {
    const nb = Buffer.from(`${funcs[i].name}\0`, 'utf8');
    nb.copy(buf, fnStart + nc);
    const fo = recBase + i * 8;
    buf.writeUInt32LE(funcs[i].eo, ft + i * 8);
    buf.writeUInt32LE(fo, ft + i * 8 + 4);
    buf.writeUInt32LE(funcs[i].eo, ft + fo);
    buf.writeInt32LE(nc, ft + fo + 4);
    nc += nb.length;
  }
  buf.writeUInt32LE(0x980, ft + funcs.length * 8);

  const relaOff = 0x5000;
  const moddataVA = 0x9000;
  buf.writeBigUInt64LE(BigInt(moddataVA), relaOff + 0);
  buf.writeBigUInt64LE(8n, relaOff + 8);
  buf.writeBigUInt64LE(BigInt(pclnVA), relaOff + 16);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xa0), relaOff + 24);
  buf.writeBigUInt64LE(8n, relaOff + 32);
  buf.writeBigUInt64LE(BigInt(goTextVA), relaOff + 40);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xb0), relaOff + 48);
  buf.writeBigUInt64LE(8n, relaOff + 56);
  buf.writeBigUInt64LE(BigInt(goTextVA), relaOff + 64);

  const shstrOff = 0x6000;
  const shstr = '\0.text\0.lrodata\0.rela.dyn\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');

  writeElfSectionHeader(buf, 0x7000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x7000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1800 });
  writeElfSectionHeader(buf, 0x7000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: pclnVA, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 3 * 64, { nameOff: 16, type: 4, flags: 2, addr: relaOff, fileOff: relaOff, size: 72, entsize: 24 });
  writeElfSectionHeader(buf, 0x7000 + 4 * 64, { nameOff: 26, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, alwCmp, inelBranchOff };
}

test('Node, agy-patch.py, and hakimi-linux.py all support refactored authclient.checkFreeTierEligibility on Linux x86-64 PIE and fail closed on ambiguity', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-x64-extracted-'));
  try {
    const fx = buildSyntheticLinuxCliX64ExtractedCheck();
    const origAllowed = Buffer.from(fx.buf.subarray(fx.alwCmp, fx.alwCmp + 25));
    const binNode = path.join(tmp, 'agy_node');
    const binPy = path.join(tmp, 'agy_py');
    const binLinux = path.join(tmp, 'agy_linux');
    fs.writeFileSync(binNode, fx.buf, { mode: 0o755 });
    fs.writeFileSync(binPy, fx.buf, { mode: 0o755 });
    fs.writeFileSync(binLinux, fx.buf, { mode: 0o755 });

    // 1. Node meter-cli-unlock
    const pre = cli.analyzeAgyCli(binNode, { homeDir: path.join(tmp, 'h1'), stateDir: path.join(tmp, 's1') });
    assert.equal(pre.ok, true);
    assert.equal(pre.status, 'unpatched');
    assert.match(pre.regionUnlock.fnName, /authclient\.checkFreeTierEligibility$/);
    assert.equal(pre.regionUnlock.allowedTiersCount, 1);

    const applied = cli.applyAgyCliUnlock({
      binaryPath: binNode,
      homeDir: path.join(tmp, 'h1'),
      stateDir: path.join(tmp, 's1'),
      backupDir: path.join(tmp, 'b1'),
      skipCodesign: true,
    });
    assert.equal(applied.ok, true, applied.error);
    assert.equal(applied.changed, true);
    assert.deepEqual(applied.patchedHooks, ['checkFreeTierEligibility']);
    assert.equal(applied.analysis.status, 'patched');
    const diskNode = fs.readFileSync(binNode);
    assert.equal(diskNode[fx.inelBranchOff], 0x90);
    assert.equal(diskNode[fx.inelBranchOff + 1], 0xe9);
    assert.deepEqual(diskNode.subarray(fx.alwCmp, fx.alwCmp + 25), origAllowed);

    // 2. Fail-closed when both ValidateAndOnboardAccount and checkFreeTierEligibility match
    const dup = buildSyntheticLinuxCliX64ExtractedCheck({ duplicateInValidate: true });
    const dupBin = path.join(tmp, 'agy_dup');
    fs.writeFileSync(dupBin, dup.buf, { mode: 0o755 });
    const dupRes = cli.applyAgyCliUnlock({
      binaryPath: dupBin,
      homeDir: path.join(tmp, 'h2'),
      stateDir: path.join(tmp, 's2'),
      skipBackup: true,
      skipCodesign: true,
    });
    assert.equal(dupRes.ok, false);
    assert.equal(dupRes.code, 'AMBIGUOUS_MATCH');
    assert.deepEqual(fs.readFileSync(dupBin), dup.buf);

    const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
    if (pyCheck.status !== 0) {
      t.skip('python3 not available in test environment');
      return;
    }

    // 3. unlock/agy-cli/agy-patch.py
    const pyScript = path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py');
    const rPy = spawnSync('python3', [pyScript, '--binary', binPy, '--in-place'], { encoding: 'utf8' });
    assert.equal(rPy.status, 0, rPy.stderr + rPy.stdout);
    assert.match(rPy.stdout, /authclient\.checkFreeTierEligibility/);
    assert.equal(cli.analyzeAgyCli(binPy, { homeDir: path.join(tmp, 'h3'), stateDir: tmp }).status, 'patched');

    // 4. linux/hakimi-linux.py
    const linuxScript = path.join(ROOT, 'linux', 'hakimi-linux.py');
    const env = { ...process.env, HAKIMI_LINUX_STATE_DIR: path.join(tmp, 'linux-state') };
    const rLinux = spawnSync('python3', [linuxScript, 'patch', '--json', '--binary', binLinux], { encoding: 'utf8', env });
    assert.equal(rLinux.status, 0, rLinux.stderr + rLinux.stdout);
    const jLinux = JSON.parse(rLinux.stdout);
    assert.equal(jLinux.ok, true);
    assert.equal(jLinux.results[0].status, 'patched');
    assert.equal(jLinux.results[0].changed, true);
    assert.equal(cli.analyzeAgyCli(binLinux, { homeDir: path.join(tmp, 'h4'), stateDir: tmp }).status, 'patched');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

/**
 * Build synthetic Linux ELF64 x86-64 PIE binary matching agy CLI 1.5.28+ layout:
 * - checkFreeTierEligibility holds Loop 1 (allowedTiers early `xor eax,eax; leave; ret`),
 *   Loop 2 (forward-skip "free-tier" check with 6-byte alignment NOP before `je loopTop`),
 *   a decoy `je` to `xor esi,esi; xor edi,edi; jmp err` adjacent to `retNil`,
 *   and the selected-tier `testq %rdx, %rdx; je retNil` convergence gate.
 */
function buildSyntheticLinuxCliX64SelectedGate({ duplicateGate = false } = {}) {
  const buf = Buffer.alloc(0x8000, 0);

  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16); // ET_DYN (PIE)
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x7000n, 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(5, 60);
  buf.writeUInt16LE(4, 62);

  const textOff = 0x1000;
  const textVA = 0x1000;
  const goTextOff = 0x1080;
  const goTextVA = 0x1080;

  const valEntry = 0x100;
  Buffer.from('e8000200004885c0c9c3', 'hex').copy(buf, goTextOff + valEntry);

  const chkEntry = 0x300;
  const chkStart = goTextOff + chkEntry;

  // Loop 1: allowedTiers with early `xor eax,eax; leave; ret`
  const alwTop = chkStart + 0x20;
  const alwCmp = chkStart + 0x38;
  const alwRet = alwCmp + 28;
  const alwExit = alwRet + 4;
  buf[alwTop] = 0x48; buf[alwTop + 1] = 0xff; buf[alwTop + 2] = 0xc7;
  buf[alwTop + 3] = 0x7e; buf.writeInt8(alwExit - (alwTop + 5), alwTop + 4);
  Buffer.from('4983f809', 'hex').copy(buf, alwCmp);
  buf[alwCmp + 4] = 0x75; buf.writeInt8(alwTop - (alwCmp + 6), alwCmp + 5);
  Buffer.from('49b8667265652d746965', 'hex').copy(buf, alwCmp + 6);
  Buffer.from('4180790872', 'hex').copy(buf, alwCmp + 16);
  buf[alwCmp + 21] = 0x75; buf.writeInt8(alwTop - (alwCmp + 23), alwCmp + 22);
  buf[alwCmp + 23] = 0xeb; buf.writeInt8(alwRet - (alwCmp + 25), alwCmp + 24);
  Buffer.from('31c0c9c3', 'hex').copy(buf, alwRet);

  // Loop 2: 1.5.28+ forward-skip "free-tier" check with 6-byte nopw before `je inelTop`
  const inelTop = chkStart + 0xa0;
  const inelCmp = chkStart + 0x120;
  const inelMismatch = inelCmp + 0x26; // 0x146
  const loopEnd = inelMismatch + 8; // 0x14e
  buf[inelTop] = 0x48; buf[inelTop + 1] = 0xff; buf[inelTop + 2] = 0xc1;
  buf[inelTop + 3] = 0x0f; buf[inelTop + 4] = 0x8e; buf.writeInt32LE(loopEnd - (inelTop + 9), inelTop + 5);

  Buffer.from('4983f909', 'hex').copy(buf, inelCmp); // cmpq $9, %r9
  buf[inelCmp + 4] = 0x75; buf.writeInt8(inelMismatch - (inelCmp + 6), inelCmp + 5); // jne inelMismatch
  Buffer.from('49b9667265652d746965', 'hex').copy(buf, inelCmp + 6); // movabsq "free-tie", %r9
  Buffer.from('4d3908', 'hex').copy(buf, inelCmp + 16); // cmpq %r9, (%r8)
  buf[inelCmp + 19] = 0x75; buf.writeInt8(inelMismatch - (inelCmp + 21), inelCmp + 20); // jne inelMismatch
  Buffer.from('4180780872', 'hex').copy(buf, inelCmp + 21); // cmpb $'r', 8(%r8)
  Buffer.from('660f1f440000', 'hex').copy(buf, inelCmp + 26); // nopw (%rax,%rax)
  buf[inelCmp + 32] = 0x0f; buf[inelCmp + 33] = 0x84; buf.writeInt32LE(inelTop - (inelCmp + 38), inelCmp + 34); // je inelTop
  Buffer.from('4889f0', 'hex').copy(buf, inelMismatch); // movq %rsi, %rax
  buf[inelMismatch + 3] = 0xe9; buf.writeInt32LE(inelTop - (inelMismatch + 8), inelMismatch + 4); // jmp inelTop

  // Post-loop: decoy `je` to pre-epilogue `xor esi,esi; xor edi,edi; jmp err`, plus real `testq %rdx,%rdx; je retNil`
  const decoyTestOff = loopEnd + 0x20;
  const gateTestOff = loopEnd + 0x50;
  const gateBranchOff = gateTestOff + 3;
  const decoyTarget = gateTestOff + 0x90;
  const retNilOff = decoyTarget + 6; // immediately after decoy's `eb 04`!

  Buffer.from('4885db', 'hex').copy(buf, decoyTestOff); // testq %rbx, %rbx
  buf[decoyTestOff + 3] = 0x0f; buf[decoyTestOff + 4] = 0x84;
  buf.writeInt32LE((duplicateGate ? retNilOff : decoyTarget) - (decoyTestOff + 9), decoyTestOff + 5);

  Buffer.from('4885d2', 'hex').copy(buf, gateTestOff); // testq %rdx, %rdx
  buf[gateBranchOff] = 0x0f; buf[gateBranchOff + 1] = 0x84;
  buf.writeInt32LE(retNilOff - (gateBranchOff + 6), gateBranchOff + 2); // je retNilOff

  Buffer.from('31f631ffeb04', 'hex').copy(buf, decoyTarget); // xor esi,esi; xor edi,edi; jmp +4 (skips retNil!)
  Buffer.from('31c0c9c3', 'hex').copy(buf, retNilOff); // xor eax,eax; leave; ret

  const pclnOff = 0x3800;
  const pclnVA = 0x3800;
  const fnNameOff = 0x100;
  const ftOff = 0x600;
  const funcs = [
    { eo: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
    { eo: valEntry, name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount' },
    { eo: chkEntry, name: 'google3/third_party/jetski/language_server/auth_client/authclient.checkFreeTierEligibility' },
  ];
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]).copy(buf, pclnOff);
  buf.writeBigUInt64LE(BigInt(funcs.length), pclnOff + 8);
  buf.writeBigUInt64LE(0n, pclnOff + 24);
  buf.writeBigUInt64LE(BigInt(fnNameOff), pclnOff + 32);
  buf.writeBigUInt64LE(BigInt(ftOff), pclnOff + 64);

  const fnStart = pclnOff + fnNameOff;
  const ft = pclnOff + ftOff;
  const recBase = (funcs.length + 1) * 8 + 16;
  let nc = 0;
  for (let i = 0; i < funcs.length; i++) {
    const nb = Buffer.from(`${funcs[i].name}\0`, 'utf8');
    nb.copy(buf, fnStart + nc);
    const fo = recBase + i * 8;
    buf.writeUInt32LE(funcs[i].eo, ft + i * 8);
    buf.writeUInt32LE(fo, ft + i * 8 + 4);
    buf.writeUInt32LE(funcs[i].eo, ft + fo);
    buf.writeInt32LE(nc, ft + fo + 4);
    nc += nb.length;
  }
  buf.writeUInt32LE(0x980, ft + funcs.length * 8);

  const relaOff = 0x5000;
  const moddataVA = 0x9000;
  buf.writeBigUInt64LE(BigInt(moddataVA), relaOff + 0);
  buf.writeBigUInt64LE(8n, relaOff + 8);
  buf.writeBigUInt64LE(BigInt(pclnVA), relaOff + 16);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xa0), relaOff + 24);
  buf.writeBigUInt64LE(8n, relaOff + 32);
  buf.writeBigUInt64LE(BigInt(goTextVA), relaOff + 40);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xb0), relaOff + 48);
  buf.writeBigUInt64LE(8n, relaOff + 56);
  buf.writeBigUInt64LE(BigInt(goTextVA), relaOff + 64);

  const shstrOff = 0x6000;
  const shstr = '\0.text\0.lrodata\0.rela.dyn\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');

  writeElfSectionHeader(buf, 0x7000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x7000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1800 });
  writeElfSectionHeader(buf, 0x7000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: pclnVA, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 3 * 64, { nameOff: 16, type: 4, flags: 2, addr: relaOff, fileOff: relaOff, size: 72, entsize: 24 });
  writeElfSectionHeader(buf, 0x7000 + 4 * 64, { nameOff: 26, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, alwCmp, gateBranchOff, retNilOff };
}

test('Node, agy-patch.py, and hakimi-linux.py all support 1.5.28+ x86-64 selected-tier gate with alignment NOP and reject decoy jumps', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-x64-gate-'));
  try {
    const fx = buildSyntheticLinuxCliX64SelectedGate();
    const origAllowed = Buffer.from(fx.buf.subarray(fx.alwCmp, fx.alwCmp + 25));
    const binNode = path.join(tmp, 'agy_node');
    const binPy = path.join(tmp, 'agy_py');
    const binLinux = path.join(tmp, 'agy_linux');
    fs.writeFileSync(binNode, fx.buf, { mode: 0o755 });
    fs.writeFileSync(binPy, fx.buf, { mode: 0o755 });
    fs.writeFileSync(binLinux, fx.buf, { mode: 0o755 });

    const pre = cli.analyzeAgyCli(binNode, { homeDir: path.join(tmp, 'h1'), stateDir: path.join(tmp, 's1') });
    assert.equal(pre.ok, true);
    assert.equal(pre.status, 'unpatched');
    assert.equal(pre.regionUnlock.branchOffset, fx.gateBranchOff);
    assert.equal(pre.regionUnlock.targetOffset, fx.retNilOff);

    const applied = cli.applyAgyCliUnlock({
      binaryPath: binNode,
      homeDir: path.join(tmp, 'h1'),
      stateDir: path.join(tmp, 's1'),
      backupDir: path.join(tmp, 'b1'),
      skipCodesign: true,
    });
    assert.equal(applied.ok, true, applied.error);
    assert.equal(applied.changed, true);
    assert.equal(applied.analysis.status, 'patched');
    assert.equal(applied.analysis.regionUnlock.branchOffset, fx.gateBranchOff);

    const diskNode = fs.readFileSync(binNode);
    assert.equal(diskNode[fx.gateBranchOff], 0x90);
    assert.equal(diskNode[fx.gateBranchOff + 1], 0xe9);
    assert.deepEqual(diskNode.subarray(fx.alwCmp, fx.alwCmp + 25), origAllowed);

    // Fail-closed on duplicate selected-tier gates
    const dup = buildSyntheticLinuxCliX64SelectedGate({ duplicateGate: true });
    const dupBin = path.join(tmp, 'agy_dup');
    fs.writeFileSync(dupBin, dup.buf, { mode: 0o755 });
    const dupRes = cli.applyAgyCliUnlock({
      binaryPath: dupBin,
      homeDir: path.join(tmp, 'h2'),
      stateDir: path.join(tmp, 's2'),
      skipBackup: true,
      skipCodesign: true,
    });
    assert.equal(dupRes.ok, false);
    assert.equal(dupRes.code, 'AMBIGUOUS_MATCH');

    const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
    if (pyCheck.status !== 0) {
      t.skip('python3 not available in test environment');
      return;
    }

    const pyScript = path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py');
    const rPy = spawnSync('python3', [pyScript, '--binary', binPy, '--in-place'], { encoding: 'utf8' });
    assert.equal(rPy.status, 0, rPy.stderr + rPy.stdout);
    assert.deepEqual(fs.readFileSync(binPy), diskNode);

    const linuxScript = path.join(ROOT, 'linux', 'hakimi-linux.py');
    const env = { ...process.env, HAKIMI_LINUX_STATE_DIR: path.join(tmp, 'linux-state') };
    const rLinux = spawnSync('python3', [linuxScript, 'patch', '--json', '--binary', binLinux], { encoding: 'utf8', env });
    assert.equal(rLinux.status, 0, rLinux.stderr + rLinux.stdout);
    assert.deepEqual(fs.readFileSync(binLinux), diskNode);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Python region-unlock core is single-sourced, in PAYLOAD_FILES, and synced with zero drift across all consumers', () => {
  const { PAYLOAD_FILES } = require(path.join(ROOT, 'scripts', 'pack-hakimi-asar.js'));
  const { syncPythonPatchers } = require(path.join(ROOT, 'scripts', 'sync-python-patchers.js'));
  const sshMod = require(path.join(ROOT, 'payload', 'dist', 'meter-ssh.js'));

  assert.equal(PAYLOAD_FILES.includes('region-unlock-core.py'), true);
  const check = syncPythonPatchers({ check: true });
  assert.equal(check.ok, true, `Python patchers drifted: ${check.drifted.join(', ')}`);
  assert.deepEqual(check.drifted, []);

  const coreSrc = fs.readFileSync(path.join(ROOT, 'payload', 'dist', 'region-unlock-core.py'), 'utf8').trimEnd();
  assert.equal(sshMod.getRemotePythonPatcherSource().includes(coreSrc), true);
});

test('linux/hakimi-linux.py auto-discovers and patches Linux desktop language_server from standard dirs, logs, .desktop, and env', () => {
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (pyCheck.status !== 0) return;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-linux-desktop-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const fx = buildSyntheticLinuxCliX64Pie();

    // 1. Standard user desktop install
    const stdLs = path.join(homeDir, '.local', 'share', 'antigravity', 'resources', 'bin', 'language_server');
    // 2. Portable directory referenced by ~/.config/Antigravity/logs/main.log
    const portableRoot = path.join(tmp, 'shared', 'Antigravity-x64');
    const portableLs = path.join(portableRoot, 'resources', 'bin', 'language_server');
    // 3. Portable directory referenced by XDG .desktop Exec=
    const desktopRoot = path.join(tmp, 'opt-portable');
    const desktopExe = path.join(desktopRoot, 'antigravity');
    const desktopLs = path.join(desktopRoot, 'resources', 'bin', 'language_server');
    // 4. Env var override ANTIGRAVITY_DESKTOP_BIN
    const envLs = path.join(tmp, 'env-desktop', 'resources', 'bin', 'language_server');

    for (const p of [stdLs, portableLs, desktopLs, envLs]) {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, fx.buf, { mode: 0o755 });
    }
    fs.writeFileSync(desktopExe, '#!/bin/sh\n', { mode: 0o755 });

    const logFile = path.join(homeDir, '.config', 'Antigravity', 'logs', 'main.log');
    fs.mkdirSync(path.dirname(logFile), { recursive: true });
    fs.writeFileSync(
      logFile,
      `[2026-12-11 10:51:34.986] [info]  Spawning: ${portableLs} --standalone --override_ide_name antigravity\n`,
      'utf8'
    );

    const desktopEntry = path.join(homeDir, '.local', 'share', 'applications', 'antigravity.desktop');
    fs.mkdirSync(path.dirname(desktopEntry), { recursive: true });
    fs.writeFileSync(
      desktopEntry,
      `[Desktop Entry]\nName=Antigravity\nExec="${desktopExe}" --no-sandbox %U\n`,
      'utf8'
    );

    const env = {
      ...process.env,
      HOME: homeDir,
      XDG_CONFIG_HOME: path.join(homeDir, '.config'),
      HAKIMI_LINUX_STATE_DIR: stateDir,
      HAKIMI_LINUX_NO_PROC: '1',
      AGY_CLI_BIN: '',
      ANTIGRAVITY_DESKTOP_BIN: envLs,
    };
    const pyScript = path.join(ROOT, 'linux', 'hakimi-linux.py');

    // --no-desktop skips all desktop targets
    const noDesktop = spawnSync('python3', [pyScript, 'status', '--json', '--no-cli', '--no-hub', '--no-desktop'], {
      encoding: 'utf8',
      env,
    });
    assert.equal(JSON.parse(noDesktop.stdout).targets.length, 0);

    // Default scan discovers all 4 desktop language_server instances
    const st = spawnSync('python3', [pyScript, 'status', '--json', '--no-cli', '--no-hub'], { encoding: 'utf8', env });
    assert.equal(st.status, 1);
    const stJson = JSON.parse(st.stdout);
    const discovered = new Set(stJson.targets.map((t) => t.real_path));
    for (const expectedPath of [stdLs, portableLs, desktopLs, envLs]) {
      assert.equal(discovered.has(fs.realpathSync(expectedPath)), true, `missing ${expectedPath}`);
    }

    const patchRes = spawnSync('python3', [pyScript, 'patch', '--json', '--no-cli', '--no-hub'], { encoding: 'utf8', env });
    assert.equal(patchRes.status, 0, patchRes.stderr + patchRes.stdout);
    const patchJson = JSON.parse(patchRes.stdout);
    assert.equal(patchJson.ok, true);
    assert.equal(patchJson.results.filter((r) => r.changed).length, 4);

    const post = spawnSync('python3', [pyScript, 'status', '--json', '--no-cli', '--no-hub'], { encoding: 'utf8', env });
    assert.equal(post.status, 0, post.stdout);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('build-hakimi.sh on Linux unlocks agy CLI, hub, desktop language_server, and VSCode backend in one shot', (t) => {
  if (process.platform === 'darwin') {
    t.skip('Linux one-shot build-hakimi.sh test requires non-Darwin host');
    return;
  }
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (pyCheck.status !== 0) {
    t.skip('python3 not available in test environment');
    return;
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-sh-linux-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const hakimiStateDir = path.join(tmp, 'hakimi-state');
    const cliBin = path.join(homeDir, '.local', 'bin', 'agy');
    const hubLs = path.join(homeDir, '.antigravity-hub-server', 'bin', '2.35.0-linux-x64', 'language_server');
    const desktopRoot = path.join(tmp, 'portable', 'Antigravity-x64');
    const desktopLs = path.join(desktopRoot, 'resources', 'bin', 'language_server');
    const vsBin = path.join(homeDir, '.gemini', 'bin', 'agy');

    const fxX64 = buildSyntheticLinuxCliX64Pie();
    const origBuf = Buffer.from(fxX64.buf);
    for (const p of [cliBin, hubLs, desktopLs, vsBin]) {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, origBuf, { mode: 0o755 });
    }

    const env = {
      ...process.env,
      HOME: homeDir,
      XDG_CONFIG_HOME: path.join(homeDir, '.config'),
      HAKIMI_STATE_DIR: hakimiStateDir,
      HAKIMI_LINUX_STATE_DIR: stateDir,
      HAKIMI_LINUX_NO_PROC: '1',
      AGY_CLI_BIN: '',
    };

    // 1. --stage-only must analyze without mutating any binary
    const dryRun = spawnSync(
      'bash',
      [path.join(ROOT, 'build-hakimi.sh'), '--stage-only', '--from', desktopRoot],
      { encoding: 'utf8', env }
    );
    assert.equal(dryRun.status, 0, `stage-only failed: ${dryRun.stderr}\n${dryRun.stdout}`);
    for (const p of [cliBin, hubLs, desktopLs, vsBin]) {
      assert.deepEqual(fs.readFileSync(p), origBuf, `${p} must stay untouched during --stage-only`);
    }

    // 2. --no-cli patches hub + desktop language_server while leaving agy CLI & VSCode untouched
    const noCli = spawnSync(
      'bash',
      [path.join(ROOT, 'build-hakimi.sh'), '--no-cli', '--from', desktopRoot],
      { encoding: 'utf8', env }
    );
    assert.equal(noCli.status, 0, `--no-cli failed: ${noCli.stderr}\n${noCli.stdout}`);
    assert.equal(cli.analyzeAgyCli(hubLs, { homeDir, stateDir: hakimiStateDir }).status, 'patched');
    assert.equal(cli.analyzeAgyCli(desktopLs, { homeDir, stateDir: hakimiStateDir }).status, 'patched');
    assert.deepEqual(fs.readFileSync(cliBin), origBuf);
    assert.deepEqual(fs.readFileSync(vsBin), origBuf);

    // 3. Default one-shot run unlocks remaining CLI + VSCode backend idempotently
    const oneShot = spawnSync(
      'bash',
      [path.join(ROOT, 'build-hakimi.sh'), '--from', desktopRoot],
      { encoding: 'utf8', env }
    );
    assert.equal(oneShot.status, 0, `one-shot failed: ${oneShot.stderr}\n${oneShot.stdout}`);
    for (const p of [cliBin, hubLs, desktopLs, vsBin]) {
      assert.equal(cli.analyzeAgyCli(p, { homeDir, stateDir: hakimiStateDir }).status, 'patched', `${p} should be patched`);
    }

    // 4. Re-running with nothing new is cleanly idempotent
    const secondRun = spawnSync(
      'bash',
      [path.join(ROOT, 'build-hakimi.sh'), '--from', desktopRoot],
      { encoding: 'utf8', env }
    );
    assert.equal(secondRun.status, 0, secondRun.stderr + secondRun.stdout);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
