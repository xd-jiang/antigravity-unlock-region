'use strict';

/**
 * agy 1.5.28+ moved the free-tier gate out of the historical `ineligibleTiers` loop
 * (short jumps, REX-prefixed `cmpb`, data-driven verdicts), so the loop-pattern matcher
 * cannot match it anymore. These tests cover the `eligibility-stub` fallback that
 * short-circuits `authclient.checkFreeTierEligibility` at its entry (`return nil`).
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const sshMod = require(path.join(ROOT, 'payload', 'dist', 'meter-ssh.js'));
const regionUnlock = require(path.join(ROOT, 'payload', 'dist', 'meter-region-unlock.js'));
const cli = require(path.join(ROOT, 'payload', 'dist', 'meter-cli-unlock.js'));
const { runVSCodeAntigravityRegionUnlock } = require(path.join(ROOT, 'scripts', 'vscode-unlock.js'));

const ELIG_ENTRY = 0x300;
const VALIDATE_ENTRY = 0x100;
const X64_STUB = Buffer.from([0x31, 0xc0, 0x31, 0xdb, 0xc3]);
const A64_STUB = Buffer.from('e0031faae1031faac0035fd6', 'hex');
const FREE_TIE = Buffer.from('667265652d746965', 'hex');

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
 * Synthetic Linux ELF64 x86-64 PIE agy CLI with the refactored 1.5.28 layout:
 * `ValidateAndOnboardAccount` is a thin caller and `checkFreeTierEligibility` keeps the
 * `free-tier` literal but no loop shape the adaptive matcher can recognise.
 */
function buildElfNewStyleFixture({ arch = 'x86-64', withAnchor = true } = {}) {
  const buf = Buffer.alloc(0x8000, 0);

  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(arch === 'arm64' ? 183 : 62, 18);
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

  const valStart = goTextOff + VALIDATE_ENTRY;
  const eligStart = goTextOff + ELIG_ENTRY;
  if (arch === 'arm64') {
    buf.writeUInt32LE(0x94000000 >>> 0, valStart);
    buf.writeUInt32LE(0xb5000000 >>> 0, valStart + 4);
    buf.writeUInt32LE(0xa9bf7bfd, eligStart); // stp x29, x30, [sp, #-16]!
    buf.writeUInt32LE(0x910003fd, eligStart + 4); // mov x29, sp
    if (withAnchor) {
      buf.writeUInt32LE(0x528e4cc9, eligStart + 0x10); // movz w9, #0x7266 ("fr")
      buf.writeUInt32LE(0x72cae8c9, eligStart + 0x14);
    }
    buf.writeUInt32LE(0x7100053f, eligStart + 0x18);
    buf.writeUInt32LE(0x54000080, eligStart + 0x1c);
    buf.writeUInt32LE(0xd65f03c0, eligStart + 0x2c); // ret
  } else {
    // Thin caller: call checkFreeTierEligibility; test rax,rax; jne fail; leave; ret
    Buffer.from('e8000200004885c00f85b8000000c9c3', 'hex').copy(buf, valStart);

    // 1.5.28-style prologue + short-jump comparisons the legacy matcher must not classify.
    Buffer.from('4c8da42468ffffff4c8d642498', 'hex').copy(buf, eligStart);
    Buffer.from('488b4438084885c0740a31c031c9c3', 'hex').copy(buf, eligStart + 0x10);
    Buffer.from('4983f8097518', 'hex').copy(buf, eligStart + 0x30);
    if (withAnchor) {
      // movabs "free-tie" + byte compare, anchored inside the helper body
      Buffer.from('49b8', 'hex').copy(buf, eligStart + 0x40);
      FREE_TIE.copy(buf, eligStart + 0x42);
      Buffer.from('418079087275c3', 'hex').copy(buf, eligStart + 0x4a);
    } else {
      buf.fill(0, eligStart + 0x40, eligStart + 0x60);
    }
  }

  const pclnOff = 0x3800;
  const pclnVA = 0x3800;
  const fnNameOff = 0x100;
  const ftOff = 0x600;
  const funcs = [
    { eo: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
    { eo: VALIDATE_ENTRY, name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount' },
    { eo: ELIG_ENTRY, name: 'google3/third_party/jetski/language_server/auth_client/authclient.checkFreeTierEligibility' },
  ];
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, arch === 'arm64' ? 0x04 : 0x01, 0x08]).copy(buf, pclnOff);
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

  return { buf, eligStart };
}

function writeSyntheticGopclntab(buf, pclnBase, textVA, functions, sentinelEndOff = 0x920) {
  const fnOff = 0x100;
  const pclnOff = 0x400;

  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08]).copy(buf, pclnBase);
  buf.writeBigUInt64LE(BigInt(functions.length), pclnBase + 8);
  buf.writeBigUInt64LE(textVA, pclnBase + 24);
  buf.writeBigUInt64LE(BigInt(fnOff), pclnBase + 32);
  buf.writeBigUInt64LE(BigInt(pclnOff), pclnBase + 64);

  const fnstart = pclnBase + fnOff;
  const pcln = pclnBase + pclnOff;
  const recBaseRelToPcln = (functions.length + 1) * 8 + 16;

  let nameCursor = 0;
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const nameBytes = Buffer.from(`${fn.name}\0`, 'ascii');
    nameBytes.copy(buf, fnstart + nameCursor);

    const funcoff = recBaseRelToPcln + i * 8;
    buf.writeUInt32LE(fn.entryoff, pcln + i * 8);
    buf.writeUInt32LE(funcoff, pcln + i * 8 + 4);
    buf.writeUInt32LE(fn.entryoff, pcln + funcoff);
    buf.writeInt32LE(nameCursor, pcln + funcoff + 4);

    nameCursor += nameBytes.length;
  }
  buf.writeUInt32LE(sentinelEndOff, pcln + functions.length * 8);
}

function initSyntheticMachOHeader(buf, textVA = 0x100000000n, textSize = 0x1000n, textOff = 0x1000) {
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4);
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(2, 16);
  buf.writeUInt32LE(24 + 152, 20);

  buf.writeUInt32LE(0x1b, 32);
  buf.writeUInt32LE(24, 36);
  Buffer.from('aabbccddeeff00112233445566778899', 'hex').copy(buf, 40);

  buf.writeUInt32LE(0x19, 56);
  buf.writeUInt32LE(152, 60);
  buf.write('__TEXT\0', 64, 'ascii');
  buf.writeUInt32LE(1, 56 + 64);

  const sectOff = 56 + 72;
  buf.write('__text\0', sectOff, 'ascii');
  buf.write('__TEXT\0', sectOff + 16, 'ascii');
  buf.writeBigUInt64LE(textVA, sectOff + 32);
  buf.writeBigUInt64LE(textSize, sectOff + 40);
  buf.writeUInt32LE(textOff, sectOff + 48);
}

/** Synthetic Mach-O ARM64 language_server with the refactored 1.5.28 helper layout. */
function buildMachOArm64NewStyleFixture({ withAnchor = true } = {}) {
  const buf = Buffer.alloc(0x4000, 0);
  const textOff = 0x1000;
  initSyntheticMachOHeader(buf, 0x100000000n, 0x1000n, textOff);

  writeSyntheticGopclntab(
    buf,
    0x2000,
    0x100000000n,
    [
      { entryoff: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
      { entryoff: VALIDATE_ENTRY, name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount' },
      { entryoff: ELIG_ENTRY, name: 'google3/third_party/jetski/language_server/auth_client/authclient.checkFreeTierEligibility' },
    ],
    0x500
  );

  const valStart = textOff + VALIDATE_ENTRY;
  buf.writeUInt32LE(0x94000000 >>> 0, valStart); // bl helper
  buf.writeUInt32LE(0xb5000000 >>> 0, valStart + 4); // cbnz x0, fail

  const eligStart = textOff + ELIG_ENTRY;
  buf.writeUInt32LE(0xa9bf7bfd, eligStart); // stp x29, x30, [sp, #-16]!
  buf.writeUInt32LE(0x910003fd, eligStart + 4); // mov x29, sp
  if (withAnchor) {
    buf.writeUInt32LE(0x528e4cc9, eligStart + 0x10); // movz w9, #0x7266 ("fr")
    buf.writeUInt32LE(0x72cae8c9, eligStart + 0x14); // movk w9, #0x5746, lsl #16
  }
  buf.writeUInt32LE(0x7100053f, eligStart + 0x18); // cmp w9, #1
  buf.writeUInt32LE(0x54000080, eligStart + 0x1c); // b.eq forward (filler, not a free-tier branch)
  buf.writeUInt32LE(0xd65f03c0, eligStart + 0x2c); // ret

  return { buf, eligStart };
}

function makeTmp(t) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-elig-stub-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  return tmp;
}

test('ELF64 x86-64 agy 1.5.28 layout falls back to the eligibility entry stub', (t) => {
  const tmp = makeTmp(t);
  const fx = buildElfNewStyleFixture();
  const binPath = path.join(tmp, 'agy');
  fs.writeFileSync(binPath, fx.buf, { mode: 0o755 });

  const pre = sshMod.analyzeElfRegionUnlock(fx.buf);
  assert.equal(pre.ok, true, pre.error);
  assert.equal(pre.strategy, 'eligibility-stub');
  assert.equal(pre.status, 'unpatched');
  assert.match(pre.fnName, /authclient\.checkFreeTierEligibility$/);
  assert.equal(pre.branchOffset, fx.eligStart);
  assert.deepEqual(pre.patchedBytes, X64_STUB);
  assert.deepEqual(pre.currentBytes, Buffer.from(fx.buf.subarray(fx.eligStart, fx.eligStart + X64_STUB.length)));

  const applied = sshMod.patchElfBuffer(fx.buf);
  assert.equal(applied.ok, true);
  assert.equal(applied.modified, true);
  assert.deepEqual(applied.buffer.subarray(fx.eligStart, fx.eligStart + X64_STUB.length), X64_STUB);
  assert.equal(sshMod.analyzeElfRegionUnlock(applied.buffer).status, 'patched');

  const again = sshMod.patchElfBuffer(applied.buffer);
  assert.equal(again.modified, false);

  const cliApply = cli.applyAgyCliUnlock({
    binaryPath: binPath,
    homeDir: path.join(tmp, 'home'),
    stateDir: path.join(tmp, 'state'),
    backupDir: path.join(tmp, 'backup'),
    skipCodesign: true,
  });
  assert.equal(cliApply.ok, true, cliApply.error);
  assert.equal(cliApply.changed, true);
  assert.deepEqual(cliApply.patchedHooks, ['checkFreeTierEligibility']);
  assert.equal(cliApply.analysis.status, 'patched');
  assert.deepEqual(fs.readFileSync(binPath).subarray(fx.eligStart, fx.eligStart + X64_STUB.length), X64_STUB);
});

test('eligibility stub fallback fails closed when the free-tier anchor is absent', (t) => {
  const tmp = makeTmp(t);
  const fx = buildElfNewStyleFixture({ withAnchor: false });
  const binPath = path.join(tmp, 'agy');
  fs.writeFileSync(binPath, fx.buf, { mode: 0o755 });

  const pre = sshMod.analyzeElfRegionUnlock(fx.buf);
  assert.equal(pre.ok, false);
  assert.equal(pre.code, 'PATTERN_NOT_FOUND');

  const result = cli.applyAgyCliUnlock({
    binaryPath: binPath,
    homeDir: path.join(tmp, 'home'),
    stateDir: path.join(tmp, 'state'),
    skipBackup: true,
    skipCodesign: true,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'PATTERN_NOT_FOUND');
  assert.deepEqual(fs.readFileSync(binPath), fx.buf);
  assert.equal(fs.existsSync(path.join(tmp, 'home')), false);
});

test('Mach-O ARM64 language_server 1.5.28 layout falls back to the eligibility entry stub', (t) => {
  const tmp = makeTmp(t);
  const fx = buildMachOArm64NewStyleFixture();
  const binPath = path.join(tmp, 'language_server');
  fs.writeFileSync(binPath, fx.buf);

  const pre = regionUnlock.analyzeRegionUnlock(fx.buf);
  assert.equal(pre.ok, true, pre.error);
  assert.equal(pre.strategy, 'eligibility-stub');
  assert.equal(pre.status, 'unpatched');
  assert.equal(pre.branchOffset, fx.eligStart);
  assert.deepEqual(Buffer.from(pre.patchedBytes), A64_STUB);

  const applied = regionUnlock.applyRegionUnlock(binPath);
  assert.equal(applied.ok, true, applied.error);
  assert.equal(applied.status, 'patched');
  const disk = fs.readFileSync(binPath);
  assert.deepEqual(disk.subarray(fx.eligStart, fx.eligStart + A64_STUB.length), A64_STUB);
  assert.equal(regionUnlock.analyzeRegionUnlock(disk).status, 'patched');

  const idempotent = regionUnlock.applyRegionUnlock(binPath);
  assert.equal(idempotent.ok, true);
  assert.equal(idempotent.alreadyPatched, true);
});

test('Python unlockers and the embedded remote patcher agree with Node on the eligibility stub', (t) => {
  const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  if (pyCheck.status !== 0) {
    t.skip('python3 not available in test environment');
    return;
  }

  const tmp = makeTmp(t);
  const fx = buildElfNewStyleFixture();
  const targets = {
    node: path.join(tmp, 'agy_node'),
    py: path.join(tmp, 'agy_py'),
    linux: path.join(tmp, 'agy_linux'),
    remote: path.join(tmp, 'agy_remote'),
  };
  for (const p of Object.values(targets)) fs.writeFileSync(p, fx.buf, { mode: 0o755 });

  const nodeRes = sshMod.patchElfBuffer(fx.buf);
  assert.equal(nodeRes.ok, true);
  assert.equal(nodeRes.modified, true);
  fs.writeFileSync(targets.node, nodeRes.buffer, { mode: 0o755 });

  const rPy = spawnSync('python3', [path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py'), '--binary', targets.py, '--in-place'], { encoding: 'utf8' });
  assert.equal(rPy.status, 0, rPy.stderr + rPy.stdout);
  assert.match(rPy.stdout, /authclient\.checkFreeTierEligibility/);

  const rLinux = spawnSync(
    'python3',
    [path.join(ROOT, 'linux', 'hakimi-linux.py'), 'patch', '--json', '--binary', targets.linux],
    { encoding: 'utf8', env: { ...process.env, HAKIMI_LINUX_STATE_DIR: path.join(tmp, 'linux-state') } }
  );
  assert.equal(rLinux.status, 0, rLinux.stderr + rLinux.stdout);
  assert.equal(JSON.parse(rLinux.stdout).results[0].status, 'patched');

  const pyPatcher = path.join(tmp, 'patcher.py');
  fs.writeFileSync(pyPatcher, sshMod.getRemotePythonPatcherSource(), 'utf8');
  const rRemote = spawnSync('python3', [pyPatcher, targets.remote], { encoding: 'utf8' });
  assert.equal(rRemote.status, 0, rRemote.stderr + rRemote.stdout);

  for (const [label, p] of Object.entries(targets)) {
    const disk = fs.readFileSync(p);
    assert.deepEqual(
      disk.subarray(fx.eligStart, fx.eligStart + X64_STUB.length),
      X64_STUB,
      `${label} must write the same eligibility stub`
    );
    assert.deepEqual(disk, nodeRes.buffer, `${label} output must be byte-identical to Node`);
  }
});

function encArm64Bne(fromOff, toOff) {
  return (0x54000001 | (((toOff - fromOff) >> 2 & 0x7ffff) << 5)) >>> 0;
}

function encArm64B(fromOff, toOff) {
  return (0x14000000 | ((toOff - fromOff) >> 2 & 0x03ffffff)) >>> 0;
}

function encArm64Beq(fromOff, toOff) {
  return (0x54000000 | (((toOff - fromOff) >> 2 & 0x7ffff) << 5)) >>> 0;
}

function writeArm64BackwardLoop(buf, loopTop, cmpOff, exitTarget, { patched = false, earlyNilExit = false } = {}) {
  const tailEnd = cmpOff + 0x14;
  buf.writeUInt32LE(0xd503201f, loopTop); // nop
  buf.writeUInt32LE(earlyNilExit ? encArm64Bne(loopTop + 4, tailEnd) : encArm64Beq(loopTop + 4, exitTarget), loopTop + 4);
  buf.writeUInt32LE(0x7100243f, cmpOff); // cmp w1, #9
  buf.writeUInt32LE(patched ? encArm64B(cmpOff + 4, loopTop) : encArm64Bne(cmpOff + 4, loopTop), cmpOff + 4);
  buf.writeUInt32LE(encArm64Bne(cmpOff + 8, loopTop), cmpOff + 8);
  buf.writeUInt32LE(0x7101c83f, cmpOff + 12); // cmp w1, #0x72
  buf.writeUInt32LE(encArm64Bne(cmpOff + 16, loopTop), cmpOff + 16);
  if (!earlyNilExit) {
    buf.writeUInt32LE(0xd2800020, exitTarget); // mov x0, #1 (non-nil match body)
    buf.writeUInt32LE(0xd65f03c0, exitTarget + 4); // ret
  }
}

test('Mach-O ARM64 agy CLI falls back to eligibility stub across Node, agy-patch.py, and vscode-unlock', (t) => {
  const tmp = makeTmp(t);
  const fx = buildMachOArm64NewStyleFixture();
  const nodeBin = path.join(tmp, 'agy-node');
  const pyBin = path.join(tmp, 'agy-py');
  const vsBin = path.join(tmp, 'vscode-agy');
  fs.writeFileSync(nodeBin, fx.buf, { mode: 0o755 });
  fs.writeFileSync(pyBin, fx.buf, { mode: 0o755 });
  fs.writeFileSync(vsBin, fx.buf, { mode: 0o755 });

  const cliApply = cli.applyAgyCliUnlock({
    binaryPath: nodeBin,
    homeDir: path.join(tmp, 'home'),
    stateDir: path.join(tmp, 'state'),
    backupDir: path.join(tmp, 'backup'),
    skipCodesign: true,
  });
  assert.equal(cliApply.ok, true, cliApply.error);
  assert.equal(cliApply.changed, true);
  assert.deepEqual(cliApply.patchedHooks, ['checkFreeTierEligibility']);
  assert.equal(cliApply.analysis.status, 'patched');
  const expectedBuf = fs.readFileSync(nodeBin);
  assert.deepEqual(expectedBuf.subarray(fx.eligStart, fx.eligStart + A64_STUB.length), A64_STUB);

  const vsApply = runVSCodeAntigravityRegionUnlock({
    action: 'apply',
    binaryPath: vsBin,
    stateDir: path.join(tmp, 'vs-state'),
    backupDir: path.join(tmp, 'vs-backup'),
    skipCodesign: true,
  });
  assert.equal(vsApply.ok, true, vsApply.error);
  assert.equal(vsApply.changed, true);
  assert.deepEqual(fs.readFileSync(vsBin), expectedBuf);

  const rPy = spawnSync('python3', [path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py'), '--binary', pyBin, '--in-place'], { encoding: 'utf8' });
  assert.equal(rPy.status, 0, rPy.stderr + rPy.stdout);
  assert.match(rPy.stdout, /authclient\.checkFreeTierEligibility: patched free-tier stub/);
  assert.deepEqual(fs.readFileSync(pyBin), expectedBuf);

  const noAnchorFx = buildMachOArm64NewStyleFixture({ withAnchor: false });
  const noAnchorBin = path.join(tmp, 'agy-no-anchor');
  fs.writeFileSync(noAnchorBin, noAnchorFx.buf, { mode: 0o755 });
  assert.equal(regionUnlock.analyzeRegionUnlock(noAnchorFx.buf).code, 'PATTERN_NOT_FOUND');
  const rNoAnchor = spawnSync('python3', [path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py'), '--binary', noAnchorBin, '--in-place'], { encoding: 'utf8' });
  assert.notEqual(rNoAnchor.status, 0);
  assert.deepEqual(fs.readFileSync(noAnchorBin), noAnchorFx.buf);
});

test('Linux ELF64 ARM64 agy and language_server fall back to eligibility stub across Node and Python', (t) => {
  const tmp = makeTmp(t);
  const fx = buildElfNewStyleFixture({ arch: 'arm64' });
  const nodeBin = path.join(tmp, 'agy-arm64-node');
  const pyBin = path.join(tmp, 'agy-arm64-py');
  const linuxBin = path.join(tmp, 'agy-arm64-linux');
  const remoteBin = path.join(tmp, 'ls-arm64-remote');
  for (const p of [nodeBin, pyBin, linuxBin, remoteBin]) fs.writeFileSync(p, fx.buf, { mode: 0o755 });

  const pre = sshMod.analyzeElfRegionUnlock(fx.buf);
  assert.equal(pre.ok, true, pre.error);
  assert.equal(pre.arch, 'arm64');
  assert.equal(pre.strategy, 'eligibility-stub');
  assert.deepEqual(Buffer.from(pre.patchedBytes), A64_STUB);

  const cliApply = cli.applyAgyCliUnlock({
    binaryPath: nodeBin,
    homeDir: path.join(tmp, 'home'),
    stateDir: path.join(tmp, 'state'),
    backupDir: path.join(tmp, 'backup'),
    skipCodesign: true,
  });
  assert.equal(cliApply.ok, true, cliApply.error);
  assert.equal(cliApply.changed, true);
  assert.deepEqual(cliApply.patchedHooks, ['checkFreeTierEligibility']);
  const expectedBuf = fs.readFileSync(nodeBin);
  assert.deepEqual(expectedBuf.subarray(fx.eligStart, fx.eligStart + A64_STUB.length), A64_STUB);

  const rPy = spawnSync('python3', [path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py'), '--binary', pyBin, '--in-place'], { encoding: 'utf8' });
  assert.equal(rPy.status, 0, rPy.stderr + rPy.stdout);
  assert.deepEqual(fs.readFileSync(pyBin), expectedBuf);

  const rLinux = spawnSync(
    'python3',
    [path.join(ROOT, 'linux', 'hakimi-linux.py'), 'patch', '--json', '--binary', linuxBin],
    { encoding: 'utf8', env: { ...process.env, HAKIMI_LINUX_STATE_DIR: path.join(tmp, 'linux-state') } }
  );
  assert.equal(rLinux.status, 0, rLinux.stderr + rLinux.stdout);
  assert.equal(JSON.parse(rLinux.stdout).results[0].status, 'patched');
  assert.deepEqual(fs.readFileSync(linuxBin), expectedBuf);

  const pyPatcher = path.join(tmp, 'remote-patcher.py');
  fs.writeFileSync(pyPatcher, sshMod.getRemotePythonPatcherSource(), 'utf8');
  const rRemote = spawnSync('python3', [pyPatcher, remoteBin], { encoding: 'utf8' });
  assert.equal(rRemote.status, 0, rRemote.stderr + rRemote.stdout);
  const remoteJson = JSON.parse(rRemote.stdout);
  assert.equal(remoteJson.region.strategy, 'eligibility-stub');
  assert.deepEqual(fs.readFileSync(remoteBin), expectedBuf);
});

test('AMBIGUOUS_MATCH and ALLOWED_TIERS_MODIFIED stay fail-closed and never fall back to eligibility stub', (t) => {
  const tmp = makeTmp(t);
  for (const mode of ['ambiguous', 'corrupted']) {
    const machoFx = buildMachOArm64NewStyleFixture({ withAnchor: true });
    const elfFx = buildElfNewStyleFixture({ arch: 'arm64', withAnchor: true });

    for (const { buf, eligStart } of [machoFx, elfFx]) {
      buf.fill(0, eligStart, eligStart + 0x140);
      buf.writeUInt32LE(0x528e4cc9, eligStart + 0x04); // movz w9, #0x7266 ("free-tier" anchor)
      if (mode === 'ambiguous') {
        writeArm64BackwardLoop(buf, eligStart + 0x10, eligStart + 0x20, eligStart + 0x58);
        writeArm64BackwardLoop(buf, eligStart + 0x70, eligStart + 0x80, eligStart + 0xb8);
      } else {
        writeArm64BackwardLoop(buf, eligStart + 0x10, eligStart + 0x20, eligStart + 0x58, { patched: true, earlyNilExit: true });
        writeArm64BackwardLoop(buf, eligStart + 0x70, eligStart + 0x80, eligStart + 0xb8);
      }
    }

    const expectedCode = mode === 'ambiguous' ? 'AMBIGUOUS_MATCH' : 'ALLOWED_TIERS_MODIFIED';
    const machoPre = regionUnlock.analyzeRegionUnlock(machoFx.buf);
    assert.equal(machoPre.ok, false);
    assert.equal(machoPre.code, expectedCode);

    const elfPre = sshMod.analyzeElfRegionUnlock(elfFx.buf);
    assert.equal(elfPre.ok, false);
    assert.equal(elfPre.code, expectedCode);

    const elfPath = path.join(tmp, `fail-closed-${mode}.elf`);
    fs.writeFileSync(elfPath, elfFx.buf, { mode: 0o755 });

    const rPy = spawnSync('python3', [path.join(ROOT, 'unlock', 'agy-cli', 'agy-patch.py'), '--binary', elfPath, '--in-place'], { encoding: 'utf8' });
    assert.notEqual(rPy.status, 0);
    assert.deepEqual(fs.readFileSync(elfPath), elfFx.buf);

    const rLinux = spawnSync(
      'python3',
      [path.join(ROOT, 'linux', 'hakimi-linux.py'), 'patch', '--json', '--binary', elfPath],
      { encoding: 'utf8', env: { ...process.env, HAKIMI_LINUX_STATE_DIR: path.join(tmp, `linux-state-${mode}`) } }
    );
    assert.notEqual(rLinux.status, 0);
    assert.deepEqual(fs.readFileSync(elfPath), elfFx.buf);

    const pyPatcher = path.join(tmp, `patcher-${mode}.py`);
    fs.writeFileSync(pyPatcher, sshMod.getRemotePythonPatcherSource(), 'utf8');
    const rRemote = spawnSync('python3', [pyPatcher, elfPath], { encoding: 'utf8' });
    assert.notEqual(rRemote.status, 0);
    assert.deepEqual(fs.readFileSync(elfPath), elfFx.buf);
  }
});
