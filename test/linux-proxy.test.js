'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const net = require('net');
const tls = require('tls');
const https = require('https');
const os = require('os');
const path = require('path');
const { execFileSync, spawn, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const PY_SCRIPT = path.join(ROOT, 'linux', 'agy-proxy.py');
const SH_SCRIPT = path.join(ROOT, 'linux', 'agy-proxy.sh');

function generateLoopbackCert(dir) {
  const keyPath = path.join(dir, 'test.key');
  const certPath = path.join(dir, 'test.crt');
  const extCfg = path.join(dir, 'san.cnf');
  fs.writeFileSync(
    extCfg,
    [
      '[req]',
      'distinguished_name=dn',
      'x509_extensions=v3_ext',
      'prompt=no',
      '[dn]',
      'CN=127.0.0.1',
      '[v3_ext]',
      'subjectAltName=IP:127.0.0.1,DNS:localhost',
      'basicConstraints=critical,CA:TRUE',
      'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign',
      'extendedKeyUsage=serverAuth',
    ].join('\n'),
    'utf8'
  );
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '1', '-config', extCfg,
    ],
    { stdio: 'ignore' }
  );
  return {
    keyPath,
    certPath,
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  };
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve(server.address().port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    try {
      server.close(() => resolve());
    } catch {
      resolve();
    }
  });
}

function startTargetHttpsServer(creds, statusCode = 404) {
  const server = https.createServer({ key: creds.key, cert: creds.cert }, (_req, res) => {
    res.writeHead(statusCode, { Connection: 'close' });
    res.end();
  });
  return listenServer(server).then((port) => ({ server, port }));
}

function attachHttpConnectHandler(socket, { requiredAuth = null } = {}) {
  let buf = Buffer.alloc(0);
  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    const idx = buf.indexOf('\r\n\r\n');
    if (idx === -1) return;
    socket.off('data', onData);

    const headerText = buf.subarray(0, idx).toString('latin1');
    const leftover = buf.subarray(idx + 4);
    const lines = headerText.split('\r\n');
    const reqMatch = lines[0].match(/^CONNECT\s+([^:\s]+):(\d+)\s+HTTP\/1\.[01]$/i);
    if (!reqMatch) {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }

    if (requiredAuth) {
      const authHeader = lines.find((l) => /^proxy-authorization:/i.test(l)) || '';
      const expected = 'Basic ' + Buffer.from(requiredAuth, 'utf8').toString('base64');
      if (authHeader.slice(authHeader.indexOf(':') + 1).trim() !== expected) {
        socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="test"\r\n\r\n');
        return;
      }
    }

    const upstream = net.createConnection({ host: reqMatch[1], port: Number(reqMatch[2]) }, () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (leftover.length) upstream.write(leftover);
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    upstream.on('error', () => {
      try { socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {}
    });
    socket.on('error', () => { try { upstream.destroy(); } catch {} });
  };
  socket.on('data', onData);
}

function startHttpConnectProxy(opts = {}) {
  const server = net.createServer((socket) => attachHttpConnectHandler(socket, opts));
  return listenServer(server).then((port) => ({ server, port }));
}

function startHttpsConnectProxy(creds, opts = {}) {
  const server = tls.createServer({ key: creds.key, cert: creds.cert }, (socket) => {
    attachHttpConnectHandler(socket, opts);
  });
  return listenServer(server).then((port) => ({ server, port }));
}

function startSocks5Proxy({ requiredUser = null, requiredPass = null } = {}) {
  const requireAuth = Boolean(requiredUser !== null || requiredPass !== null);
  const server = net.createServer((socket) => {
    let stage = 'greeting';
    let buf = Buffer.alloc(0);

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (true) {
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          const nmethods = buf[1];
          if (buf.length < 2 + nmethods) return;
          const methods = [...buf.subarray(2, 2 + nmethods)];
          buf = buf.subarray(2 + nmethods);
          if (requireAuth) {
            if (methods.includes(0x02)) {
              stage = 'auth';
              socket.write(Buffer.from([0x05, 0x02]));
            } else {
              socket.end(Buffer.from([0x05, 0xff]));
              return;
            }
          } else {
            stage = 'connect';
            socket.write(Buffer.from([0x05, 0x00]));
          }
          continue;
        }
        if (stage === 'auth') {
          if (buf.length < 2) return;
          const ulen = buf[1];
          if (buf.length < 3 + ulen) return;
          const plen = buf[2 + ulen];
          if (buf.length < 3 + ulen + plen) return;
          const user = buf.subarray(2, 2 + ulen).toString('utf8');
          const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
          buf = buf.subarray(3 + ulen + plen);
          if (user === requiredUser && pass === requiredPass) {
            stage = 'connect';
            socket.write(Buffer.from([0x01, 0x00]));
          } else {
            socket.end(Buffer.from([0x01, 0x01]));
            return;
          }
          continue;
        }
        if (stage === 'connect') {
          if (buf.length < 4) return;
          const atyp = buf[3];
          let host = '';
          let headerLen = 0;
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            headerLen = 10;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const dlen = buf[4];
            if (buf.length < 7 + dlen) return;
            host = buf.subarray(5, 5 + dlen).toString('ascii');
            headerLen = 7 + dlen;
          } else {
            socket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }
          const targetPort = buf.readUInt16BE(headerLen - 2);
          const leftover = buf.subarray(headerLen);
          socket.off('data', onData);
          const upstream = net.createConnection({ host, port: targetPort }, () => {
            socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (leftover.length) upstream.write(leftover);
            socket.pipe(upstream);
            upstream.pipe(socket);
          });
          upstream.on('error', () => {
            try { socket.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch {}
          });
          socket.on('error', () => { try { upstream.destroy(); } catch {} });
          return;
        }
      }
    };
    socket.on('data', onData);
  });
  return listenServer(server).then((port) => ({ server, port }));
}

function buildCleanTestEnv(envOverrides = {}) {
  const cleanEnv = { ...process.env };
  for (const k of [
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    'GODEBUG', 'HAKIMI_PROXY_SPEC', 'HAKIMI_PROXY_CONFIG',
    'AGY_CLI_BIN', 'ANTIGRAVITY_DESKTOP_BIN', 'ANTIGRAVITY_BIN', 'APPIMAGE',
  ]) {
    delete cleanEnv[k];
  }
  return {
    ...cleanEnv,
    AGY_PROXY_NO_SYSTEM: '1',
    AGY_PROXY_NO_PROC: '1',
    ...envOverrides,
  };
}

function runProxyCli(args, envOverrides = {}) {
  return spawnSync('python3', [PY_SCRIPT, ...args], {
    encoding: 'utf8',
    env: buildCleanTestEnv(envOverrides),
  });
}

function runProxyCliAsync(args, envOverrides = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', [PY_SCRIPT, ...args], {
      env: buildCleanTestEnv(envOverrides),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.once('error', reject);
    child.once('close', (code) => resolve({ status: code, stdout, stderr }));
  });
}

test('linux/agy-proxy.py and agy-proxy.sh pass syntax checks and parser helpers', () => {
  const pyCompile = spawnSync('python3', ['-m', 'py_compile', PY_SCRIPT], { encoding: 'utf8' });
  assert.equal(pyCompile.status, 0, `py_compile failed: ${pyCompile.stderr}`);

  const bashCheck = spawnSync('bash', ['-n', SH_SCRIPT], { encoding: 'utf8' });
  assert.equal(bashCheck.status, 0, `bash -n failed: ${bashCheck.stderr}`);

  // Verify GNOME/DDE gsettings, KDE kioslaverc, WSL Windows reg parsers & URL/bypass normalization
  const unitCheck = spawnSync(
    'python3',
    [
      '-c',
      `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("agy_proxy", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

assert m.normalize_proxy_url("http://127.0.0.1:7897") == "http://127.0.0.1:7897"
assert m.normalize_proxy_url("socks5h://u:p@127.0.0.1:1080") == "socks5h://u:p@127.0.0.1:1080"
assert m.normalize_proxy_url("http://[::1]:7890") == "http://[::1]:7890"
assert m.normalize_proxy_url("ftp://127.0.0.1:21") is None
assert m.normalize_proxy_url("http://127.0.0.1:7897/path") is None
assert m.normalize_proxy_url("http://127.0.0.1:7897;rm -rf /") is None
assert m.mask_proxy_url("socks5://alice:s3cr3t@127.0.0.1:1080") == "socks5://***@127.0.0.1:1080"

bp = m.normalize_proxy_bypass("10.0.0.0/8, [::1], .corp.local")
assert bp == "localhost,127.0.0.1,::1,10.0.0.0/8,.corp.local", bp

cargs = m.chromium_proxy_args(m.build_proxy_spec("socks5h://user:pass@127.0.0.1:1080", bypass=bp))
assert cargs == ["--proxy-server=socks5://127.0.0.1:1080", "--proxy-bypass-list=localhost;127.0.0.1;[::1];10.0.0.0/8;.corp.local"], cargs

gs = m.parse_gsettings_proxy({
  "mode": "'manual'",
  "https_host": "'127.0.0.1'", "https_port": "uint32 7897",
  "socks_host": "'127.0.0.1'", "socks_port": "7891",
})
assert [c["url"] for c in gs] == ["http://127.0.0.1:7897", "socks5://127.0.0.1:7891"], gs

kde = m.parse_kde_kioslaverc("[Proxy Settings]\\nProxyType=1\\nhttpsProxy=http://127.0.0.1 7897\\nsocksProxy=socks://127.0.0.1 1080\\n")
assert [c["url"] for c in kde] == ["http://127.0.0.1:7897", "socks5://127.0.0.1:1080"], kde

reg = m.parse_windows_reg_proxy("    ProxyEnable    REG_DWORD    0x1\\n    ProxyServer    REG_SZ    http=127.0.0.1:7897;socks=127.0.0.1:7891\\n")
assert [c["url"] for c in reg] == ["http://127.0.0.1:7897", "socks5://127.0.0.1:7891"], reg

assert m.merge_godebug_http1("gctrace=1", True) == "gctrace=1,http2client=0"
assert m.merge_godebug_http1("gctrace=1,http2client=0", False) == "gctrace=1"
print("OK")
`,
      PY_SCRIPT,
    ],
    { encoding: 'utf8' }
  );
  assert.equal(unitCheck.status, 0, `Python unit assertions failed: ${unitCheck.stderr}`);
  assert.equal(unitCheck.stdout.trim(), 'OK');
});

test('connectivity test works end-to-end across HTTP, HTTPS (TLS-in-TLS), SOCKS5, SOCKS5H, and auth challenges', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-proxy-net-'));
  const creds = generateLoopbackCert(tmp);
  const target = await startTargetHttpsServer(creds, 404);
  const httpProxy = await startHttpConnectProxy();
  const httpAuthProxy = await startHttpConnectProxy({ requiredAuth: 'bob:s3cr3t' });
  const httpsProxy = await startHttpsConnectProxy(creds);
  const socksProxy = await startSocks5Proxy();
  const socksAuthProxy = await startSocks5Proxy({ requiredUser: 'alice', requiredPass: 'p@ss!' });

  try {
    const verifyUrl = `https://127.0.0.1:${target.port}/`;
    const commonArgs = ['--verify-url', verifyUrl, '--ca-file', creds.certPath, '--json'];

    // 1. HTTP CONNECT proxy
    const rHttp = await runProxyCliAsync(['test', `http://127.0.0.1:${httpProxy.port}`, ...commonArgs]);
    assert.equal(rHttp.status, 0, rHttp.stderr);
    const jHttp = JSON.parse(rHttp.stdout);
    assert.equal(jHttp.ok, true);
    assert.equal(jHttp.verified, true);
    assert.equal(jHttp.tunnel_ok, true);
    assert.equal(jHttp.http_status, 404);

    // 2. HTTP 407 auth challenge -> then authenticated success + masked output
    const r407 = await runProxyCliAsync(['test', `http://127.0.0.1:${httpAuthProxy.port}`, ...commonArgs]);
    assert.equal(r407.status, 1);
    const j407 = JSON.parse(r407.stdout);
    assert.equal(j407.ok, false);
    assert.equal(j407.needs_auth, true);
    assert.equal(j407.status_code, 407);

    const rHttpAuth = await runProxyCliAsync(['test', `http://bob:s3cr3t@127.0.0.1:${httpAuthProxy.port}`, ...commonArgs]);
    assert.equal(rHttpAuth.status, 0, rHttpAuth.stderr);
    const jHttpAuth = JSON.parse(rHttpAuth.stdout);
    assert.equal(jHttpAuth.ok, true);
    assert.equal(jHttpAuth.url, `http://***@127.0.0.1:${httpAuthProxy.port}`);
    assert.equal(rHttpAuth.stdout.includes('s3cr3t'), false, 'proxy password must never leak in output');

    // 3. HTTPS proxy (TLS-in-TLS via ssl.MemoryBIO)
    const rHttps = await runProxyCliAsync(['test', `https://127.0.0.1:${httpsProxy.port}`, ...commonArgs]);
    assert.equal(rHttps.status, 0, rHttps.stderr);
    const jHttps = JSON.parse(rHttps.stdout);
    assert.equal(jHttps.ok, true);
    assert.equal(jHttps.verified, true);
    assert.equal(jHttps.http_status, 404);

    // 4. SOCKS5 & SOCKS5H no-auth
    for (const scheme of ['socks5', 'socks5h']) {
      const rSocks = await runProxyCliAsync(['test', `${scheme}://127.0.0.1:${socksProxy.port}`, ...commonArgs]);
      assert.equal(rSocks.status, 0, rSocks.stderr);
      const jSocks = JSON.parse(rSocks.stdout);
      assert.equal(jSocks.ok, true);
      assert.equal(jSocks.http_status, 404);
    }

    // 5. SOCKS5 auth challenge -> then percent-encoded password success + masked output
    const rSocksNoAuth = await runProxyCliAsync(['test', `socks5://127.0.0.1:${socksAuthProxy.port}`, ...commonArgs]);
    assert.equal(rSocksNoAuth.status, 1);
    assert.equal(JSON.parse(rSocksNoAuth.stdout).needs_auth, true);

    const rSocksAuth = await runProxyCliAsync(['test', `socks5://alice:p%40ss!@127.0.0.1:${socksAuthProxy.port}`, ...commonArgs]);
    assert.equal(rSocksAuth.status, 0, rSocksAuth.stderr);
    const jSocksAuth = JSON.parse(rSocksAuth.stdout);
    assert.equal(jSocksAuth.ok, true);
    assert.equal(jSocksAuth.url, `socks5://***@127.0.0.1:${socksAuthProxy.port}`);
    assert.equal(rSocksAuth.stdout.includes('p%40ss'), false);

    // 6. Auto-detect ranks env over port scan and saves config with 0600 permissions
    const cfgFile = path.join(tmp, 'proxy.json');
    const rDetect = await runProxyCliAsync(
      [
        'detect',
        '--ports', `${socksProxy.port},${httpProxy.port}`,
        '--verify-url', verifyUrl,
        '--ca-file', creds.certPath,
        '--save',
        '--json',
      ],
      {
        HAKIMI_PROXY_CONFIG: cfgFile,
        HTTPS_PROXY: `http://127.0.0.1:${httpProxy.port}`,
      }
    );
    assert.equal(rDetect.status, 0, rDetect.stderr);
    const jDetect = JSON.parse(rDetect.stdout);
    assert.equal(jDetect.recommended.url, `http://127.0.0.1:${httpProxy.port}`);
    assert.equal(jDetect.recommended.source, 'env');
    assert.ok(jDetect.candidates.some((c) => c.protocol === 'socks5' && c.source === 'port' && c.verified));
    assert.equal(fs.statSync(cfgFile).mode & 0o777, 0o600);

    // 7. Same source with both HTTP and SOCKS5 prefers HTTP (for Go gRPC / remote DNS compatibility)
    const rPreferHttp = await runProxyCliAsync(
      [
        'detect',
        '--ports', `${socksProxy.port},${httpProxy.port}`,
        '--verify-url', verifyUrl,
        '--ca-file', creds.certPath,
        '--json',
      ],
      {
        HAKIMI_PROXY_CONFIG: cfgFile,
        HTTP_PROXY: `http://127.0.0.1:${httpProxy.port}`,
        ALL_PROXY: `socks5://127.0.0.1:${socksProxy.port}`,
      }
    );
    assert.equal(rPreferHttp.status, 0, rPreferHttp.stderr);
    assert.equal(JSON.parse(rPreferHttp.stdout).recommended.protocol, 'http');
  } finally {
    await Promise.all([
      closeServer(target.server),
      closeServer(httpProxy.server),
      closeServer(httpAuthProxy.server),
      closeServer(httpsProxy.server),
      closeServer(socksProxy.server),
      closeServer(socksAuthProxy.server),
    ]);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('config, env export/unset, agy wrapper install/exec/uninstall, and desktop launcher work cleanly', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-proxy-int-'));
  const home = path.join(tmp, 'home');
  const binDir = path.join(home, '.local', 'bin');
  const cfgFile = path.join(home, '.config', 'hakimi-linux', 'proxy.json');
  const appDir = path.join(tmp, 'Antigravity-x64');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(appDir, { recursive: true });

  const envBase = {
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    XDG_DATA_HOME: path.join(home, '.local', 'share'),
    HAKIMI_PROXY_CONFIG: cfgFile,
    PATH: `${binDir}:${process.env.PATH || '/usr/bin:/bin'}`,
  };

  try {
    // 1. Save config with credentials + custom bypass + force HTTP/1.1
    const rCfg = runProxyCli(
      [
        'config',
        '--proxy', 'socks5h://u:secret@127.0.0.1:1080',
        '--bypass', '.internal.local',
        '--force-http1',
        '--no-auto-detect',
        '--json',
      ],
      envBase
    );
    assert.equal(rCfg.status, 0, rCfg.stderr);
    const jCfg = JSON.parse(rCfg.stdout);
    assert.equal(jCfg.saved, true);
    assert.equal(jCfg.config.url, 'socks5h://***@127.0.0.1:1080');
    assert.equal(jCfg.config.bypass, 'localhost,127.0.0.1,::1,.internal.local');
    assert.equal(jCfg.config.force_http1, true);

    // 2. env export & unset (preserves unrelated GODEBUG token)
    const rEnv = runProxyCli(['env'], { ...envBase, GODEBUG: 'gctrace=1' });
    assert.equal(rEnv.status, 0, rEnv.stderr);
    assert.match(rEnv.stdout, /export HTTPS_PROXY=socks5h:\/\/u:secret@127\.0\.0\.1:1080/);
    assert.match(rEnv.stdout, /export NO_PROXY=localhost,127\.0\.0\.1,::1,\.internal\.local/);
    assert.match(rEnv.stdout, /export GODEBUG=gctrace=1,http2client=0/);

    const rUnset = runProxyCli(['env', '--unset'], { ...envBase, GODEBUG: 'gctrace=1,http2client=0' });
    assert.equal(rUnset.status, 0);
    assert.match(rUnset.stdout, /unset HTTP_PROXY HTTPS_PROXY/);
    assert.match(rUnset.stdout, /export GODEBUG=gctrace=1/);

    // 3. Dummy agy binary -> install-wrapper -> direct execution injects proxy & GODEBUG without recursion
    const fakeAgy = path.join(binDir, 'agy');
    fs.writeFileSync(
      fakeAgy,
      '#!/bin/sh\nprintf "PROXY=%s|NO=%s|GD=%s|ARGS=%s\\n" "$HTTPS_PROXY" "$NO_PROXY" "$GODEBUG" "$*"\n',
      { mode: 0o755 }
    );

    const rWrap = runProxyCli(['install-wrapper', '--bin-dir', binDir, '--json'], envBase);
    assert.equal(rWrap.status, 0, rWrap.stderr);
    assert.equal(fs.existsSync(path.join(binDir, 'agy.real')), true);

    // Invoke wrapped agy directly (simulating user typing `agy --version`)
    const rWrappedRun = spawnSync(fakeAgy, ['--version', 'hello'], {
      encoding: 'utf8',
      env: { ...process.env, ...envBase, AGY_PROXY_NO_SYSTEM: '1', AGY_PROXY_NO_PROC: '1' },
    });
    assert.equal(rWrappedRun.status, 0, rWrappedRun.stderr);
    assert.equal(
      rWrappedRun.stdout.trim(),
      'PROXY=socks5h://u:secret@127.0.0.1:1080|NO=localhost,127.0.0.1,::1,.internal.local|GD=http2client=0|ARGS=--version hello'
    );

    // Uninstall wrapper restores original agy cleanly
    const rUnwrap = runProxyCli(['uninstall-wrapper', '--bin-dir', binDir, '--json'], envBase);
    assert.equal(rUnwrap.status, 0, rUnwrap.stderr);
    assert.equal(fs.existsSync(path.join(binDir, 'agy.real')), false);
    assert.equal(fs.readFileSync(fakeAgy, 'utf8').includes('agy-proxy-wrapper'), false);

    // 4. Desktop dry-run, Chromium args, GUI env scrubbing, and real launch + --restart drain
    const fakeDesktop = path.join(appDir, 'antigravity');
    const launchLog = path.join(tmp, 'desktop-launch.txt');
    fs.writeFileSync(
      fakeDesktop,
      [
        '#!/bin/sh',
        `printf "ARGS=%s\\nPROXY=%s\\nGD=%s\\nSCRUB=%s|%s\\n" "$*" "$HTTPS_PROXY" "$GODEBUG" "$ELECTRON_RUN_AS_NODE" "$ANTIGRAVITY_SIDECAR_TEST" > "${launchLog}"`,
        'if [ "$1" = "--stay-alive" ] || [ "$3" = "--stay-alive" ]; then sleep 20; fi',
      ].join('\n'),
      { mode: 0o755 }
    );

    const rDry = runProxyCli(
      ['desktop', '--app', fakeDesktop, '--debug-port', '--dry-run', '--json', '--', '/tmp/ws'],
      envBase
    );
    assert.equal(rDry.status, 0, rDry.stderr);
    const jDry = JSON.parse(rDry.stdout);
    assert.deepEqual(jDry.args, [
      '--remote-debugging-port=0',
      '--proxy-server=socks5://127.0.0.1:1080',
      '--proxy-bypass-list=localhost;127.0.0.1;[::1];.internal.local',
      '/tmp/ws',
    ]);
    assert.equal(jDry.proxy.display_url, 'socks5h://***@127.0.0.1:1080');
    assert.equal(jDry.proxy_env.HTTPS_PROXY, 'socks5h://***@127.0.0.1:1080');
    assert.equal(jDry.proxy_env.GODEBUG, 'http2client=0');

    // Launch real dummy desktop and verify env scrubbing + Chromium args
    const rDesk = runProxyCli(['desktop', '--app', fakeDesktop, '--json'], {
      ...envBase,
      ELECTRON_RUN_AS_NODE: '1',
      ANTIGRAVITY_SIDECAR_TEST: 'leaked',
    });
    assert.equal(rDesk.status, 0, rDesk.stderr);
    for (let i = 0; i < 40 && !fs.existsSync(launchLog); i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    const logged = fs.readFileSync(launchLog, 'utf8');
    assert.match(logged, /ARGS=--proxy-server=socks5:\/\/127\.0\.0\.1:1080 --proxy-bypass-list=localhost;127\.0\.0\.1;\[::1\];\.internal\.local/);
    assert.match(logged, /PROXY=socks5h:\/\/u:secret@127\.0\.0\.1:1080/);
    assert.match(logged, /GD=http2client=0/);
    assert.match(logged, /SCRUB=\|$/m, 'Electron/sidecar vars must be scrubbed before desktop launch');

    // 5. install-desktop & uninstall-desktop (.desktop menu + desktop shortcut)
    const rInstDesk = runProxyCli(
      ['install-desktop', '--app', fakeDesktop, '--debug-port', '--desktop-shortcut', '--json'],
      envBase
    );
    assert.equal(rInstDesk.status, 0, rInstDesk.stderr);
    const jInstDesk = JSON.parse(rInstDesk.stdout);
    assert.equal(jInstDesk.created.length, 2);
    for (const file of jInstDesk.created) {
      const content = fs.readFileSync(file, 'utf8');
      assert.match(content, /X-Agy-Proxy-Managed=true/);
      assert.match(content, /desktop --debug-port --app/);
      assert.match(content, /-- %U$/m);
    }

    // Create an unmanaged .desktop file and ensure uninstall-desktop ignores it
    const otherDesktop = path.join(home, '.local', 'share', 'applications', 'other.desktop');
    fs.writeFileSync(otherDesktop, '[Desktop Entry]\nName=Other\n', 'utf8');

    const rUninstDesk = runProxyCli(['uninstall-desktop', '--json'], envBase);
    assert.equal(rUninstDesk.status, 0, rUninstDesk.stderr);
    assert.equal(JSON.parse(rUninstDesk.stdout).removed.length, 2);
    assert.equal(fs.existsSync(otherDesktop), true);

    // 6. Test --restart gracefully terminates an existing dummy desktop process before relaunching
    const sleeperBin = path.join(tmp, 'antigravity');
    fs.copyFileSync(process.execPath, sleeperBin);
    const sleeper = spawn(sleeperBin, ['-e', 'setInterval(() => {}, 10000)'], { stdio: 'ignore' });
    const sleeperExited = new Promise((resolve) => sleeper.once('exit', (code, sig) => resolve({ code, sig })));
    try {
      const rRestart = await runProxyCliAsync(
        ['desktop', '--app', sleeperBin, '--restart', '--json', '--', '-e', 'process.exit(0)'],
        { ...envBase, AGY_PROXY_NO_PROC: '0' }
      );
      assert.equal(rRestart.status, 0, rRestart.stderr);
      const jRestart = JSON.parse(rRestart.stdout);
      assert.equal(jRestart.launched, true);
      assert.ok(jRestart.stopped_previous >= 1, 'should stop previous running desktop instance');
      const exitInfo = await sleeperExited;
      assert.equal(exitInfo.sig, 'SIGTERM', 'old desktop pid should have exited cleanly on SIGTERM');
    } finally {
      try { sleeper.kill('SIGKILL'); } catch {}
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
