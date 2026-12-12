import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  sealEnvFile,
  unwrapShareFromFile,
  decryptShareEnvelope,
  combineSharesAndDecryptFile,
  checkFilesForCommit,
  checkStagedGitFiles,
  installPreCommitHook,
} from '../src/crypto.js';
import { DANGEROUS_ENV_REGEX, buildSpawnSpec, runWithSealedEnv } from '../src/run.js';

const CLI_PATH = path.resolve('src/cli.js');
const PASS = 'CustodianPass!2026';
const SHARE_PASS_1 = 'ShareSecretOne!26';
const SHARE_PASS_2 = 'ShareSecretTwo!26';

function runCli(args, envExtra = {}, cwd = undefined) {
  return execFileSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    cwd,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, PQ_SEAL_PASSPHRASE: PASS, ...envExtra },
  });
}

async function runTests() {
  console.log('Running pq-seal v3.12.0 run, protected-share & pre-commit tests...');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqseal-v312-'));

  try {
    const alice = generateHybridKeypair('alice', PASS);
    const bob = generateHybridKeypair('bob', PASS);
    const carol = generateHybridKeypair('carol', PASS);
    const uAlice = unlockPrivateKey(alice.privateKey, PASS);
    const uBob = unlockPrivateKey(bob.privateKey, PASS);

    const alicePrivPath = path.join(tmpDir, 'alice.priv.json');
    const bobPrivPath = path.join(tmpDir, 'bob.priv.json');
    fs.writeFileSync(alicePrivPath, JSON.stringify(alice.privateKey), { mode: 0o600 });
    fs.writeFileSync(bobPrivPath, JSON.stringify(bob.privateKey), { mode: 0o600 });

    // 1. pq-seal run (2-of-3 in-memory injection, unquoting, PQ_SEAL_PASSPHRASE scrub, --no-override, exit code)
    const envPlainPath = path.join(tmpDir, 'app.env');
    const envSealedPath = path.join(tmpDir, 'app.env.pqseal');
    fs.writeFileSync(
      envPlainPath,
      [
        '# Prod secrets',
        'API_KEY="sk_live_v312\\nline2"',
        "SINGLE_QUOTED='hello world'",
        'EXISTING_VAR=from_sealed',
      ].join('\n'),
      'utf8'
    );
    await sealEnvFile(envPlainPath, envSealedPath, [alice.publicKey, bob.publicKey, carol.publicKey], { threshold: 2 });
    fs.unlinkSync(envPlainPath); // Ensure plaintext does not exist on disk

    const inspectScript =
      'console.log(JSON.stringify({ api: process.env.API_KEY, sq: process.env.SINGLE_QUOTED, ex: process.env.EXISTING_VAR, leakedPass: process.env.PQ_SEAL_PASSPHRASE ?? null }))';
    const outRun = runCli(
      ['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--', process.execPath, '-e', inspectScript],
      { EXISTING_VAR: 'from_parent' }
    );
    const parsedRun = JSON.parse(outRun.trim());
    assert.equal(parsedRun.api, 'sk_live_v312\nline2');
    assert.equal(parsedRun.sq, 'hello world');
    assert.equal(parsedRun.ex, 'from_sealed');
    assert.equal(parsedRun.leakedPass, null, 'PQ_SEAL_PASSPHRASE must not leak to child process');
    assert.equal(fs.existsSync(envPlainPath), false, 'Plaintext .env must never be written to disk');

    const outNoOverride = runCli(
      ['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--no-override', '--', process.execPath, '-e', inspectScript],
      { EXISTING_VAR: 'from_parent' }
    );
    assert.equal(JSON.parse(outNoOverride.trim()).ex, 'from_parent');

    assert.throws(
      () => runCli(['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--', process.execPath, '-e', 'process.exit(42)']),
      (err) => err.status === 42
    );
    console.log('[PASS] V312 1: pq-seal run injects 2-of-3 secrets in memory, scrubs PQ_SEAL_PASSPHRASE, handles --no-override & exit codes');

    // 2. Passphrase-protected .pqshare (API security checks: short pass, wrong pass, AAD tamper)
    const binSrc = path.join(tmpDir, 'vault.bin');
    const binSealed = path.join(tmpDir, 'vault.pqseal');
    fs.writeFileSync(binSrc, 'Top secret binary payload v3.12');
    await encryptFileStream(binSrc, binSealed, [alice.publicKey, bob.publicKey, carol.publicKey], { threshold: 2 });

    await assert.rejects(
      () => unwrapShareFromFile(binSealed, uAlice, { sharePassphrase: 'short' }),
      /at least 8 characters/i
    );

    const encAliceShare = await unwrapShareFromFile(binSealed, uAlice, { sharePassphrase: SHARE_PASS_1 });
    assert.equal(encAliceShare.type, 'pq-seal-share-encrypted');
    assert.equal(encAliceShare.share, undefined);

    assert.throws(() => decryptShareEnvelope(encAliceShare, 'WrongPass!999'), /invalid passphrase or tampered/i);
    assert.throws(
      () => decryptShareEnvelope({ ...encAliceShare, custodianId: 'mallory' }, SHARE_PASS_1),
      /invalid passphrase or tampered/i
    );

    // Mixed: one encrypted share + one plain share (backward compatibility)
    const plainBobShare = await unwrapShareFromFile(binSealed, uBob);
    const mixedOut = path.join(tmpDir, 'mixed.bin');
    await combineSharesAndDecryptFile(binSealed, [encAliceShare, plainBobShare], mixedOut, {
      sharePassphrases: [SHARE_PASS_1],
    });
    assert.equal(fs.readFileSync(mixedOut, 'utf8'), 'Top secret binary payload v3.12');
    console.log('[PASS] V312 2: Protected .pqshare rejects short/wrong passphrases & AAD tampering; supports mixed combine');

    // 3. CLI end-to-end protected .pqshare (unwrap-share --share-passphrase-file + combine --share-passphrase-file)
    const sp1File = path.join(tmpDir, 'sp1.pass');
    const sp2File = path.join(tmpDir, 'sp2.pass');
    fs.writeFileSync(sp1File, `${SHARE_PASS_1}\n`, { mode: 0o600 });
    fs.writeFileSync(sp2File, `${SHARE_PASS_2}\n`, { mode: 0o600 });

    const sh1Path = path.join(tmpDir, 'alice.enc.pqshare');
    const sh2Path = path.join(tmpDir, 'bob.enc.pqshare');
    const cliOut = path.join(tmpDir, 'cli.combined.bin');

    runCli(['unwrap-share', binSealed, alicePrivPath, sh1Path, '--share-passphrase-file', sp1File]);
    runCli(['unwrap-share', binSealed, bobPrivPath, sh2Path, '--share-passphrase-file', sp2File]);
    assert.equal(JSON.parse(fs.readFileSync(sh1Path, 'utf8')).type, 'pq-seal-share-encrypted');

    assert.throws(
      () => runCli(['combine', binSealed, `${sh1Path},${sh2Path}`, cliOut, '--share-passphrase-file', sp1File]),
      (err) => /invalid passphrase|tampered/i.test(String(err.stderr))
    );
    runCli(['combine', binSealed, `${sh1Path},${sh2Path}`, cliOut, '--share-passphrase-file', `${sp1File},${sp2File}`]);
    assert.equal(fs.readFileSync(cliOut, 'utf8'), 'Top secret binary payload v3.12');
    console.log('[PASS] V312 3: CLI unwrap-share & combine with per-share --share-passphrase-file passed');

    // 4. pre-commit check (explicit files: unsealed .env, .env.example, sealed .env.pqseal, tampered .env.pqseal, plain vs enc .pqshare)
    const plainDotEnv = path.join(tmpDir, '.env');
    const exampleDotEnv = path.join(tmpDir, '.env.example');
    const tamperedEnv = path.join(tmpDir, 'bad.env.pqseal');
    const plainSharePath = path.join(tmpDir, 'plain.pqshare');

    fs.writeFileSync(plainDotEnv, 'SECRET=oops_plaintext\n');
    fs.writeFileSync(exampleDotEnv, 'SECRET=placeholder\n');
    fs.writeFileSync(tamperedEnv, `${fs.readFileSync(envSealedPath, 'utf8')}\nLEAKED=plaintext_added\n`);
    fs.writeFileSync(plainSharePath, JSON.stringify(plainBobShare, null, 2));

    assert.equal(checkFilesForCommit([exampleDotEnv, envSealedPath, sh1Path]).ok, true);
    assert.equal(checkFilesForCommit([plainDotEnv]).ok, false);
    assert.equal(checkFilesForCommit([tamperedEnv]).ok, false);
    assert.equal(checkFilesForCommit([plainSharePath]).ok, false);

    runCli(['pre-commit', exampleDotEnv, envSealedPath, sh1Path]);
    assert.throws(
      () => runCli(['pre-commit', plainDotEnv]),
      (err) => /Unsealed \.env file/i.test(String(err.stderr))
    );
    console.log('[PASS] V312 4: pre-commit blocks unsealed .env, tampered .env.pqseal & plain .pqshare; allows sealed & .env.example');

    // 5. Git repository staged blob check & --install hook
    const repoDir = path.join(tmpDir, 'repo');
    fs.mkdirSync(repoDir);
    execFileSync('git', ['init'], { cwd: repoDir, stdio: 'ignore' });

    const repoEnv = path.join(repoDir, '.env');
    fs.writeFileSync(repoEnv, 'DB_PASS=secret123\n');
    execFileSync('git', ['add', '.env'], { cwd: repoDir, stdio: 'ignore' });
    const stagedBad = checkStagedGitFiles(repoDir);
    assert.equal(stagedBad.ok, false);

    execFileSync('git', ['rm', '--cached', '.env'], { cwd: repoDir, stdio: 'ignore' });
    fs.copyFileSync(envSealedPath, path.join(repoDir, '.env.pqseal'));
    execFileSync('git', ['add', '.env.pqseal'], { cwd: repoDir, stdio: 'ignore' });
    const stagedGood = checkStagedGitFiles(repoDir);
    assert.equal(stagedGood.ok, true);

    const hookPath = installPreCommitHook(repoDir);
    assert.equal(fs.existsSync(hookPath), true);
    assert.throws(() => installPreCommitHook(repoDir), /Refusing to overwrite/i);
    console.log('[PASS] V312 5: Git staged blob check & pre-commit --install overwrite guard passed');
// 6. Security hardening: dangerous env vars blocked, PQ_SEAL_SHARE_PASSPHRASE scrubbed, run --verify, privkey pre-commit, combine m-only
    const evilPlain = path.join(tmpDir, 'evil.env');
    const evilSealed = path.join(tmpDir, 'evil.env.pqseal');
    fs.writeFileSync(evilPlain, 'NODE_OPTIONS=--require /tmp/evil.cjs\nSAFE_KEY=ok\n', 'utf8');
    await sealEnvFile(evilPlain, evilSealed, [alice.publicKey]);

    assert.throws(
      () => runCli(['run', evilSealed, alicePrivPath, '--', process.execPath, '-e', 'console.log(1)']),
      (err) => /dangerous environment variable.*NODE_OPTIONS/i.test(String(err.stderr))
    );
    const outAllowed = runCli(
      ['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--', process.execPath, '-e',
        'console.log(process.env.PQ_SEAL_SHARE_PASSPHRASE ?? "SCRUBBED")'],
      { PQ_SEAL_SHARE_PASSPHRASE: 'MustNotLeak!99' }
    );
    assert.equal(outAllowed.trim(), 'SCRUBBED');

    // pre-commit blocks *.priv.json
    assert.equal(checkFilesForCommit([alicePrivPath]).ok, false);
    console.log('[PASS] V312 6: Dangerous env vars blocked, PQ_SEAL_SHARE_PASSPHRASE scrubbed & *.priv.json blocked in pre-commit');

    // 7. Broader dangerous env blocklist (all families) & --allow-dangerous-env override
    const dangerousFamilies = [
      'LD_PRELOAD', 'LD_AUDIT', 'LD_DEBUG',
      'DYLD_INSERT_LIBRARIES', 'DYLD_FRAMEWORK_PATH',
      'NODE_OPTIONS', 'NODE_PATH', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED',
      'PATH', 'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME',
      'RUBYOPT', 'RUBYLIB', 'PERL5OPT', 'PERL5LIB',
      'BASH_ENV', 'ENV', 'IFS',
      'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS',
      'GIT_SSH_COMMAND',
      'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'SSL_CERT_FILE',
    ];
    for (const key of dangerousFamilies) {
      assert.equal(DANGEROUS_ENV_REGEX.test(key), true, `Expected ${key} to be blocked`);
      assert.equal(DANGEROUS_ENV_REGEX.test(key.toLowerCase()), true, `Expected lowercase ${key} to be blocked`);
    }
    for (const safeKey of ['API_KEY', 'APP_PATH', 'MY_HTTP_PROXY', 'MY_LD_VAR', 'NODE_ENV']) {
      assert.equal(DANGEROUS_ENV_REGEX.test(safeKey), false, `Expected ${safeKey} to be allowed`);
    }

    const familySamples = [
      'LD_AUDIT=/tmp/x.so',
      'DYLD_INSERT_LIBRARIES=/tmp/x.dylib',
      'NODE_TLS_REJECT_UNAUTHORIZED=0',
      'PYTHONHOME=/tmp/py',
      'RUBYLIB=/tmp/rb',
      'PERL5LIB=/tmp/pl',
      'JAVA_TOOL_OPTIONS=-Xmx1g',
      '_JAVA_OPTIONS=-Xmx1g',
      'GIT_SSH_COMMAND=evil',
      'HTTPS_PROXY=http://evil:8080',
      'SSL_CERT_FILE=/tmp/ca.pem',
    ];
    for (const line of familySamples) {
      const varName = line.split('=')[0];
      const pPlain = path.join(tmpDir, `bad-${varName}.env`);
      const pSealed = path.join(tmpDir, `bad-${varName}.env.pqseal`);
      fs.writeFileSync(pPlain, `${line}\n`, 'utf8');
      await sealEnvFile(pPlain, pSealed, [alice.publicKey]);
      await assert.rejects(
        () => runWithSealedEnv(pSealed, [uAlice], process.execPath, ['-e', 'process.exit(0)'], { stdio: 'pipe' }),
        new RegExp(varName, 'i')
      );
    }

    const proxyPlain = path.join(tmpDir, 'proxy.env');
    const proxySealed = path.join(tmpDir, 'proxy.env.pqseal');
    fs.writeFileSync(proxyPlain, 'HTTPS_PROXY=http://127.0.0.1:8080\nSAFE_KEY=ok\n', 'utf8');
    await sealEnvFile(proxyPlain, proxySealed, [alice.publicKey]);
    const overrideOut = runCli([
      'run', proxySealed, alicePrivPath, '--allow-dangerous-env', '--',
      process.execPath, '-e', 'console.log(JSON.stringify({ proxy: process.env.HTTPS_PROXY, safe: process.env.SAFE_KEY }))',
    ]);
    assert.deepEqual(JSON.parse(overrideOut.trim()), { proxy: 'http://127.0.0.1:8080', safe: 'ok' });
    console.log('[PASS] V312 7: Broader dangerous env blocklist (all families) & --allow-dangerous-env override passed');

    // 8. run --only allowlist (injects only requested keys, fails on missing/empty, preserves dangerous-env guard)
    const onlyOut = runCli([
      'run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', 'API_KEY', '--',
      process.execPath, '-e', 'console.log(JSON.stringify({ api: process.env.API_KEY ?? null, sq: process.env.SINGLE_QUOTED ?? null }))',
    ]);
    assert.deepEqual(JSON.parse(onlyOut.trim()), { api: 'sk_live_v312\nline2', sq: null });

    const onlyTwoOut = runCli([
      'run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', 'API_KEY,SINGLE_QUOTED', '--',
      process.execPath, '-e', 'console.log(JSON.stringify({ api: process.env.API_KEY ?? null, sq: process.env.SINGLE_QUOTED ?? null, ex: process.env.EXISTING_VAR ?? null }))',
    ]);
    assert.deepEqual(JSON.parse(onlyTwoOut.trim()), { api: 'sk_live_v312\nline2', sq: 'hello world', ex: null });

    assert.throws(
      () => runCli(['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', 'API_KEY,DOES_NOT_EXIST', '--', process.execPath, '-e', 'process.exit(0)']),
      (err) => /not found in sealed \.env.*DOES_NOT_EXIST/i.test(String(err.stderr))
    );
    assert.throws(
      () => runCli(['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', ',,,', '--', process.execPath, '-e', 'process.exit(0)']),
      (err) => /at least one/i.test(String(err.stderr))
    );
    // --only SAFE_KEY skips unrequested dangerous vars; --only HTTPS_PROXY is still blocked
    const onlySafeOut = runCli([
      'run', proxySealed, alicePrivPath, '--only', 'SAFE_KEY', '--',
      process.execPath, '-e', 'console.log(JSON.stringify({ safe: process.env.SAFE_KEY ?? null, proxy: process.env.HTTPS_PROXY ?? null }))',
    ]);
    assert.deepEqual(JSON.parse(onlySafeOut.trim()), { safe: 'ok', proxy: null });
    assert.throws(
      () => runCli(['run', proxySealed, alicePrivPath, '--only', 'HTTPS_PROXY', '--', process.execPath, '-e', 'process.exit(0)']),
      (err) => /dangerous environment variable.*HTTPS_PROXY/i.test(String(err.stderr))
    );
    console.log('[PASS] V312 8: pq-seal run --only allowlist (single, multi, missing/empty rejection & dangerous-env guard) passed');

    // 9. Windows .cmd/.bat safe execution via cmd.exe /d /s /c & metacharacter rejection
    const fakeBinDir = path.join(tmpDir, 'bin dir');
    fs.mkdirSync(fakeBinDir, { recursive: true });
    const fakeToolCmd = path.join(fakeBinDir, 'tool.cmd');
    fs.writeFileSync(fakeToolCmd, '@echo off\r\n', 'utf8');
    const winSpec = buildSpawnSpec('tool.cmd', ['run', 'hello world'], 'win32', `.;${fakeBinDir}`);
    assert.equal(winSpec.file, 'cmd.exe');
    assert.deepEqual(winSpec.args, ['/d', '/s', '/c', `""${path.resolve(fakeToolCmd)}" run "hello world""`]);
    assert.equal(winSpec.options.windowsVerbatimArguments, true);
    // Reject bare .cmd not present in PATH (blocks CWD hijacking even if "." is in PATH)
    assert.throws(
      () => buildSpawnSpec('decoy-cwd.cmd', ['arg'], 'win32', '.;'),
      /not found in PATH/i
    );

    const linuxSpec = buildSpawnSpec('tool.cmd', ['a&b'], 'linux');
    assert.equal(linuxSpec.file, 'tool.cmd');
    assert.deepEqual(linuxSpec.args, ['a&b']);

    for (const bad of ['a&b', 'a|b', 'a<b', 'a>b', 'a^b', 'a"b', '%TEMP%', '!VAR!', 'a\rb', 'a\nb']) {
      assert.throws(() => buildSpawnSpec('script.cmd', [bad], 'win32'), /shell metacharacters/i);
      assert.throws(() => buildSpawnSpec('script.bat', [bad], 'win32'), /shell metacharacters/i);
    }

    if (process.platform === 'win32') {
      const batPath = path.join(tmpDir, 'echo-secret.cmd');
      fs.writeFileSync(batPath, '@echo off\r\necho %SINGLE_QUOTED%:%1:%~2\r\n', 'utf8');
      const batOut = runCli([
        'run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', 'SINGLE_QUOTED', '--',
        batPath, 'safeArg', 'two words',
      ]);
      assert.equal(batOut.trim(), 'hello world:safeArg:two words');

      assert.throws(
        () => runCli(['run', envSealedPath, `${alicePrivPath},${bobPrivPath}`, '--only', 'SINGLE_QUOTED', '--', batPath, 'safe&whoami']),
        (err) => /shell metacharacters/i.test(String(err.stderr))
      );
      console.log('[PASS] V312 9: Windows .cmd/.bat runs safely via cmd.exe /d /s /c & rejects shell metacharacters');
    } else {
      console.log('[PASS] V312 9: Windows .cmd/.bat spec & metacharacter rejection verified (live .cmd spawn skipped on non-Windows)');
    }

    // 10. combine unlocks only the first M shares (3 encrypted shares for 2-of-3, 3rd has wrong passphrase)
    const uCarol = unlockPrivateKey(carol.privateKey, PASS);
    const encBobShare = await unwrapShareFromFile(binSealed, uBob, { sharePassphrase: SHARE_PASS_2 });
    const encCarolShare = await unwrapShareFromFile(binSealed, uCarol, { sharePassphrase: 'ShareSecretThree!26' });

    const outApiMOnly = path.join(tmpDir, 'api-m-only.bin');
    await combineSharesAndDecryptFile(binSealed, [encAliceShare, encBobShare, encCarolShare], outApiMOnly, {
      sharePassphrases: [SHARE_PASS_1, SHARE_PASS_2, 'WrongThirdPass!99'],
    });
    assert.equal(fs.readFileSync(outApiMOnly, 'utf8'), 'Top secret binary payload v3.12');

    const sh3Path = path.join(tmpDir, 'carol.enc.pqshare');
    const outCliMOnly = path.join(tmpDir, 'cli-m-only.bin');
    fs.writeFileSync(sh3Path, JSON.stringify(encCarolShare, null, 2), 'utf8');

    // Pass all 3 encrypted shares with only 2 passphrases: CLI unlocks only the first M=2 shares
    runCli([
      'combine', binSealed, `${sh1Path},${sh2Path},${sh3Path}`, outCliMOnly,
      '--share-passphrase-file', `${sp1File},${sp2File}`,
    ]);
    assert.equal(fs.readFileSync(outCliMOnly, 'utf8'), 'Top secret binary payload v3.12');
    console.log('[PASS] V312 10: combine unlocks only first M shares (3rd share with wrong passphrase ignored in API & CLI)');
    console.log('\nAll pq-seal v3.12.0 tests passed successfully.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});