import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI = path.resolve(__dirname, '..', 'src', 'cli.js');

function runCli(args, options = {}) {
  const env = { ...process.env };
  delete env.PQ_SEAL_PASSPHRASE;
  delete env.PQ_SEAL_SHARE_PASSPHRASE;
  Object.assign(env, options.env || {});
  const spawnOpts = {
    cwd: options.cwd,
    env,
    encoding: 'utf8',
    timeout: options.timeout ?? 60000,
  };
  if (options.closedStdin) {
    spawnOpts.stdio = ['ignore', 'pipe', 'pipe'];
  } else if (options.input !== undefined) {
    spawnOpts.input = options.input;
  }
  return spawnSync(process.execPath, [CLI, ...args], spawnOpts);
}

function writeSecretFile(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(filePath, 0o600);
  }
}

function snapshotDir(dir) {
  const entries = fs.readdirSync(dir).sort();
  const snap = {};
  for (const name of entries) {
    const full = path.join(dir, name);
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink()) {
      snap[name] = { type: 'symlink', target: fs.readlinkSync(full) };
    } else if (st.isFile()) {
      const hash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
      snap[name] = { type: 'file', size: st.size, sha256: hash };
    } else if (st.isDirectory()) {
      snap[name] = { type: 'dir' };
    }
  }
  return snap;
}

console.log('Running pq-seal doctor security audit tests...');

const rootTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-doctor-'));

try {
  // 1. Empty directory: exit 0, valid --json, no WARN/FAIL, works with closed stdin
  {
    const emptyDir = path.join(rootTmp, 'empty');
    fs.mkdirSync(emptyDir);

    const rJson = runCli(['doctor', emptyDir, '--json'], { cwd: rootTmp, closedStdin: true });
    assert.equal(rJson.status, 0, rJson.stderr);
    assert.equal(rJson.stderr, '');
    const parsed = JSON.parse(rJson.stdout);
    assert.equal(parsed.summary.fail, 0);
    assert.equal(parsed.summary.warn, 0);
    assert.ok(parsed.findings.some((f) => f.code === 'GIT_NOT_FOUND' && f.level === 'INFO'));

    const rStrict = runCli(['doctor', emptyDir, '--strict'], { cwd: rootTmp, closedStdin: true });
    assert.equal(rStrict.status, 0, rStrict.stderr);
    console.log('[PASS] DOCTOR 1: Empty directory passes cleanly (exit 0, valid --json, --strict ok, closed stdin)');
  }

  // 2. Clean directory with valid key, sealed .env, protected share, valid sig, installed pre-commit hook + read-only verification
  {
    const cleanDir = path.join(rootTmp, 'clean');
    fs.mkdirSync(cleanDir, { recursive: true });
    assert.equal(spawnSync('git', ['init', '-q'], { cwd: cleanDir }).status, 0, 'git init failed');
    const passDir = path.join(rootTmp, 'passes');
    fs.mkdirSync(passDir, { recursive: true });
    const passAlice = path.join(passDir, 'alice.pass');
    const passShare = path.join(passDir, 'share.pass');
    const passSign = path.join(passDir, 'sign.pass');
    writeSecretFile(passAlice, 'DoctorAlicePass!2026\n');
    writeSecretFile(passShare, 'DoctorSharePass!2026\n');
    writeSecretFile(passSign, 'DoctorSignPass!2026\n');

    assert.equal(runCli(['keygen', 'alice', '--passphrase-file', passAlice], { cwd: cleanDir }).status, 0);
    assert.equal(runCli(['keygen-sign', 'release', '--passphrase-file', passSign], { cwd: cleanDir }).status, 0);
    if (process.platform !== 'win32') {
      fs.chmodSync(path.join(cleanDir, 'alice.priv.json'), 0o600);
      fs.chmodSync(path.join(cleanDir, 'release.sign.priv.json'), 0o600);
    }

    assert.equal(
      runCli(['seal-env', '-', 'alice.pub.json', '.env.pqseal'], { cwd: cleanDir, input: 'API_KEY=secret123\n' }).status,
      0
    );
    assert.equal(
      runCli(
        ['unwrap-share', '.env.pqseal', 'alice.priv.json', 'alice.protected.pqshare', '--passphrase-file', passAlice, '--share-passphrase-file', passShare],
        { cwd: cleanDir }
      ).status,
      0
    );
    assert.equal(
      runCli(['sign', '.env.pqseal', 'release.sign.priv.json', '--passphrase-file', passSign], { cwd: cleanDir }).status,
      0
    );
    assert.equal(runCli(['pre-commit', '--install'], { cwd: cleanDir }).status, 0);
    fs.writeFileSync(path.join(cleanDir, '.env.example'), 'API_KEY=changeme\n', 'utf8');

    const before = snapshotDir(cleanDir);
    const r = runCli(['doctor', cleanDir, '--json', '--strict'], { cwd: rootTmp, closedStdin: true });
    const after = snapshotDir(cleanDir);

    assert.deepEqual(after, before, 'doctor must not create, modify, or delete any file');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.summary.fail, 0);
    assert.equal(parsed.summary.warn, 0);
    assert.ok(parsed.findings.some((f) => f.code === 'PRECOMMIT_OK' && f.level === 'OK'));
    assert.ok(parsed.findings.some((f) => f.code === 'SEALED_OK' && f.file === '.env.pqseal'));
    assert.ok(parsed.findings.some((f) => f.code === 'SHARE_PROTECTED' && f.file === 'alice.protected.pqshare'));
    assert.ok(parsed.findings.some((f) => f.code === 'SIG_OK' && f.file === '.env.pqseal.pqsig'));
    if (process.platform === 'win32') {
      assert.ok(parsed.findings.some((f) => f.code === 'PRIVKEY_PERMS_UNCHECKED' && f.level === 'INFO'));
    } else {
      assert.ok(parsed.findings.some((f) => f.code === 'PRIVKEY_OK' && f.level === 'OK'));
    }

    console.log('[PASS] DOCTOR 2: Clean repo passes (--strict exit 0) and filesystem snapshot is 100% unchanged');
  }

  // 3. Warnings: plaintext .env, wide key perms (Unix), .pqseal.json expectFp/pubKeys, unprotected .pqshare, missing pre-commit, legacy v2 sig, missing sig target, env passphrase
  {
    const warnDir = path.join(rootTmp, 'warns');
    fs.mkdirSync(path.join(warnDir, '.git', 'hooks'), { recursive: true });
    const passA = path.join(rootTmp, 'passes', 'alice.pass');

    assert.equal(runCli(['keygen', 'bob', '--passphrase-file', passA], { cwd: warnDir }).status, 0);
    if (process.platform !== 'win32') {
      fs.chmodSync(path.join(warnDir, 'bob.priv.json'), 0o644);
    }

    // .env.pqseal with an appended unsealed plaintext line (WARN) ? seal before writing dummy expectFp config
    assert.equal(
      runCli(['seal-env', '-', 'bob.pub.json', '.env.pqseal'], { cwd: warnDir, input: 'A=1\n' }).status,
      0
    );
    fs.appendFileSync(path.join(warnDir, '.env.pqseal'), 'UNSEALED_KEY=oops\n', 'utf8');

    fs.writeFileSync(path.join(warnDir, '.env'), 'SECRET=plaintext\n', 'utf8');
    fs.writeFileSync(path.join(warnDir, 'prod.env'), 'PROD_SECRET=plaintext\n', 'utf8');
    fs.writeFileSync(
      path.join(warnDir, '.pqseal.json'),
      JSON.stringify({ expectFp: ['a'.repeat(64)], pubKeys: ['bob.pub.json'] }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(warnDir, 'plain.pqshare'),
      JSON.stringify({ type: 'pq-seal-share', version: 1 }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(warnDir, 'missing.bin.pqsig'),
      JSON.stringify({ type: 'pq-seal-signature', version: 2 }, null, 2) + '\n',
      'utf8'
    );

    const secretPass = 'SuperSecretEnvPass_DO_NOT_LEAK_999';
    const rNormal = runCli(['doctor', warnDir, '--json'], {
      cwd: rootTmp,
      closedStdin: true,
      env: { PQ_SEAL_PASSPHRASE: secretPass },
    });
    assert.equal(rNormal.status, 0, 'Warnings without --strict must exit 0');
    assert.equal(rNormal.stdout.includes(secretPass), false, 'Passphrase value must never be printed');
    assert.equal(rNormal.stderr.includes(secretPass), false, 'Passphrase value must never be printed');

    const parsed = JSON.parse(rNormal.stdout);
    const codes = new Set(parsed.findings.map((f) => f.code));
    assert.ok(codes.has('PLAINTEXT_ENV'));
    assert.ok(parsed.findings.some((f) => f.code === 'PLAINTEXT_ENV' && f.file === 'prod.env'));
    assert.ok(codes.has('CONFIG_EXPECT_FP'));
    assert.ok(codes.has('CONFIG_PUBKEYS'));
    assert.ok(codes.has('SHARE_UNPROTECTED'));
    assert.ok(codes.has('PRECOMMIT_MISSING'));
    assert.ok(codes.has('SIG_LEGACY_V2'));
    assert.ok(codes.has('SIG_TARGET_MISSING'));
    assert.ok(codes.has('ENV_SEALED_PLAINTEXT_LINES'));
    assert.ok(codes.has('ENV_PASSPHRASE_SET'));
    if (process.platform !== 'win32') {
      assert.ok(codes.has('PRIVKEY_PERMS'));
    }

    const rStrict = runCli(['doctor', warnDir, '--strict'], { cwd: rootTmp, closedStdin: true });
    assert.equal(rStrict.status, 1, '--strict must turn WARN into exit 1');

    console.log('[PASS] DOCTOR 3: All WARN conditions detected, passphrase not leaked, --strict exits 1');
  }

  // 4. FAIL cases: broken .pqseal.json, unknown field in .pqseal.json, corrupted .pqseal, invalid .pqshare, invalid .pqsig, worktree .git file
  {
    const failDir = path.join(rootTmp, 'fails');
    fs.mkdirSync(failDir);
    fs.writeFileSync(path.join(failDir, '.git'), 'gitdir: ../some-worktree\n', 'utf8');
    fs.writeFileSync(path.join(failDir, '.pqseal.json'), '{broken json', 'utf8');
    fs.writeFileSync(path.join(failDir, 'corrupt.pqseal'), 'NOT_A_VALID_PQSL_FILE', 'utf8');
    fs.writeFileSync(path.join(failDir, 'bad.priv.json'), 'not json', 'utf8');
    fs.writeFileSync(path.join(failDir, 'bad.pqshare'), JSON.stringify({ type: 'unknown' }), 'utf8');
    fs.writeFileSync(path.join(failDir, 'bad.pqsig'), JSON.stringify({ type: 'wrong' }), 'utf8');

    // Run doctor with cwd=failDir to verify CLI does NOT crash on broken .pqseal.json before doctor runs
    const rBroken = runCli(['doctor', '--json'], { cwd: failDir, closedStdin: true });
    assert.equal(rBroken.status, 1);
    const parsedBroken = JSON.parse(rBroken.stdout);
    const codesBroken = new Set(parsedBroken.findings.map((f) => f.code));
    assert.ok(codesBroken.has('CONFIG_INVALID'));
    assert.ok(codesBroken.has('SEALED_INVALID'));
    assert.ok(codesBroken.has('PRIVKEY_INVALID'));
    assert.ok(codesBroken.has('SHARE_INVALID'));
    assert.ok(codesBroken.has('SIG_INVALID'));
    assert.ok(codesBroken.has('GIT_WORKTREE'));

    // Also test unknown field in .pqseal.json
    fs.writeFileSync(path.join(failDir, '.pqseal.json'), JSON.stringify({ unknownField: 123 }), 'utf8');
    const rUnknown = runCli(['doctor', '--json'], { cwd: failDir, closedStdin: true });
    assert.equal(rUnknown.status, 1);
    const parsedUnknown = JSON.parse(rUnknown.stdout);
    assert.ok(parsedUnknown.findings.some((f) => f.code === 'CONFIG_INVALID' && f.level === 'FAIL'));

    console.log('[PASS] DOCTOR 4: Corrupted .pqseal.json/sealed/key/share/sig report FAIL without crashing (exit 1)');
  }

  // 5. Terminal sanitization: ANSI CSI & OSC in key id (and ESC in filename on non-win32) stripped in text & --json
  {
    const ansiDir = path.join(rootTmp, 'ansi');
    fs.mkdirSync(ansiDir);
    const evilKey = {
      id: '\u001b[31mEVIL\u001b[0m\u001b]0;PWN\u0007',
      type: 'pq-seal-private-key',
    };
    const keyPath = path.join(ansiDir, 'evil.priv.json');
    fs.writeFileSync(keyPath, JSON.stringify(evilKey), { mode: 0o600 });
    if (process.platform !== 'win32') {
      fs.chmodSync(keyPath, 0o600);
      fs.writeFileSync(path.join(ansiDir, '.env.\u001b[31mESC\u001b[0m'), 'X=1\n', 'utf8');
    }

    for (const args of [['doctor', ansiDir], ['doctor', ansiDir, '--json']]) {
      const r = runCli(args, { cwd: rootTmp, closedStdin: true });
      assert.equal(r.stdout.includes('\u001b'), false, `Raw ESC found in stdout for ${args.join(' ')}`);
      assert.equal(r.stderr.includes('\u001b'), false, `Raw ESC found in stderr for ${args.join(' ')}`);
      assert.equal(r.stdout.includes('\u0007'), false, `Raw BEL found in stdout for ${args.join(' ')}`);
      assert.equal(r.stdout.includes('EVIL'), true, `Sanitized text "EVIL" should remain visible for ${args.join(' ')}`);
    }

    console.log('[PASS] DOCTOR 5: ANSI CSI/OSC sequences stripped from stdout & stderr in both text and --json modes');
  }

  // 6. Symlink pointing outside directory -> WARN (SYMLINK_SKIPPED) and target is NOT read
  {
    const symDir = path.join(rootTmp, 'symlink-test');
    fs.mkdirSync(symDir);
    const outsideFile = path.join(rootTmp, 'outside-secret.json');
    fs.writeFileSync(outsideFile, 'NOT_VALID_JSON_SHOULD_NOT_BE_READ', 'utf8');
    const linkPath = path.join(symDir, 'linked.priv.json');

    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, linkPath);
      symlinkCreated = true;
    } catch (err) {
      if (process.platform === 'win32' && (err.code === 'EPERM' || err.code === 'EACCES')) {
        console.log('[SKIP] DOCTOR 6: Symlink creation requires elevated privileges on this Windows host');
      } else {
        throw err;
      }
    }

    if (symlinkCreated) {
      const r = runCli(['doctor', symDir, '--json'], { cwd: rootTmp, closedStdin: true });
      assert.equal(r.status, 0, r.stderr);
      const parsed = JSON.parse(r.stdout);
      assert.ok(parsed.findings.some((f) => f.code === 'SYMLINK_SKIPPED' && f.file === 'linked.priv.json'));
      assert.equal(parsed.findings.some((f) => f.code === 'PRIVKEY_INVALID'), false, 'Symlink target must never be read');
      console.log('[PASS] DOCTOR 6: Symlink reported as SYMLINK_SKIPPED without reading target');
    }
  }

  // 7. More than 200 files -> WARN (SCAN_TRUNCATED)
  {
    const manyDir = path.join(rootTmp, 'many');
    fs.mkdirSync(manyDir);
    for (let i = 0; i < 205; i++) {
      fs.writeFileSync(path.join(manyDir, `file-${String(i).padStart(3, '0')}.txt`), 'x', 'utf8');
    }

    const r = runCli(['doctor', manyDir, '--json'], { cwd: rootTmp, closedStdin: true });
    assert.equal(r.status, 0, r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.ok(parsed.findings.some((f) => f.code === 'SCAN_TRUNCATED' && f.level === 'WARN'));
    console.log('[PASS] DOCTOR 7: Directory with >200 files triggers SCAN_TRUNCATED warning');
  }

  // 8. No content leak when JSON.parse fails on *.priv.json / *.pqshare / *.pqsig
  {
    const leakDir = path.join(rootTmp, 'leak');
    fs.mkdirSync(leakDir);
    const secretMarker = 'SECRET_TOKEN_abc123';
    fs.writeFileSync(path.join(leakDir, 'leak.priv.json'), `${secretMarker} {not json`, 'utf8');
    fs.writeFileSync(path.join(leakDir, 'leak.pqshare'), `${secretMarker} {not json`, 'utf8');
    fs.writeFileSync(path.join(leakDir, 'leak.pqsig'), `${secretMarker} {not json`, 'utf8');

    for (const args of [['doctor', leakDir], ['doctor', leakDir, '--json']]) {
      const r = runCli(args, { cwd: rootTmp, closedStdin: true });
      assert.equal(r.status, 1);
      assert.equal(r.stdout.includes(secretMarker), false, 'File content leaked in stdout');
      assert.equal(r.stderr.includes(secretMarker), false, 'File content leaked in stderr');
    }
    console.log('[PASS] DOCTOR 8: Invalid JSON files never leak file content prefix in stdout or stderr');
  }

  // 9. Pre-commit hook: comment-only mention -> WARN (PRECOMMIT_MISSING), non-executable (Unix) -> WARN (PRECOMMIT_NOT_EXECUTABLE)
  {
    const hookDir = path.join(rootTmp, 'hook-checks');
    const hookPath = path.join(hookDir, '.git', 'hooks', 'pre-commit');
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });

    // 9a. Comment-only hook (executable on Unix) must NOT report PRECOMMIT_OK
    fs.writeFileSync(hookPath, '#!/bin/sh\n# TODO add pq-seal pre-commit\nexit 0\n', { mode: 0o755 });
    if (process.platform !== 'win32') fs.chmodSync(hookPath, 0o755);

    const rComment = runCli(['doctor', hookDir, '--json'], { cwd: rootTmp, closedStdin: true });
    assert.equal(rComment.status, 0, rComment.stderr);
    const parsedComment = JSON.parse(rComment.stdout);
    assert.ok(parsedComment.findings.some((f) => f.code === 'PRECOMMIT_MISSING' && f.level === 'WARN'));
    assert.equal(parsedComment.findings.some((f) => f.code === 'PRECOMMIT_OK'), false);

    // 9b. Non-executable valid hook on Unix -> PRECOMMIT_NOT_EXECUTABLE
    if (process.platform !== 'win32') {
      fs.writeFileSync(hookPath, '#!/bin/sh\nexec pq-seal pre-commit\n', { mode: 0o644 });
      fs.chmodSync(hookPath, 0o644);

      const rNoExec = runCli(['doctor', hookDir, '--json'], { cwd: rootTmp, closedStdin: true });
      assert.equal(rNoExec.status, 0, rNoExec.stderr);
      const parsedNoExec = JSON.parse(rNoExec.stdout);
      assert.ok(parsedNoExec.findings.some((f) => f.code === 'PRECOMMIT_NOT_EXECUTABLE' && f.level === 'WARN'));
    }
    console.log('[PASS] DOCTOR 9: Comment-only hook rejected and non-executable hook flagged on Unix');
  }

  // 10. FIFO named x.priv.json on non-Windows: doctor must skip non-regular files and never hang
  if (process.platform !== 'win32') {
    const fifoDir = path.join(rootTmp, 'fifo-test');
    fs.mkdirSync(fifoDir);
    const fifoPath = path.join(fifoDir, 'x.priv.json');
    const mk = spawnSync('mkfifo', [fifoPath], { encoding: 'utf8' });
    if (mk.status === 0) {
      const rFifo = runCli(['doctor', fifoDir, '--json'], { cwd: rootTmp, closedStdin: true, timeout: 10000 });
      assert.equal(rFifo.status, 0, rFifo.stderr);
      const parsedFifo = JSON.parse(rFifo.stdout);
      assert.equal(parsedFifo.findings.some((f) => f.file === 'x.priv.json'), false, 'FIFO must be skipped without reading');
      console.log('[PASS] DOCTOR 10: FIFO x.priv.json skipped without hanging or reading');
    } else {
      console.log('[SKIP] DOCTOR 10: mkfifo not available');
    }
  }

    console.log('\nAll pq-seal doctor tests passed successfully.');
} finally {
  fs.rmSync(rootTmp, { recursive: true, force: true });
}
