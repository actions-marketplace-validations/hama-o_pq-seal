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
    console.log('\nAll pq-seal v3.12.0 tests passed successfully.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});