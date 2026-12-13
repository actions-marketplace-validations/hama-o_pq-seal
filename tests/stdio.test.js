import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');

function runCliRaw(args, options = {}) {
  const env = { ...process.env };
  delete env.PQ_SEAL_PASSPHRASE;
  if (options.env) Object.assign(env, options.env);

  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: options.cwd,
    input: options.input,
    env,
    maxBuffer: 10 * 1024 * 1024,
  });
}

function writePassFile(dir, name, content) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') fs.chmodSync(p, 0o600);
  return p;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-stdio-test-'));

try {
  console.log('Running pq-seal stdin/stdout piping tests...');

  const passA = writePassFile(tmpDir, 'a.pass', 'StdioPassA!2026\n');
  const passB = writePassFile(tmpDir, 'b.pass', 'StdioPassB!2026\n');
  assert.equal(runCliRaw(['keygen', 'alice', '--passphrase-file', passA], { cwd: tmpDir }).status, 0);
  assert.equal(runCliRaw(['keygen', 'bob', '--passphrase-file', passB], { cwd: tmpDir }).status, 0);

  // 1. Binary stdin -> stdout encrypt & decrypt across empty, exact 64KB, and multi-chunk payloads
  {
    const payloads = [
      Buffer.alloc(0),
      crypto.randomBytes(65536),
      crypto.randomBytes(65536 * 2 + 1234),
    ];

    for (const payload of payloads) {
      const encArgs = ['encrypt', '-', 'alice.pub.json,bob.pub.json', '-', '--threshold', '2'];
      if (payload.length === 0) encArgs.push('--allow-empty');
      const enc = runCliRaw(encArgs, { cwd: tmpDir, input: payload });
      assert.equal(enc.status, 0, enc.stderr.toString('utf8'));
      assert.ok(enc.stdout.subarray(0, 4).equals(Buffer.from('PQSL', 'ascii')), 'stdout must contain pure PQSL binary');
      assert.match(enc.stderr.toString('utf8'), /\[\+\] Sealed -/);

      const dec = runCliRaw(
        ['decrypt', '-', 'alice.priv.json,bob.priv.json', '-', '--passphrase-file', `${passA},${passB}`],
        { cwd: tmpDir, input: enc.stdout }
      );
      assert.equal(dec.status, 0, dec.stderr.toString('utf8'));
      assert.deepEqual(dec.stdout, payload, 'Decrypted stdout payload mismatch');
      assert.match(dec.stderr.toString('utf8'), /\[\+\] Decrypted & verified -/);
    }

    console.log('[PASS] Stdio 1: Binary stdin -> stdout 2-of-2 round-trip (0B, 64KB exact, multi-chunk)');
  }

  // 2. Cross-compatibility: stdin -> file, then file -> stdout, and tamper rejection
  {
    const payload = crypto.randomBytes(80000);
    const encToFile = runCliRaw(
      ['encrypt', '-', 'alice.pub.json', 'piped.pqseal'],
      { cwd: tmpDir, input: payload }
    );
    assert.equal(encToFile.status, 0, encToFile.stderr.toString('utf8'));

    const decToStdout = runCliRaw(
      ['decrypt', 'piped.pqseal', 'alice.priv.json', '-', '--passphrase-file', passA],
      { cwd: tmpDir }
    );
    assert.equal(decToStdout.status, 0, decToStdout.stderr.toString('utf8'));
    assert.deepEqual(decToStdout.stdout, payload);

    // Tamper last byte and ensure decrypt from stdin rejects
    const tampered = Buffer.from(fs.readFileSync(path.join(tmpDir, 'piped.pqseal')));
    tampered[tampered.length - 1] ^= 0xff;
    const decBad = runCliRaw(
      ['decrypt', '-', 'alice.priv.json', 'should-not-exist.bin', '--passphrase-file', passA],
      { cwd: tmpDir, input: tampered }
    );
    assert.notEqual(decBad.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'should-not-exist.bin')), false);

    console.log('[PASS] Stdio 2: Cross-compatibility (stdin->file, file->stdout) & atomic tamper rejection');
  }

  // 3. .env seal-env & unseal-env via stdin -> stdout
  {
    const envText = '# app config\nDB_URL=postgres://user:pass@host/db\nAPI_KEY=pq_secret_123\n';
    const sealed = runCliRaw(
      ['seal-env', '-', 'alice.pub.json,bob.pub.json', '-', '--threshold', '2'],
      { cwd: tmpDir, input: Buffer.from(envText, 'utf8') }
    );
    assert.equal(sealed.status, 0, sealed.stderr.toString('utf8'));
    assert.match(sealed.stdout.toString('utf8'), /^# pq-seal-env-v3:/);
    assert.match(sealed.stderr.toString('utf8'), /\[\+\] Sealed 2 \.env keys/);

    const unsealed = runCliRaw(
      ['unseal-env', '-', 'alice.priv.json,bob.priv.json', '-', '--passphrase-file', `${passA},${passB}`],
      { cwd: tmpDir, input: sealed.stdout }
    );
    assert.equal(unsealed.status, 0, unsealed.stderr.toString('utf8'));
    assert.equal(unsealed.stdout.toString('utf8'), envText);

    console.log('[PASS] Stdio 3: .env seal-env & unseal-env stdin -> stdout round-trip verified');
  }

  // 4. Guardrails: reject interactive prompt on stdin, --sign to stdout, and --verify from stdin
  {
    const noPass = runCliRaw(
      ['decrypt', '-', 'alice.priv.json', '-'],
      { cwd: tmpDir, input: Buffer.from('dummy') }
    );
    assert.notEqual(noPass.status, 0);
    assert.match(noPass.stderr.toString('utf8'), /Cannot prompt for passphrase on stdin/);

    const signStdout = runCliRaw(
      ['encrypt', '-', 'alice.pub.json', '-', '--sign', 'alice.priv.json'],
      { cwd: tmpDir, input: Buffer.from('hello') }
    );
    assert.notEqual(signStdout.status, 0);
    assert.match(signStdout.stderr.toString('utf8'), /Cannot use --sign when writing ciphertext to stdout/);

    const verifyStdin = runCliRaw(
      ['decrypt', '-', 'alice.priv.json', '-', '--verify', 'alice.pub.json', '--passphrase-file', passA],
      { cwd: tmpDir, input: Buffer.from('hello') }
    );
    assert.notEqual(verifyStdin.status, 0);
    assert.match(verifyStdin.stderr.toString('utf8'), /Cannot use --verify when reading ciphertext from stdin/);

    console.log('[PASS] Stdio 4: Guardrails for stdin passphrase conflict, --sign, and --verify verified');
  }

  console.log('\nAll pq-seal stdin/stdout piping tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}