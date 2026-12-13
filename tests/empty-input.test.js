import assert from 'node:assert/strict';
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
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: options.cwd,
    env,
    input: options.input,
    encoding: options.encoding === undefined ? 'utf8' : options.encoding,
    timeout: 120000,
  });
}

function writeSecretFile(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(filePath, 0o600);
  }
}

console.log('Running pq-seal empty-input safety guard tests...');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-empty-guard-'));

try {
  const passFile = path.join(tmpDir, 'alice.pass');
  writeSecretFile(passFile, 'EmptyGuardPass!2026\n');
  assert.equal(runCli(['keygen', 'alice', '--passphrase-file', passFile], { cwd: tmpDir }).status, 0);

  // 1. seal-env with empty stdin -> rejected (exit 1) and no output file created
  {
    const r = runCli(['seal-env', '-', 'alice.pub.json', 'empty-stdin.env.pqseal'], { cwd: tmpDir, input: '' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /No variables found to seal.*--allow-empty/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'empty-stdin.env.pqseal')), false);
    console.log('[PASS] EMPTY 1: seal-env rejects empty stdin without writing output file');
  }

  // 2. seal-env with comments-only .env (both stdin and file) -> rejected and no output file created
  {
    const commentsOnly = '# only comments\n   \n# still no variables\n';
    fs.writeFileSync(path.join(tmpDir, 'comments.env'), commentsOnly, 'utf8');

    const rStdin = runCli(['seal-env', '-', 'alice.pub.json', 'comments-stdin.env.pqseal'], { cwd: tmpDir, input: commentsOnly });
    assert.equal(rStdin.status, 1);
    assert.match(rStdin.stderr, /No variables found to seal.*--allow-empty/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'comments-stdin.env.pqseal')), false);

    const rFile = runCli(['seal-env', 'comments.env', 'alice.pub.json', 'comments-file.env.pqseal'], { cwd: tmpDir });
    assert.equal(rFile.status, 1);
    assert.match(rFile.stderr, /No variables found to seal.*--allow-empty/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'comments-file.env.pqseal')), false);
    console.log('[PASS] EMPTY 2: seal-env rejects comments-only .env (stdin & file) without writing output file');
  }

  // 3. seal-env with empty stdin & comments-only + --allow-empty -> succeeds
  {
    const rEmpty = runCli(['seal-env', '-', 'alice.pub.json', 'allowed-empty.env.pqseal', '--allow-empty'], { cwd: tmpDir, input: '' });
    assert.equal(rEmpty.status, 0, rEmpty.stderr);
    assert.equal(fs.existsSync(path.join(tmpDir, 'allowed-empty.env.pqseal')), true);

    const rComments = runCli(['seal-env', 'comments.env', 'alice.pub.json', 'allowed-comments.env.pqseal', '--allow-empty'], { cwd: tmpDir });
    assert.equal(rComments.status, 0, rComments.stderr);
    assert.equal(fs.existsSync(path.join(tmpDir, 'allowed-comments.env.pqseal')), true);
    console.log('[PASS] EMPTY 3: seal-env succeeds on empty/comments-only input when --allow-empty is passed');
  }

  // 4. encrypt - with 0-byte stdin -> rejected (exit 1), no output file, 0 bytes to stdout; succeeds with --allow-empty
  {
    const rToFile = runCli(['encrypt', '-', 'alice.pub.json', 'empty-stdin.pqseal'], {
      cwd: tmpDir,
      input: Buffer.alloc(0),
      encoding: null,
    });
    assert.equal(rToFile.status, 1);
    assert.match(rToFile.stderr.toString('utf8'), /Empty input from stdin.*--allow-empty/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'empty-stdin.pqseal')), false);

    const rToStdout = runCli(['encrypt', '-', 'alice.pub.json', '-'], {
      cwd: tmpDir,
      input: Buffer.alloc(0),
      encoding: null,
    });
    assert.equal(rToStdout.status, 1);
    assert.equal(rToStdout.stdout.length, 0, 'stdout must receive 0 bytes on rejected empty stdin');
    assert.match(rToStdout.stderr.toString('utf8'), /Empty input from stdin.*--allow-empty/i);

    const rAllowFile = runCli(['encrypt', '-', 'alice.pub.json', 'allowed-empty.pqseal', '--allow-empty'], {
      cwd: tmpDir,
      input: Buffer.alloc(0),
      encoding: null,
    });
    assert.equal(rAllowFile.status, 0, rAllowFile.stderr.toString('utf8'));
    assert.equal(fs.existsSync(path.join(tmpDir, 'allowed-empty.pqseal')), true);

    const rDec = runCli(['decrypt', 'allowed-empty.pqseal', 'alice.priv.json', '-', '--passphrase-file', passFile], {
      cwd: tmpDir,
      encoding: null,
    });
    assert.equal(rDec.status, 0, rDec.stderr.toString('utf8'));
    assert.equal(rDec.stdout.length, 0);

    // Confirm encrypting an explicit 0-byte file path still works without --allow-empty
    fs.writeFileSync(path.join(tmpDir, 'zero.bin'), Buffer.alloc(0));
    const rZeroFile = runCli(['encrypt', 'zero.bin', 'alice.pub.json', 'zero.pqseal'], { cwd: tmpDir });
    assert.equal(rZeroFile.status, 0, rZeroFile.stderr);

    console.log('[PASS] EMPTY 4: encrypt - rejects 0-byte stdin (file & stdout), allows --allow-empty, preserves file-path behavior');
  }

  // 5. Normal non-empty inputs still work as expected (both seal-env file/stdin and encrypt -)
  {
    const envContent = 'APP_ENV=prod\nSECRET_KEY=topsecret\n';
    fs.writeFileSync(path.join(tmpDir, 'normal.env'), envContent, 'utf8');

    const rSealFile = runCli(['seal-env', 'normal.env', 'alice.pub.json', 'normal.env.pqseal'], { cwd: tmpDir });
    assert.equal(rSealFile.status, 0, rSealFile.stderr);
    const rUnseal = runCli(['unseal-env', 'normal.env.pqseal', 'alice.priv.json', '-', '--passphrase-file', passFile], { cwd: tmpDir });
    assert.equal(rUnseal.status, 0, rUnseal.stderr);
    assert.equal(rUnseal.stdout, envContent);

    const payload = Buffer.from('non-empty-stream-payload');
    const rEnc = runCli(['encrypt', '-', 'alice.pub.json', 'normal.pqseal'], { cwd: tmpDir, input: payload, encoding: null });
    assert.equal(rEnc.status, 0, rEnc.stderr.toString('utf8'));
    const rDec = runCli(['decrypt', 'normal.pqseal', 'alice.priv.json', '-', '--passphrase-file', passFile], { cwd: tmpDir, encoding: null });
    assert.equal(rDec.status, 0, rDec.stderr.toString('utf8'));
    assert.deepEqual(rDec.stdout, payload);

    console.log('[PASS] EMPTY 5: Normal non-empty inputs (seal-env & encrypt -) succeed unchanged');
  }

  // 6. seal-env with identical input and output path (even with --force) -> rejected & original .env untouched
  {
    const originalEnv = 'KEEP_ME=original_value\n';
    const distinctPath = path.join(tmpDir, 'distinct.env');
    fs.writeFileSync(distinctPath, originalEnv, 'utf8');

    const rSame = runCli(['seal-env', 'distinct.env', 'alice.pub.json', 'distinct.env', '--force'], { cwd: tmpDir });
    assert.equal(rSame.status, 1);
    assert.match(rSame.stderr, /Input and output paths must be different/i);
    assert.equal(fs.readFileSync(distinctPath, 'utf8'), originalEnv);

    console.log('[PASS] EMPTY 6: seal-env rejects identical input/output path (--force) without modifying .env');
  }

    // Ensure no leftover temp files remain in tmpDir
  const leftoverTmp = fs.readdirSync(tmpDir).filter((f) => f.includes('.tmp'));
  assert.deepEqual(leftoverTmp, [], 'No temporary files should remain after rejected operations');

  console.log('\nAll pq-seal empty-input safety guard tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
