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
    assert.equal(fs.statSync(filePath).mode & 0o777, 0o600);
  }
}

console.log('Running pq-seal stdin/stdout migration pipeline tests...');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-migration-'));

try {
  const passAlice = path.join(tmpDir, 'alice.pass');
  const passBob = path.join(tmpDir, 'bob.pass');
  writeSecretFile(passAlice, 'MigrationPipePass!2026\n');
  writeSecretFile(passBob, 'MigrationBobPass!2026\n');

  assert.equal(runCli(['keygen', 'alice', '--passphrase-file', passAlice], { cwd: tmpDir }).status, 0);
  assert.equal(runCli(['keygen', 'bob', '--passphrase-file', passBob], { cwd: tmpDir }).status, 0);

  const getFp = (pubFile) => {
    const r = runCli(['fingerprint', pubFile, '--json'], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout).fingerprint;
  };
  const aliceFp = getFp('alice.pub.json');
  const bobFp = getFp('bob.pub.json');

  // 1. Plaintext .env (including non-ASCII UTF-8) -> seal-env via stdin (-) -> unseal-env via stdout (-) -> pq-seal run
  const utf8Value = '\u0645\u0631\u062d\u0628\u0627-\u00e9-\u65e5\u672c';
  const plainEnv = [
    '# Production database settings',
    'DB_HOST=db.internal.example',
    'DB_PASS="p@ss!#with=special&chars"',
    'API_TOKEN=tok_live_987654321',
    'GREETING=' + utf8Value,
    '',
  ].join('\n');

  {
    const rSeal = runCli(
      ['seal-env', '-', 'alice.pub.json', '.env.pqseal', '--expect-fp', aliceFp],
      { cwd: tmpDir, input: plainEnv }
    );
    assert.equal(rSeal.status, 0, rSeal.stderr);
    assert.equal(fs.existsSync(path.join(tmpDir, '.env.pqseal')), true);

    const rInspect = runCli(['inspect', '.env.pqseal', '--json'], { cwd: tmpDir });
    assert.equal(rInspect.status, 0, rInspect.stderr);
    const info = JSON.parse(rInspect.stdout);
    assert.equal(info.format, 'pq-seal-env-v3');
    assert.equal(info.encryptedKeysCount, 4);

    const rUnseal = runCli(
      ['unseal-env', '.env.pqseal', 'alice.priv.json', '-', '--passphrase-file', passAlice],
      { cwd: tmpDir }
    );
    assert.equal(rUnseal.status, 0, rUnseal.stderr);
    assert.equal(rUnseal.stdout, plainEnv);

    // Verify pq-seal run injects migrated secrets (including UTF-8) without creating a plaintext .env file
    const rRun = runCli(
      [
        'run', '.env.pqseal',
        '-k', 'alice.priv.json',
        '--passphrase-file', passAlice,
        '--', process.execPath, '-e',
        'process.stdout.write(process.env.DB_HOST + "|" + process.env.API_TOKEN + "|" + process.env.GREETING)',
      ],
      { cwd: tmpDir }
    );
    assert.equal(rRun.status, 0, rRun.stderr);
    assert.equal(rRun.stdout, 'db.internal.example|tok_live_987654321|' + utf8Value);
    assert.equal(fs.existsSync(path.join(tmpDir, '.env')), false);

    console.log('[PASS] MIGRATION 1: Plaintext .env (with UTF-8) -> seal-env (stdin) -> unseal-env (stdout) & run verified');
  }

  // 2. Binary / structured payload -> encrypt via stdin (-) -> decrypt via stdout (-)
  {
    const binaryPayload = Buffer.from('YAML_OR_BINARY_PAYLOAD\x00\x01\x02\xffEND\n', 'binary');

    const rEnc = runCli(
      ['encrypt', '-', 'alice.pub.json', 'payload.pqseal', '--expect-fp', aliceFp],
      { cwd: tmpDir, input: binaryPayload, encoding: null }
    );
    assert.equal(rEnc.status, 0, rEnc.stderr ? rEnc.stderr.toString('utf8') : '');

    const rDec = runCli(
      ['decrypt', 'payload.pqseal', 'alice.priv.json', '-', '--passphrase-file', passAlice],
      { cwd: tmpDir, encoding: null }
    );
    assert.equal(rDec.status, 0, rDec.stderr ? rDec.stderr.toString('utf8') : '');
    assert.deepEqual(rDec.stdout, binaryPayload);

    console.log('[PASS] MIGRATION 2: Binary/general payload -> encrypt (stdin) -> decrypt (stdout) verified');
  }

  // 3. Multi-recipient threshold seal-env via stdin using repeatable -k flags
  {
    const rMulti = runCli(
      [
        'seal-env', '-',
        '-k', 'alice.pub.json', '-k', 'bob.pub.json',
        'multi.env.pqseal',
        '--threshold', '2',
        '--expect-fp', aliceFp, '--expect-fp', bobFp,
      ],
      { cwd: tmpDir, input: plainEnv }
    );
    assert.equal(rMulti.status, 0, rMulti.stderr);

    const rInspect = runCli(['inspect', 'multi.env.pqseal', '--json'], { cwd: tmpDir });
    assert.equal(rInspect.status, 0, rInspect.stderr);
    const info = JSON.parse(rInspect.stdout);
    assert.equal(info.format, 'pq-seal-env-v3');
    assert.equal(info.threshold.m, 2);
    assert.equal(info.threshold.n, 2);
    assert.equal(info.encryptedKeysCount, 4);

    const rUnseal = runCli(
      [
        'unseal-env', 'multi.env.pqseal',
        '-k', 'alice.priv.json', '-k', 'bob.priv.json',
        '-',
        '--passphrase-file', passAlice, '--passphrase-file', passBob,
      ],
      { cwd: tmpDir }
    );
    assert.equal(rUnseal.status, 0, rUnseal.stderr);
    assert.equal(rUnseal.stdout, plainEnv);

    console.log('[PASS] MIGRATION 3: Multi-recipient seal-env (stdin, -k, --threshold 2) & inspect/unseal verified');
  }

  console.log('\nAll pq-seal migration pipeline tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
