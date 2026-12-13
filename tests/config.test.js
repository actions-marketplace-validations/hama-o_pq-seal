import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  CONFIG_FILENAME,
  MAX_CONFIG_BYTES,
  loadProjectConfig,
  validateProjectConfig,
} from '../src/config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'src', 'cli.js');

function runCli(args, { cwd, env = {}, input } = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    input,
    encoding: 'utf8',
    env: {
      ...process.env,
      PQ_SEAL_PASSPHRASE: '',
      PQ_SEAL_KEYS: '',
      PQ_SEAL_PUB_KEYS: '',
      PQ_SEAL_EXPECT_FP: '',
      PQ_SEAL_THRESHOLD: '',
      PQ_SEAL_ENV_FILE: '',
      ...env,
    },
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-config-test-'));

try {
  console.log('Running pq-seal .pqseal.json config & init security tests...');

  // 1. Unit: strict schema validation rejects malicious & unknown fields
  {
    const badConfigs = [
      { name: 'unknown field', obj: { unknownKey: true }, match: /Unknown or disallowed field/ },
      { name: 'passphrase field', obj: { passphrase: 'secret' }, match: /Unknown or disallowed field/ },
      { name: 'passphraseFile field', obj: { passphraseFile: 'pass.txt' }, match: /Unknown or disallowed field/ },
      { name: 'allowDangerousEnv field', obj: { allowDangerousEnv: true }, match: /Unknown or disallowed field/ },
      { name: 'path traversal in keys', obj: { keys: ['../outside.priv.json'] }, match: /path traversal/i },
      { name: 'nested traversal in pubKeys', obj: { pubKeys: ['keys/../../etc/passwd'] }, match: /path traversal/i },
      { name: 'traversal in envFile', obj: { envFile: '..\\secret.env.pqseal' }, match: /path traversal/i },
      { name: 'absolute path in keys', obj: { keys: [path.resolve(tmpDir, 'a.priv.json')] }, match: /absolute paths are not allowed/i },
      { name: 'UNC path in envFile', obj: { envFile: '\\\\server\\share\\.env.pqseal' }, match: /absolute paths are not allowed/i },
      { name: 'NUL byte in path', obj: { envFile: '.env\0.pqseal' }, match: /control characters/i },
      { name: 'threshold 0', obj: { threshold: 0 }, match: /integer between 1 and 255/ },
      { name: 'threshold > pubKeys', obj: { pubKeys: ['a.pub.json'], threshold: 2 }, match: /exceeds pubKeys count/ },
      { name: 'malformed fingerprint', obj: { expectFp: ['not-hex!'] }, match: /malformed fingerprint/i },
      { name: 'array top-level', obj: ['a.priv.json'], match: /top-level value must be a JSON object/ },
    ];

    for (const tc of badConfigs) {
      assert.throws(
        () => validateProjectConfig(tc.obj, tmpDir),
        tc.match,
        `Expected rejection for ${tc.name}`
      );
    }

    // Raw JSON with __proto__ rejected by loadProjectConfig
    const protoDir = fs.mkdtempSync(path.join(tmpDir, 'proto-'));
    fs.writeFileSync(path.join(protoDir, CONFIG_FILENAME), '{"__proto__": {"polluted": true}}');
    assert.throws(() => loadProjectConfig(protoDir), /Unknown or disallowed field/i);

    // Oversized config file (> 16 KiB) rejected before parsing
    const bigDir = fs.mkdtempSync(path.join(tmpDir, 'big-'));
    fs.writeFileSync(
      path.join(bigDir, CONFIG_FILENAME),
      JSON.stringify({ envFile: 'a'.repeat(MAX_CONFIG_BYTES + 100) })
    );
    assert.throws(() => loadProjectConfig(bigDir), /exceeds maximum size/i);

    console.log('[PASS] CONFIG 1: Strict schema rejects unknown/secret fields, path traversal, __proto__, and oversized files');
  }

  // 2. CLI: pq-seal init creates valid .pqseal.json, refuses overwrite without --force, rejects traversal
  {
    const initDir = fs.mkdtempSync(path.join(tmpDir, 'init-'));

    const badInit = runCli(['init', '--env', '../evil.env.pqseal'], { cwd: initDir });
    assert.equal(badInit.status, 1);
    assert.match(badInit.stderr, /path traversal/i);
    assert.equal(fs.existsSync(path.join(initDir, CONFIG_FILENAME)), false);

    const okInit = runCli(
      ['init', '--env', 'secrets.env.pqseal', '-k', 'alice.priv.json', '--pub-key', 'alice.pub.json', '--threshold', '1'],
      { cwd: initDir }
    );
    assert.equal(okInit.status, 0, okInit.stderr);
    const raw = fs.readFileSync(path.join(initDir, CONFIG_FILENAME), 'utf8');
    assert.ok(raw.endsWith('\n'), '.pqseal.json should end with LF');
    const parsed = JSON.parse(raw);
    assert.deepEqual(parsed, {
      envFile: 'secrets.env.pqseal',
      keys: ['alice.priv.json'],
      pubKeys: ['alice.pub.json'],
      threshold: 1,
    });

    const dupInit = runCli(['init'], { cwd: initDir });
    assert.equal(dupInit.status, 1);
    assert.match(dupInit.stderr, /Refusing to overwrite/i);

    const forceInit = runCli(['init', '--force', '--env', '.env.pqseal'], { cwd: initDir });
    assert.equal(forceInit.status, 0, forceInit.stderr);
    assert.equal(JSON.parse(fs.readFileSync(path.join(initDir, CONFIG_FILENAME), 'utf8')).envFile, '.env.pqseal');

    console.log('[PASS] CONFIG 2: pq-seal init validates, writes LF JSON, and blocks overwrite without --force');
  }

  // 3. End-to-end: pq-seal run -- node app.js works with .pqseal.json & respects precedence CLI > env > config
  {
    const projDir = fs.mkdtempSync(path.join(tmpDir, 'proj-'));
    const passA = path.join(projDir, 'a.pass');
    const passB = path.join(projDir, 'b.pass');
    fs.writeFileSync(passA, 'ConfigPassA!2026\n', { mode: 0o600 });
    fs.writeFileSync(passB, 'ConfigPassB!2026\n', { mode: 0o600 });

    assert.equal(runCli(['keygen', 'alice', '--passphrase-file', passA], { cwd: projDir }).status, 0);
    assert.equal(runCli(['keygen', 'bob', '--passphrase-file', passB], { cwd: projDir }).status, 0);

    const fpRes = runCli(['fingerprint', 'alice.pub.json', '--json'], { cwd: projDir });
    const aliceFp = JSON.parse(fpRes.stdout).hex;

    // Initialize .pqseal.json for alice + .env.pqseal
    const initRes = runCli(
      [
        'init',
        '--env', '.env.pqseal',
        '-k', 'alice.priv.json',
        '--pub-key', 'alice.pub.json',
        '--expect-fp', aliceFp,
        '--threshold', '1',
      ],
      { cwd: projDir }
    );
    assert.equal(initRes.status, 0, initRes.stderr);

    // seal-env using config defaults (only input .env supplied)
    fs.writeFileSync(path.join(projDir, '.env'), 'APP_SECRET=from_config_default\n');
    const sealRes = runCli(['seal-env', '.env'], { cwd: projDir });
    assert.equal(sealRes.status, 0, sealRes.stderr);
    assert.equal(fs.existsSync(path.join(projDir, '.env.pqseal')), true);

    // Goal: pq-seal run -- node -e ... works directly with .pqseal.json
    const runDefault = runCli(
      ['run', '--passphrase-file', passA, '--', process.execPath, '-e', 'console.log(process.env.APP_SECRET)'],
      { cwd: projDir }
    );
    assert.equal(runDefault.status, 0, runDefault.stderr);
    assert.equal(runDefault.stdout.trim(), 'from_config_default');

    // Create a second env sealed for bob to test env > config and CLI > env precedence
    fs.writeFileSync(path.join(projDir, 'other.env'), 'APP_SECRET=from_override_env\n');
    const bobFp = JSON.parse(runCli(['fingerprint', 'bob.pub.json', '--json'], { cwd: projDir }).stdout).hex;
    const sealOther = runCli(
      ['seal-env', 'other.env', 'bob.pub.json', 'other.env.pqseal', '--expect-fp', bobFp],
      { cwd: projDir }
    );
    assert.equal(sealOther.status, 0, sealOther.stderr);

    // Environment overrides config
    const runEnvOverride = runCli(
      ['run', '--passphrase-file', passB, '--', process.execPath, '-e', 'console.log(process.env.APP_SECRET)'],
      {
        cwd: projDir,
        env: { PQ_SEAL_ENV_FILE: 'other.env.pqseal', PQ_SEAL_KEYS: 'bob.priv.json' },
      }
    );
    assert.equal(runEnvOverride.status, 0, runEnvOverride.stderr);
    assert.equal(runEnvOverride.stdout.trim(), 'from_override_env');

    // CLI overrides environment (and config)
    const runCliOverride = runCli(
      ['run', '.env.pqseal', '-k', 'alice.priv.json', '--passphrase-file', passA, '--', process.execPath, '-e', 'console.log(process.env.APP_SECRET)'],
      {
        cwd: projDir,
        env: { PQ_SEAL_ENV_FILE: 'other.env.pqseal', PQ_SEAL_KEYS: 'bob.priv.json' },
      }
    );
    assert.equal(runCliOverride.status, 0, runCliOverride.stderr);
    assert.equal(runCliOverride.stdout.trim(), 'from_config_default');

    // Malicious .pqseal.json in cwd blocks CLI commands cleanly
    fs.writeFileSync(path.join(projDir, CONFIG_FILENAME), JSON.stringify({ allowDangerousEnv: true }));
    const blockedRes = runCli(['run', '--', process.execPath, '-e', 'console.log(1)'], { cwd: projDir });
    assert.equal(blockedRes.status, 1);
    assert.match(blockedRes.stderr, /Unknown or disallowed field "allowDangerousEnv"/);

    console.log('[PASS] CONFIG 3: pq-seal run -- <cmd> works with .pqseal.json and enforces CLI > env > config precedence');
  }

  console.log('\nAll pq-seal .pqseal.json config tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
