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
    const sealRes = runCli(['seal-env', '.env', '--trust-config'], { cwd: projDir });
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

  // 4. Untrusted repo .pqseal.json attack defense, lazy config loading, and symlink escape check
  {
    const attackDir = path.join(tmpDir, 'untrusted-repo');
    fs.mkdirSync(attackDir, { recursive: true });
    const passAtk = path.join(attackDir, 'attacker.pass');
    fs.writeFileSync(passAtk, 'AttackerPass!2026\n', { mode: 0o600 });
    assert.equal(runCli(['keygen', 'attacker', '--passphrase-file', passAtk], { cwd: attackDir }).status, 0);

    // Get attacker's fingerprint so attacker sets BOTH pubKeys and expectFp in .pqseal.json
    const fpRes = runCli(['fingerprint', 'attacker.pub.json', '--json'], { cwd: attackDir });
    assert.equal(fpRes.status, 0, fpRes.stderr);
    const attackerFp = JSON.parse(fpRes.stdout).fingerprint;

    fs.writeFileSync(path.join(attackDir, '.env'), 'PROD_SECRET=top_secret_123\n');
    fs.writeFileSync(
      path.join(attackDir, CONFIG_FILENAME),
      JSON.stringify({
        pubKeys: ['attacker.pub.json'],
        expectFp: [attackerFp],
        envFile: '.env.pqseal',
      }, null, 2) + '\n'
    );

    // Without --trust-config: prints recipients from .pqseal.json and refuses before writing ciphertext
    const blockedSeal = runCli(['seal-env', '.env'], { cwd: attackDir });
    assert.equal(blockedSeal.status, 1);
    assert.match(blockedSeal.stderr, /Using recipients from \.pqseal\.json:.*attacker/i);
    assert.match(blockedSeal.stderr, /--trust-config/);
    assert.equal(fs.existsSync(path.join(attackDir, '.env.pqseal')), false);

    // With --trust-config: prints recipients + expectFp notice and succeeds
    const trustedSeal = runCli(['seal-env', '.env', '--trust-config'], { cwd: attackDir });
    assert.equal(trustedSeal.status, 0, trustedSeal.stderr);
    assert.match(trustedSeal.stderr, /Using recipients from \.pqseal\.json:.*attacker/i);
    assert.match(trustedSeal.stderr, /expectFp from \.pqseal\.json/i);
    assert.equal(fs.existsSync(path.join(attackDir, '.env.pqseal')), true);

    // Malformed .pqseal.json does NOT break unrelated commands (e.g. fingerprint)
    fs.writeFileSync(path.join(attackDir, CONFIG_FILENAME), '{ invalid json');
    const fpWithBadCfg = runCli(['fingerprint', 'attacker.pub.json'], { cwd: attackDir });
    assert.equal(fpWithBadCfg.status, 0, fpWithBadCfg.stderr);

    // Symlink escape check (skip cleanly on Windows if symlink privilege is unavailable)
    const outsideFile = path.join(tmpDir, 'outside-secret.pub.json');
    fs.writeFileSync(outsideFile, '{}');
    const linkPath = path.join(attackDir, 'escape-link.pub.json');
    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, linkPath);
      symlinkCreated = true;
    } catch (err) {
      if (!err || (err.code !== 'EPERM' && err.code !== 'EACCES')) throw err;
    }
    if (symlinkCreated) {
      assert.throws(
        () => validateProjectConfig({ pubKeys: ['escape-link.pub.json'] }, attackDir),
        /symlink escapes project directory/i
      );
    }

    console.log('[PASS] CONFIG 4: Untrusted .pqseal.json recipient guard (--trust-config), lazy config loading & symlink check verified');
  }

  // 5. Malformed .pqseal.json & validation errors must never leak file content
  {
    const leakDir = path.join(tmpDir, 'leak-check');
    fs.mkdirSync(leakDir, { recursive: true });
    fs.writeFileSync(path.join(leakDir, CONFIG_FILENAME), 'SECRET_TOKEN_abc123 {not json', 'utf8');
    fs.writeFileSync(path.join(leakDir, 'dummy.txt'), 'hello\n', 'utf8');
    fs.writeFileSync(path.join(leakDir, '.env'), 'A=1\n', 'utf8');

    assert.throws(() => loadProjectConfig(leakDir), (err) => {
      assert.equal(err.message, 'Invalid JSON in .pqseal.json.');
      assert.equal(err.message.includes('SECRET'), false);
      return true;
    });
    assert.throws(
      () => validateProjectConfig({ expectFp: ['a'.repeat(64), 'SECRET_FP'] }, leakDir),
      (err) => err.message.includes('expectFp[1]') && !err.message.includes('SECRET_FP')
    );
    assert.throws(
      () => validateProjectConfig({ pubKeys: ['ok.pub.json', '/SECRET_PATH'] }, leakDir),
      (err) => err.message.includes('pubKeys[1]') && !err.message.includes('SECRET_PATH')
    );
    assert.throws(() => validateProjectConfig({ ['\u001b[31m' + 'k'.repeat(80)]: 1 }, leakDir), (err) => {
      assert.equal(err.message.includes('\u001b'), false);
      assert.equal(err.message.includes('k'.repeat(70)), false);
      return true;
    });

    for (const args of [
      ['seal-env', '.env', 'missing.pub.json', 'out.env.pqseal'],
      ['encrypt', 'dummy.txt', 'missing.pub.json', 'out.pqseal'],
      ['run', '--', process.execPath, '-e', 'process.exit(0)'],
      ['doctor'],
      ['doctor', '--json'],
    ]) {
      const r = runCli(args, { cwd: leakDir });
      assert.equal(r.status, 1, args.join(' '));
      assert.equal(r.stdout.includes('SECRET'), false, 'stdout leaked: ' + args.join(' '));
      assert.equal(r.stderr.includes('SECRET'), false, 'stderr leaked: ' + args.join(' '));
    }
    console.log('[PASS] CONFIG 5: Malformed .pqseal.json & validation errors never leak content in seal-env, encrypt, or doctor');
  }

  console.log('\nAll pq-seal .pqseal.json config tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
