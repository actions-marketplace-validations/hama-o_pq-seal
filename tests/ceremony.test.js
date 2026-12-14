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
    encoding: 'utf8',
    cwd: options.cwd,
    env,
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

console.log('Running pq-seal end-to-end key ceremony & disaster recovery tests...');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-ceremony-'));

try {
  // Passphrase files (0600 on Unix)
  const passAlice = path.join(tmpDir, 'alice.pass');
  const passBob = path.join(tmpDir, 'bob.pass');
  const passCarol = path.join(tmpDir, 'carol.pass');
  const passDave = path.join(tmpDir, 'dave.pass');
  const passOfficer = path.join(tmpDir, 'officer.pass');
  const sharePassAlice = path.join(tmpDir, 'alice.share.pass');
  const sharePassBob = path.join(tmpDir, 'bob.share.pass');
  const sharePassDave = path.join(tmpDir, 'dave.share.pass');
  const wrongSharePass = path.join(tmpDir, 'wrong.share.pass');

  writeSecretFile(passAlice, 'AliceCeremonyPass!2026\n');
  writeSecretFile(passBob, 'BobCeremonyPass!2026\n');
  writeSecretFile(passCarol, 'CarolCeremonyPass!2026\n');
  writeSecretFile(passDave, 'DaveCeremonyPass!2026\n');
  writeSecretFile(passOfficer, 'OfficerSignPass!2026\n');
  writeSecretFile(sharePassAlice, 'AliceShareTransport!99\n');
  writeSecretFile(sharePassBob, 'BobShareTransport!99\n');
  writeSecretFile(sharePassDave, 'DaveShareTransport!99\n');
  writeSecretFile(wrongSharePass, 'WrongShareTransport!00\n');

  // 1. Key generation (3 custodians + 1 signing officer)
  for (const [name, pf] of [['alice', passAlice], ['bob', passBob], ['carol', passCarol], ['dave', passDave]]) {
    const r = runCli(['keygen', name, '--passphrase-file', pf], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
  }
  {
    const r = runCli(['keygen-sign', 'officer', '--passphrase-file', passOfficer], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
  }

  // Out-of-band fingerprints
  const getFp = (pubFile) => {
    const r = runCli(['fingerprint', pubFile, '--json'], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout).fingerprint;
  };
  const fpAlice = getFp('alice.pub.json');
  const fpBob = getFp('bob.pub.json');
  const fpCarol = getFp('carol.pub.json');
  const fpDave = getFp('dave.pub.json');
  const fpOfficer = getFp('officer.sign.pub.json');

  // 2. Seal secret (2-of-3) with pinned fingerprints
  const originalPayload = Buffer.from('TOP-SECRET-CEREMONY-PAYLOAD-' + 'A'.repeat(4096) + '\n', 'utf8');
  fs.writeFileSync(path.join(tmpDir, 'secret.txt'), originalPayload);

  {
    const r = runCli([
      'encrypt', 'secret.txt',
      '-k', 'alice.pub.json', '-k', 'bob.pub.json', '-k', 'carol.pub.json',
      'vault.pqseal',
      '--threshold', '2',
      '--expect-fp', fpAlice, '--expect-fp', fpBob, '--expect-fp', fpCarol,
    ], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
  }

  // 3. Sign & verify with --max-age and --expect-fp
  {
    const rSign = runCli(['sign', 'vault.pqseal', 'officer.sign.priv.json', '--passphrase-file', passOfficer], { cwd: tmpDir });
    assert.equal(rSign.status, 0, rSign.stderr);

    const rVerify = runCli([
      'verify', 'vault.pqseal', 'vault.pqseal.pqsig', 'officer.sign.pub.json',
      '--expect-fp', fpOfficer, '--max-age', '24h',
    ], { cwd: tmpDir });
    assert.equal(rVerify.status, 0, rVerify.stderr);
  }

  // 4. Readiness check (verify-share)
  for (const [priv, pf] of [['alice.priv.json', passAlice], ['bob.priv.json', passBob], ['carol.priv.json', passCarol]]) {
    const r = runCli(['verify-share', 'vault.pqseal', priv, '--passphrase-file', pf], { cwd: tmpDir });
    assert.equal(r.status, 0, r.stderr);
  }

  // 5. Unwrap 2 passphrase-protected shares & combine
  {
    const rA = runCli([
      'unwrap-share', 'vault.pqseal', 'alice.priv.json', 'alice.pqshare',
      '--passphrase-file', passAlice,
      '--protect', '--share-passphrase-file', sharePassAlice,
    ], { cwd: tmpDir });
    assert.equal(rA.status, 0, rA.stderr);

    const rB = runCli([
      'unwrap-share', 'vault.pqseal', 'bob.priv.json', 'bob.pqshare',
      '--passphrase-file', passBob,
      '--protect', '--share-passphrase-file', sharePassBob,
    ], { cwd: tmpDir });
    assert.equal(rB.status, 0, rB.stderr);

    const rCombine = runCli([
      'combine', 'vault.pqseal',
      '-s', 'alice.pqshare', '-s', 'bob.pqshare',
      'secret.recovered.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', sharePassBob,
    ], { cwd: tmpDir });
    assert.equal(rCombine.status, 0, rCombine.stderr);

    const recovered = fs.readFileSync(path.join(tmpDir, 'secret.recovered.txt'));
    assert.deepEqual(recovered, originalPayload);
    console.log('[PASS] CEREMONY 1: Full 2-of-3 keygen, encrypt, sign/verify, verify-share, protected unwrap-share & combine round-trip');
  }

  // 6. Failure cases
  {
    // 6a. Only 1 share fails
    const rOne = runCli([
      'combine', 'vault.pqseal', 'alice.pqshare', 'fail-one.txt',
      '--share-passphrase-file', sharePassAlice,
    ], { cwd: tmpDir });
    assert.notEqual(rOne.status, 0);
    assert.match(rOne.stderr, /Threshold requires at least 2 of 3 shares/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'fail-one.txt')), false);

    // 6b. Share from a different sealed file fails
    fs.writeFileSync(path.join(tmpDir, 'other.txt'), 'OTHER-SECRET\n');
    assert.equal(
      runCli(['encrypt', 'other.txt', '-k', 'alice.pub.json', '-k', 'bob.pub.json', 'other.pqseal', '--threshold', '2'], { cwd: tmpDir }).status,
      0
    );
    assert.equal(
      runCli([
        'unwrap-share', 'other.pqseal', 'bob.priv.json', 'other-bob.pqshare',
        '--passphrase-file', passBob,
        '--protect', '--share-passphrase-file', sharePassBob,
      ], { cwd: tmpDir }).status,
      0
    );
    const rCross = runCli([
      'combine', 'vault.pqseal',
      '-s', 'alice.pqshare', '-s', 'other-bob.pqshare',
      'fail-cross.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', sharePassBob,
    ], { cwd: tmpDir });
    assert.notEqual(rCross.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'fail-cross.txt')), false);

    // 6c. Wrong share passphrase fails
    const rWrongPass = runCli([
      'combine', 'vault.pqseal',
      '-s', 'alice.pqshare', '-s', 'bob.pqshare',
      'fail-pass.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', wrongSharePass,
    ], { cwd: tmpDir });
    assert.notEqual(rWrongPass.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'fail-pass.txt')), false);

    // 6d. Corrupted hybrid signature halves (Ed25519 & ML-DSA-65) and tampered archive byte fail verify
    const sigPath = path.join(tmpDir, 'vault.pqseal.pqsig');
    const sigOrig = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
    assert.ok(typeof sigOrig.ed25519Sig === 'string' && sigOrig.ed25519Sig.length > 8, 'expected ed25519Sig field');
    assert.ok(typeof sigOrig.mlDsa65Sig === 'string' && sigOrig.mlDsa65Sig.length > 8, 'expected mlDsa65Sig field');

    const flipB64Char = (b64) => (b64[0] === 'A' ? 'B' : 'A') + b64.slice(1);

    const badEdSig = { ...sigOrig, ed25519Sig: flipB64Char(sigOrig.ed25519Sig) };
    fs.writeFileSync(path.join(tmpDir, 'vault.corrupt-ed.pqsig'), JSON.stringify(badEdSig, null, 2) + '\n');
    assert.notEqual(
      runCli([
        'verify', 'vault.pqseal', 'vault.corrupt-ed.pqsig', 'officer.sign.pub.json',
        '--expect-fp', fpOfficer, '--max-age', '24h',
      ], { cwd: tmpDir }).status,
      0
    );

    const badPqSig = { ...sigOrig, mlDsa65Sig: flipB64Char(sigOrig.mlDsa65Sig) };
    fs.writeFileSync(path.join(tmpDir, 'vault.corrupt-pq.pqsig'), JSON.stringify(badPqSig, null, 2) + '\n');
    assert.notEqual(
      runCli([
        'verify', 'vault.pqseal', 'vault.corrupt-pq.pqsig', 'officer.sign.pub.json',
        '--expect-fp', fpOfficer, '--max-age', '24h',
      ], { cwd: tmpDir }).status,
      0
    );

    const tamperedVault = Buffer.from(fs.readFileSync(path.join(tmpDir, 'vault.pqseal')));
    tamperedVault[tamperedVault.length - 1] ^= 0x01;
    fs.writeFileSync(path.join(tmpDir, 'vault.tampered.pqseal'), tamperedVault);
    assert.notEqual(
      runCli([
        'verify', 'vault.tampered.pqseal', 'vault.pqseal.pqsig', 'officer.sign.pub.json',
        '--expect-fp', fpOfficer, '--max-age', '24h',
      ], { cwd: tmpDir }).status,
      0
    );

    console.log('[PASS] CEREMONY 2: Failure cases rejected (1 share, cross-file share, wrong share passphrase, forged Ed25519/ML-DSA-65 sigs & tampered archive)');
  }

  // 7. Rotate to revoke Bob and add Dave -> Bob's old share & key fail; Alice+Dave succeed
  {
    const rRotate = runCli([
      'rotate', 'vault.pqseal',
      '--old-key', 'alice.priv.json', '--old-key', 'carol.priv.json',
      '--new-key', 'alice.pub.json', '--new-key', 'carol.pub.json', '--new-key', 'dave.pub.json',
      'vault.rotated.pqseal',
      '--threshold', '2',
      '--passphrase-file', passAlice, '--passphrase-file', passCarol,
      '--expect-fp', fpAlice, '--expect-fp', fpCarol, '--expect-fp', fpDave,
    ], { cwd: tmpDir });
    assert.equal(rRotate.status, 0, rRotate.stderr);

    // Documented limitation: historical copy (vault.pqseal) still opens with old shares
    const rOldStillOpens = runCli([
      'combine', 'vault.pqseal',
      '-s', 'alice.pqshare', '-s', 'bob.pqshare',
      'old-still.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', sharePassBob,
    ], { cwd: tmpDir });
    assert.equal(rOldStillOpens.status, 0, rOldStillOpens.stderr);
    assert.deepEqual(fs.readFileSync(path.join(tmpDir, 'old-still.txt')), originalPayload);

    // Rotated archive is cryptographically distinct (fresh DEK and nonce)
    assert.notDeepEqual(
      fs.readFileSync(path.join(tmpDir, 'vault.pqseal')),
      fs.readFileSync(path.join(tmpDir, 'vault.rotated.pqseal'))
    );

    // Bob's old share fails against rotated archive
    const rOldShare = runCli([
      'combine', 'vault.rotated.pqseal',
      '-s', 'alice.pqshare', '-s', 'bob.pqshare',
      'fail-revoked.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', sharePassBob,
    ], { cwd: tmpDir });
    assert.notEqual(rOldShare.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'fail-revoked.txt')), false);

    // Bob's private key cannot verify-share on rotated archive
    const rBobVerify = runCli(['verify-share', 'vault.rotated.pqseal', 'bob.priv.json', '--passphrase-file', passBob], { cwd: tmpDir });
    assert.notEqual(rBobVerify.status, 0);

    // Alice + Dave unwrap fresh shares from rotated archive and recover exact secret
    assert.equal(
      runCli([
        'unwrap-share', 'vault.rotated.pqseal', 'alice.priv.json', 'alice.rot.pqshare',
        '--passphrase-file', passAlice,
        '--protect', '--share-passphrase-file', sharePassAlice,
      ], { cwd: tmpDir }).status,
      0
    );
    assert.equal(
      runCli([
        'unwrap-share', 'vault.rotated.pqseal', 'dave.priv.json', 'dave.rot.pqshare',
        '--passphrase-file', passDave,
        '--protect', '--share-passphrase-file', sharePassDave,
      ], { cwd: tmpDir }).status,
      0
    );
    const rRotCombine = runCli([
      'combine', 'vault.rotated.pqseal',
      '-s', 'alice.rot.pqshare', '-s', 'dave.rot.pqshare',
      'secret.rotated.out.txt',
      '--share-passphrase-file', sharePassAlice,
      '--share-passphrase-file', sharePassDave,
    ], { cwd: tmpDir });
    assert.equal(rRotCombine.status, 0, rRotCombine.stderr);
    assert.deepEqual(fs.readFileSync(path.join(tmpDir, 'secret.rotated.out.txt')), originalPayload);

    console.log('[PASS] CEREMONY 3: rotate revokes Bob (old share & key rejected) and authorizes Dave for 2-of-3 recovery');
  }

  console.log('\nAll pq-seal key ceremony & disaster recovery tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
