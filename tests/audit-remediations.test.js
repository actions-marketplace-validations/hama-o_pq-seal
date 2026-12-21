import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  wrapSecret,
  unwrapSecret,
  validateScryptParams,
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyDigestSignature,
  hashFileStream,
  encryptFileStream,
  unwrapShareFromFile,
  verifyShareForFile,
  encryptShareEnvelope,
  decryptShareEnvelope,
} from '../src/crypto.js';

const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-audit-'));

try {
  // PQS-001: Future-dated signatures rejected when ONLY minSignedAt is set
  {
    const signer = generateSigningKeypair('auditor', 'StrongPass2026!');
    const unlocked = unlockSigningKey(signer.privateKey, 'StrongPass2026!');
    const sampleFile = path.join(tmpDir, 'pqs001.bin');
    await fs.writeFile(sampleFile, 'pqs-001 test payload');
    const sig = await signFileStream(sampleFile, unlocked);
    const digest = await hashFileStream(sampleFile);
    const signedMs = Date.parse(sig.signedAt);

    const resFuture = verifyDigestSignature(digest, sig, signer.publicKey, {
      minSignedAt: new Date(signedMs - 3_600_000).toISOString(),
      nowMs: signedMs - 61_000,
    });
    assert.equal(resFuture.valid, false, 'PQS-001: +61s future signature must fail with minSignedAt only');
    assert.match(resFuture.reason, /in the future/i);

    const resTol = verifyDigestSignature(digest, sig, signer.publicKey, {
      minSignedAt: new Date(signedMs - 3_600_000).toISOString(),
      nowMs: signedMs - 59_000,
    });
    assert.equal(resTol.valid, true, 'PQS-001: +59s within skew tolerance must pass');
    console.log('[PASS] PQS-001: Future-dated signatures rejected with --min-signed-at alone');
  }

  // PQS-002: aadContext must be a 32-byte Buffer or Uint8Array
  {
    const kp = generateHybridKeypair('alice', 'StrongPass2026!');
    const unlocked = unlockPrivateKey(kp.privateKey, 'StrongPass2026!');
    const secret = crypto.randomBytes(32);
    const ctxBytes = new Uint8Array(crypto.randomBytes(32));

    const wrapped = wrapSecret(secret, kp.publicKey, { aadContext: ctxBytes });
    const unwrapped = unwrapSecret(wrapped, unlocked, { aadContext: ctxBytes });
    assert.deepEqual(unwrapped, secret, 'PQS-002: 32-byte Uint8Array aadContext must work');

    assert.throws(() => unwrapSecret(wrapped, unlocked), 'PQS-002: missing aadContext must fail decryption');
    assert.throws(() => wrapSecret(secret, kp.publicKey, { aadContext: 'not-a-buffer' }), /Invalid aadContext/);
    assert.throws(() => wrapSecret(secret, kp.publicKey, { aadContext: Buffer.alloc(0) }), /Invalid aadContext length/);
    assert.throws(() => wrapSecret(secret, kp.publicKey, { aadContext: Buffer.alloc(16) }), /Invalid aadContext length/);
    assert.throws(() => unwrapSecret(wrapped, unlocked, { aadContext: [1, 2, 3] }), /Invalid aadContext/);
    console.log('[PASS] PQS-002: Strict 32-byte Buffer/Uint8Array aadContext validation');
  }

  // PQS-003 & PQS-005: Share-at-rest threshold integers & version check
  {
    const fakeShare = {
      version: 'pq-seal-v3',
      type: 'pq-seal-share',
      format: 'pqsl-v3',
      headerSha256: 'a'.repeat(64),
      custodianId: 'ops:eu',
      threshold: { m: 2, n: 3 },
      share: Buffer.concat([Buffer.from([1]), crypto.randomBytes(32)]).toString('base64'),
    };
    const enc = encryptShareEnvelope(fakeShare, 'SharePass2026!');
    const dec = decryptShareEnvelope(enc, 'SharePass2026!');
    assert.equal(dec.custodianId, 'ops:eu');

    const relabeled = { ...enc, custodianId: 'ops', threshold: { m: 'eu:2', n: 3 } };
    assert.throws(() => decryptShareEnvelope(relabeled, 'SharePass2026!'), /invalid or missing threshold/i);

    const wrongVer = { ...enc, version: 'pq-seal-v2' };
    assert.throws(() => decryptShareEnvelope(wrongVer, 'SharePass2026!'), /version/i);
    console.log('[PASS] PQS-003 & PQS-005: Encrypted share threshold & version checks enforced');
  }

  // PQS-006: scrypt RFC 7914 & 256 MiB runtime bounds
  {
    assert.doesNotThrow(() => validateScryptParams({ name: 'scrypt', N: 32768, r: 8, p: 1 }));
    assert.doesNotThrow(() => validateScryptParams({ name: 'scrypt', N: 131072, r: 15, p: 4 }));
    assert.throws(() => validateScryptParams({ name: 'scrypt', N: 65536, r: 1, p: 1 }), /RFC 7914/);
    assert.throws(() => validateScryptParams({ name: 'scrypt', N: 131072, r: 1, p: 1 }), /RFC 7914/);
    assert.throws(() => validateScryptParams({ name: 'scrypt', N: 131072, r: 16, p: 1 }), /memory cap/);
    console.log('[PASS] PQS-006: scrypt validator rejects RFC 7914 & >256 MiB runtime-invalid tuples');
  }

  // PQS-007: Reject non-canonical X25519 recipient public keys (top bit set)
  {
    const kp = generateHybridKeypair('bob', 'StrongPass2026!');
    const xBuf = Buffer.from(kp.publicKey.x25519, 'base64');
    xBuf[xBuf.length - 1] |= 0x80;
    const nonCanonicalPub = { ...kp.publicKey, x25519: xBuf.toString('base64') };
    assert.throws(() => wrapSecret(crypto.randomBytes(32), nonCanonicalPub), /Non-canonical X25519/);
    console.log('[PASS] PQS-007: Non-canonical X25519 recipient public key rejected on wrap');
  }

  // PQS-008: Archive-specific SHA-256 binding on unwrap-share & verify-share
  {
    const alice = generateHybridKeypair('alice', 'StrongPass2026!');
    const bob = generateHybridKeypair('bob', 'StrongPass2026!');
    const alicePriv = unlockPrivateKey(alice.privateKey, 'StrongPass2026!');

    const plainA = path.join(tmpDir, 'a.txt');
    const plainB = path.join(tmpDir, 'b.txt');
    const sealedA = path.join(tmpDir, 'a.pqseal');
    const sealedB = path.join(tmpDir, 'b.pqseal');
    const mixedX = path.join(tmpDir, 'x.pqseal');

    await fs.writeFile(plainA, 'TOP SECRET ARCHIVE A');
    await fs.writeFile(plainB, 'HARMLESS ARCHIVE B');
    await encryptFileStream(plainA, sealedA, [alice.publicKey, bob.publicKey], { threshold: 2 });
    await encryptFileStream(plainB, sealedB, [alice.publicKey, bob.publicKey], { threshold: 2 });

    const rawA = await fs.readFile(sealedA);
    const rawB = await fs.readFile(sealedB);
    const hdrLenA = rawA.readUInt32BE(5);
    const hdrLenB = rawB.readUInt32BE(5);
    await fs.writeFile(mixedX, Buffer.concat([rawA.subarray(0, 9 + hdrLenA), rawB.subarray(9 + hdrLenB)]));

    const hashB = (await hashFileStream(sealedB)).toString('hex');

    await assert.rejects(
      () => verifyShareForFile(mixedX, alicePriv, { expectedSha256: hashB }),
      /Archive SHA-256 mismatch/
    );
    await assert.rejects(
      () => unwrapShareFromFile(mixedX, alicePriv, { expectedSha256: `sha256:${hashB}` }),
      /Archive SHA-256 mismatch/
    );

    const verified = await verifyShareForFile(sealedB, alicePriv, { expectedSha256: hashB });
    assert.equal(verified.valid, true);
    assert.equal(verified.fileSha256, hashB);

    const shareB = await unwrapShareFromFile(sealedB, alicePriv, { expectedSha256: hashB });
    assert.equal(shareB.custodianId, 'alice');
    console.log('[PASS] PQS-008: --expect-sha256 blocks mixed-archive share release');
  }
} finally {
  await fs.rm(tmpDir, { recursive: true, force: true });
}
