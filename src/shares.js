import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  PROTOCOL_VERSION,
  LEGACY_PROTOCOL_VERSION,
  unwrapSecret,
  assertBase64ByteLength,
  validateScryptParams,
  normalizeFingerprintHex,
  matchesFingerprint,
} from './keys.js';
import { combineShares } from './shamir.js';
import {
  MAGIC,
  FORMAT_VERSION,
  LEGACY_FORMAT_VERSION,
  MAX_HEADER_SIZE,
  buildStreamWrapContext,
  decryptFileStream,
} from './stream.js';
import {
  MAX_ENV_FILE_SIZE,
  buildEnvWrapContext,
  detectEnvHeaderLine,
  unsealEnvFile,
} from './env.js';

const AUTH_TAG_LEN = 16;
const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const MIN_SHARE_PASSPHRASE_LENGTH = 8;

function buildShareAtRestAAD(meta) {
  return Buffer.from(
    `${PROTOCOL_VERSION}:share:scrypt-aes256gcm:${meta.format}:${meta.headerSha256}:${meta.custodianId}:${meta.threshold.m}:${meta.threshold.n}`,
    'utf8'
  );
}

function validateShareEnvelopeMeta(meta, { requireProtocolVersion = false } = {}) {
  if (requireProtocolVersion && meta.version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported or missing share envelope version: "${meta.version}".`);
  }
  if (typeof meta.format !== 'string' || meta.format.length === 0) {
    throw new Error('Share envelope is missing a valid format.');
  }
  if (typeof meta.headerSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(meta.headerSha256)) {
    throw new Error('Share envelope is missing a valid headerSha256.');
  }
  if (typeof meta.custodianId !== 'string' || meta.custodianId.length === 0) {
    throw new Error('Share envelope is missing a valid custodianId.');
  }
  const m = meta.threshold?.m;
  const n = meta.threshold?.n;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || n < 1 || m > n || n > 255) {
    throw new Error('Share envelope has an invalid or missing threshold.');
  }
}

function assertExpectedArchiveSha256(actualHex, expectedSha256, inputPath) {
  let expectedHex;
  try {
    expectedHex = normalizeFingerprintHex(expectedSha256);
  } catch {
    throw new Error(
      `Invalid --expect-sha256 value "${expectedSha256}": expected a 64-character SHA-256 hex digest (optionally prefixed with "sha256:").`
    );
  }
  if (!matchesFingerprint(actualHex, expectedHex)) {
    throw new Error(
      `Archive SHA-256 mismatch for "${inputPath}": got sha256:${actualHex}, expected sha256:${expectedHex}. Refusing to release share.`
    );
  }
}

async function hashFileHandle(handle) {
  const hash = crypto.createHash('sha256');
  const buf = Buffer.allocUnsafe(65536);
  let pos = 0;
  while (true) {
    const { bytesRead } = await handle.read(buf, 0, buf.length, pos);
    if (bytesRead === 0) break;
    hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
    pos += bytesRead;
  }
  return hash.digest('hex');
}

export function encryptShareEnvelope(shareEnvelope, passphrase) {
  if (!shareEnvelope || shareEnvelope.type !== 'pq-seal-share') {
    throw new Error('Expected an unencrypted pq-seal-share envelope.');
  }
  validateShareEnvelopeMeta(shareEnvelope);
  if (typeof passphrase !== 'string' || passphrase.length < MIN_SHARE_PASSPHRASE_LENGTH) {
    throw new Error(`Share passphrase must be at least ${MIN_SHARE_PASSPHRASE_LENGTH} characters long.`);
  }
  const expectedLen = shareEnvelope.threshold.n === 1 ? 32 : 33;
  const rawShare = assertBase64ByteLength(shareEnvelope.share, expectedLen, 'shareEnvelope.share');
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
    cipher.setAAD(buildShareAtRestAAD(shareEnvelope));
    const ciphertext = Buffer.concat([cipher.update(rawShare), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      version: PROTOCOL_VERSION,
      type: 'pq-seal-share-encrypted',
      format: shareEnvelope.format,
      headerSha256: shareEnvelope.headerSha256,
      custodianId: shareEnvelope.custodianId,
      threshold: shareEnvelope.threshold,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    rawShare.fill(0);
    kek.fill(0);
  }
}

export function decryptShareEnvelope(encShareEnvelope, passphrase) {
  if (!encShareEnvelope || encShareEnvelope.type !== 'pq-seal-share-encrypted') {
    throw new Error('Expected an encrypted pq-seal-share-encrypted envelope.');
  }
  validateShareEnvelopeMeta(encShareEnvelope, { requireProtocolVersion: true });
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error(`Passphrase is required to unlock share for "${encShareEnvelope.custodianId || 'unknown'}".`);
  }
  const scryptOpts = validateScryptParams(encShareEnvelope.kdf);
  const salt = assertBase64ByteLength(encShareEnvelope.salt, 32, 'share.salt');
  const iv = assertBase64ByteLength(encShareEnvelope.iv, 12, 'share.iv');
  const authTag = assertBase64ByteLength(encShareEnvelope.authTag, 16, 'share.authTag');
  if (typeof encShareEnvelope.ciphertext !== 'string' || encShareEnvelope.ciphertext.length === 0) {
    throw new Error('Missing share.ciphertext.');
  }
  const ciphertext = Buffer.from(encShareEnvelope.ciphertext, 'base64');
  const kek = crypto.scryptSync(passphrase, salt, 32, scryptOpts);

  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(buildShareAtRestAAD(encShareEnvelope));
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const expectedLen = encShareEnvelope.threshold.n === 1 ? 32 : 33;
    if (plaintext.length !== expectedLen) {
      throw new Error(`Invalid decrypted share length (${plaintext.length}, expected ${expectedLen}).`);
    }
    return {
      version: encShareEnvelope.version,
      type: 'pq-seal-share',
      format: encShareEnvelope.format,
      headerSha256: encShareEnvelope.headerSha256,
      custodianId: encShareEnvelope.custodianId,
      threshold: encShareEnvelope.threshold,
      share: plaintext.toString('base64'),
    };
  } catch (err) {
    if (err.message.startsWith('Invalid decrypted share length')) throw err;
    throw new Error(`Failed to unlock share for "${encShareEnvelope.custodianId || 'unknown'}": invalid passphrase or tampered share.`);
  } finally {
    if (plaintext) plaintext.fill(0);
    kek.fill(0);
  }
}

async function readExact(handle, length, position) {
  const buf = Buffer.allocUnsafe(length);
  let totalRead = 0;
  while (totalRead < length) {
    const { bytesRead } = await handle.read(buf, totalRead, length - totalRead, position + totalRead);
    if (bytesRead === 0) break;
    totalRead += bytesRead;
  }
  return totalRead === length ? buf : buf.subarray(0, totalRead);
}

async function parseSealedFileMeta(filePath, { computeFileSha256 = false } = {}) {
  const handle = await fs.open(filePath, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`Input path "${filePath}" is not a regular file.`);
    const prefix = await readExact(handle, 9, 0);

    if (prefix.length === 9 && prefix.subarray(0, 4).equals(MAGIC)) {
      const binVersion = prefix.readUInt8(4);
      const protocolVersion =
        binVersion === FORMAT_VERSION ? PROTOCOL_VERSION
          : binVersion === LEGACY_FORMAT_VERSION ? LEGACY_PROTOCOL_VERSION : null;
      if (!protocolVersion) throw new Error(`Unsupported .pqseal binary version: ${binVersion}`);

      const headerLen = prefix.readUInt32BE(5);
      if (headerLen === 0 || headerLen > MAX_HEADER_SIZE || 9 + headerLen + AUTH_TAG_LEN > stat.size) {
        throw new Error('Invalid or truncated .pqseal header.');
      }
      const headerBytes = await readExact(handle, headerLen, 9);
      const headerHash = crypto.createHash('sha256').update(Buffer.concat([prefix, headerBytes])).digest();
      const headerObj = JSON.parse(headerBytes.toString('utf8'));
      if (!Array.isArray(headerObj?.recipients) || headerObj.recipients.length === 0) {
        throw new Error('Malformed .pqseal header: recipients list is missing.');
      }
      const m = headerObj.threshold?.m ?? 1;
      const n = headerObj.threshold?.n ?? 1;
      const unwrapOpts = protocolVersion === PROTOCOL_VERSION
        ? {
            protocolVersion,
            aadContext: buildStreamWrapContext(
              headerObj.version,
              headerObj.suite || SUITE_NAME,
              headerObj.chunkSize,
              m,
              n,
              headerObj.noncePrefix
            ),
          }
        : { protocolVersion };

      const fileSha256 = computeFileSha256 ? await hashFileHandle(handle) : undefined;
      return {
        kind: 'binary',
        format: binVersion === FORMAT_VERSION ? 'pqsl-v3' : 'pqsl-v2',
        headerSha256: headerHash.toString('hex'),
        fileSha256,
        headerObj,
        m,
        n,
        unwrapOpts,
      };
    }

    if (stat.size > MAX_ENV_FILE_SIZE) {
      throw new Error(`Input file "${filePath}" is not a valid .pqseal file (and exceeds .env size limit).`);
    }
    const rawEnvBuf = await readExact(handle, stat.size, 0);
    const fileSha256 = computeFileSha256
      ? crypto.createHash('sha256').update(rawEnvBuf).digest('hex')
      : undefined;
    const content = rawEnvBuf.toString('utf8');
    const lines = content.split(/\r?\n/);
    const detected = detectEnvHeaderLine(lines);
    if (!detected) throw new Error('Input file is neither a valid .pqseal nor a .env.pqseal file.');

    const headerB64 = lines[detected.index].slice(detected.prefix.length).trim();
    const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();
    const headerObj = JSON.parse(Buffer.from(headerB64, 'base64').toString('utf8'));
    if (!Array.isArray(headerObj?.recipients) || headerObj.recipients.length === 0) {
      throw new Error('Malformed .env.pqseal header: recipients list is missing.');
    }
    const m = headerObj.threshold?.m ?? 1;
    const n = headerObj.threshold?.n ?? 1;
    const unwrapOpts = detected.protocolVersion === PROTOCOL_VERSION
      ? {
          protocolVersion: PROTOCOL_VERSION,
          aadContext: buildEnvWrapContext(
            headerObj.version,
            headerObj.format,
            headerObj.suite || SUITE_NAME,
            m,
            n,
            headerObj.keyCount
          ),
        }
      : { protocolVersion: LEGACY_PROTOCOL_VERSION };

    return {
      kind: 'env',
      format: detected.format,
      headerSha256: headerHash.toString('hex'),
      fileSha256,
      headerObj,
      m,
      n,
      unwrapOpts,
    };
  } finally {
    await handle.close();
  }
}

export async function unwrapShareFromFile(inputPath, unlockedKey, options = {}) {
  if (!unlockedKey || !unlockedKey.id) throw new Error('Unlocked private key is required.');
  const meta = await parseSealedFileMeta(inputPath, { computeFileSha256: options.expectedSha256 !== undefined });
  if (options.expectedSha256 !== undefined) {
    assertExpectedArchiveSha256(meta.fileSha256, options.expectedSha256, inputPath);
  }
  const rec = meta.headerObj.recipients.find((r) => r.id === unlockedKey.id);
  if (!rec) {
    throw new Error(`Custodian "${unlockedKey.id}" is not an authorized recipient of "${inputPath}".`);
  }

  const secret = unwrapSecret(rec, unlockedKey, meta.unwrapOpts);
  const expectedLen = meta.n === 1 ? 32 : 33;
  if (secret.length !== expectedLen) {
    secret.fill(0);
    throw new Error(`Invalid unwrapped share length (${secret.length} bytes, expected ${expectedLen}).`);
  }

  const shareB64 = secret.toString('base64');
  secret.fill(0);

  const envelope = {
    version: PROTOCOL_VERSION,
    type: 'pq-seal-share',
    format: meta.format,
    headerSha256: meta.headerSha256,
    custodianId: unlockedKey.id,
    threshold: { m: meta.m, n: meta.n },
    share: shareB64,
  };
  return options.sharePassphrase !== undefined
    ? encryptShareEnvelope(envelope, options.sharePassphrase)
    : envelope;
}

/**
 * Verifies that the custodian's private key can AEAD-unwrap their recipient entry
 * and that the resulting share has the expected byte length (does not prove VSS consistency).
 */
export async function verifyShareForFile(inputPath, unlockedKey, options = {}) {
  if (!unlockedKey || !unlockedKey.id) throw new Error('Unlocked private key is required.');
  const meta = await parseSealedFileMeta(inputPath, { computeFileSha256: true });
  if (options.expectedSha256 !== undefined) {
    assertExpectedArchiveSha256(meta.fileSha256, options.expectedSha256, inputPath);
  }
  const rec = meta.headerObj.recipients.find((r) => r.id === unlockedKey.id);
  if (!rec) {
    throw new Error(`Custodian "${unlockedKey.id}" is not an authorized recipient of "${inputPath}".`);
  }
  const secret = unwrapSecret(rec, unlockedKey, meta.unwrapOpts);
  const expectedLen = meta.n === 1 ? 32 : 33;
  try {
    if (secret.length !== expectedLen) {
      throw new Error(`Invalid unwrapped share length (${secret.length} bytes, expected ${expectedLen}).`);
    }
  } finally {
    secret.fill(0);
  }
  return {
    valid: true,
    custodianId: unlockedKey.id,
    format: meta.format,
    headerSha256: meta.headerSha256,
    fileSha256: meta.fileSha256,
    threshold: { m: meta.m, n: meta.n },
  };
}

export async function combineSharesAndDecryptFile(inputPath, shareEnvelopes, outputPath, options = {}) {
  if (path.resolve(inputPath) === path.resolve(outputPath)) {
    throw new Error('Input and output paths must be different.');
  }
  if (!Array.isArray(shareEnvelopes) || shareEnvelopes.length === 0) {
    throw new Error('At least one share envelope is required.');
  }

  const meta = await parseSealedFileMeta(inputPath);
  if (shareEnvelopes.length < meta.m) {
    throw new Error(`Threshold requires at least ${meta.m} of ${meta.n} shares, got ${shareEnvelopes.length}.`);
  }

  const expectedLen = meta.n === 1 ? 32 : 33;
  const usedIds = new Set();
  const usedX = new Set();
  const rawShares = [];
  let dek;

  try {
        // Uses the first M validated shares
    const passList = Array.isArray(options.sharePassphrases)
      ? options.sharePassphrases
      : typeof options.sharePassphrases === 'string'
        ? [options.sharePassphrases]
        : [];
    let encIdx = 0;

    for (const rawEnv of shareEnvelopes.slice(0, meta.m)) {
      let env = rawEnv;
      if (env && env.type === 'pq-seal-share-encrypted') {
        const pass = passList.length === 1 ? passList[0] : passList[encIdx];
        encIdx++;
        if (!pass) {
          throw new Error(
            `Share from "${env.custodianId || 'unknown'}" is passphrase-protected. Provide sharePassphrases.`
          );
        }
        env = decryptShareEnvelope(env, pass);
      }

      if (!env || env.type !== 'pq-seal-share') {
        throw new Error('Invalid share file: expected type "pq-seal-share".');
      }
      if (env.headerSha256 !== meta.headerSha256 || env.format !== meta.format) {
        throw new Error(
          `Share from "${env.custodianId || 'unknown'}" does not match target file header (possible cross-file mix/replay).`
        );
      }
      if (!env.custodianId || usedIds.has(env.custodianId)) {
        throw new Error(`Duplicate or missing custodianId "${env.custodianId}" in provided shares.`);
      }
      usedIds.add(env.custodianId);

      const raw = assertBase64ByteLength(env.share, expectedLen, `share(${env.custodianId})`);
      if (meta.n > 1) {
        const x = raw[0];
        if (x === 0 || usedX.has(x)) {
          raw.fill(0);
          throw new Error(`Duplicate or invalid Shamir share coordinate (x=${x}) from "${env.custodianId}".`);
        }
        usedX.add(x);
      }
      rawShares.push(raw);
    }

    dek = meta.n === 1 ? Buffer.from(rawShares[0]) : combineShares(rawShares);
    rawShares.forEach((s) => s.fill(0));

    if (meta.kind === 'binary') {
      const res = await decryptFileStream(inputPath, outputPath, [], { precomputedDek: dek });
      return { format: meta.format, ...res };
    }
    const res = await unsealEnvFile(inputPath, outputPath, [], { precomputedDek: dek });
    return { format: meta.format, ...res };
  } finally {
    rawShares.forEach((s) => s.fill(0));
    if (dek) dek.fill(0);
  }
}