import crypto from 'node:crypto';
import fs from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  PROTOCOL_VERSION,
  LEGACY_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  assertBase64ByteLength,
  validateScryptParams,
} from './keys.js';

if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

const SIG_DOMAIN_V2_PREFIX = Buffer.from(`${LEGACY_PROTOCOL_VERSION}:sig:ML-DSA-65+Ed25519:sha256:`);
const SIG_DOMAIN_V3_PREFIX = Buffer.from(`${PROTOCOL_VERSION}:sig:ML-DSA-65+Ed25519:sha256:`);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// Strict byte-length constants (NIST FIPS 204 & RFC 8032 DER)
const ED25519_SPKI_LEN = 44;
const ED25519_PKCS8_LEN = 48;
const ED25519_SIG_LEN = 64;
const ML_DSA_65_PUB_LEN = 1952;
const ML_DSA_65_PRIV_LEN = 4032;
const ML_DSA_65_SIG_LEN = 3309;

function buildSignKeyAtRestAAD(version) {
  return Buffer.from(`${version}:signing-key:scrypt-aes256gcm`, 'utf8');
}

export function generateSigningKeypair(signerId = 'default', passphrase) {
  if (typeof signerId !== 'string' || signerId.trim().length === 0) {
    throw new Error('A non-empty signerId is required.');
  }
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 1) {
    throw new Error('A non-empty passphrase is required to protect the signing private key.');
  }

  const ed = crypto.generateKeyPairSync('ed25519');
  const edPub = ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const edPriv = ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

  const pq = ml_dsa65.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  const rawPrivatePayload = Buffer.from(
    JSON.stringify({ ed25519: edPriv, ml_dsa65: pqPriv }),
    'utf8'
  );

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(buildSignKeyAtRestAAD(PROTOCOL_VERSION));
  const encryptedPriv = Buffer.concat([cipher.update(rawPrivatePayload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  rawPrivatePayload.fill(0);
  kek.fill(0);

  return {
    publicKey: {
      version: PROTOCOL_VERSION,
      type: 'signing-public-key',
      id: signerId,
      ed25519: edPub,
      ml_dsa65: pqPub,
    },
    privateKey: {
      version: PROTOCOL_VERSION,
      type: 'signing-private-key',
      id: signerId,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: encryptedPriv.toString('base64'),
    },
  };
}

export function unlockSigningKey(encryptedSignPriv, passphrase) {
  if (
    !encryptedSignPriv ||
    !SUPPORTED_PROTOCOL_VERSIONS.includes(encryptedSignPriv.version) ||
    encryptedSignPriv.type !== 'signing-private-key'
  ) {
    throw new Error('Invalid or unsupported signing private key file.');
  }
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required to unlock the signing private key.');
  }

  const scryptOpts = validateScryptParams(encryptedSignPriv.kdf);
  const salt = assertBase64ByteLength(encryptedSignPriv.salt, 32, 'signingKey.salt');
  const iv = assertBase64ByteLength(encryptedSignPriv.iv, 12, 'signingKey.iv');
  const authTag = assertBase64ByteLength(encryptedSignPriv.authTag, 16, 'signingKey.authTag');
  if (typeof encryptedSignPriv.ciphertext !== 'string' || encryptedSignPriv.ciphertext.length === 0) {
    throw new Error('Missing signingKey.ciphertext.');
  }
  const ciphertext = Buffer.from(encryptedSignPriv.ciphertext, 'base64');

  const kek = crypto.scryptSync(passphrase, salt, 32, scryptOpts);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(buildSignKeyAtRestAAD(encryptedSignPriv.version));
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString('utf8'));
    plaintext.fill(0);

    assertBase64ByteLength(parsed.ed25519, ED25519_PKCS8_LEN, 'decrypted.ed25519');
    assertBase64ByteLength(parsed.ml_dsa65, ML_DSA_65_PRIV_LEN, 'decrypted.ml_dsa65');

    return {
      version: encryptedSignPriv.version,
      id: encryptedSignPriv.id || 'default',
      ed25519: parsed.ed25519,
      ml_dsa65: parsed.ml_dsa65,
    };
  } catch (err) {
    if (err.message.startsWith('Invalid byte length')) throw err;
    throw new Error('Failed to unlock signing private key: invalid passphrase or corrupted key file.');
  } finally {
    kek.fill(0);
  }
}

export function hashFileStream(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest()));
  });
}

function buildSigningMessage(version, fileDigest, signerId, signedAt) {
  if (version === PROTOCOL_VERSION) {
    return Buffer.concat([
      SIG_DOMAIN_V3_PREFIX,
      fileDigest,
      Buffer.from(`:${signerId}:${signedAt}`, 'utf8'),
    ]);
  }
  return Buffer.concat([
    SIG_DOMAIN_V2_PREFIX,
    fileDigest,
    Buffer.from(`:${signerId}`, 'utf8'),
  ]);
}

export async function signFileStream(filePath, unlockedSignPriv) {
  const edPrivBytes = assertBase64ByteLength(unlockedSignPriv.ed25519, ED25519_PKCS8_LEN, 'ed25519');
  const pqPrivBytes = assertBase64ByteLength(unlockedSignPriv.ml_dsa65, ML_DSA_65_PRIV_LEN, 'ml_dsa65');

  const fileDigest = await hashFileStream(filePath);
  const signerId = unlockedSignPriv.id || 'default';
  const signedAt = new Date().toISOString();
  const message = buildSigningMessage(PROTOCOL_VERSION, fileDigest, signerId, signedAt);

  const edPrivKey = crypto.createPrivateKey({ key: edPrivBytes, format: 'der', type: 'pkcs8' });
  const edSig = crypto.sign(null, message, edPrivKey);
  const pqSig = ml_dsa65.sign(new Uint8Array(message), new Uint8Array(pqPrivBytes));

  return {
    version: PROTOCOL_VERSION,
    type: 'pq-seal-signature',
    suite: 'ML-DSA-65+Ed25519',
    signerId,
    digestAlg: 'sha256',
    fileSha256: fileDigest.toString('hex'),
    ed25519Sig: edSig.toString('base64'),
    mlDsa65Sig: Buffer.from(pqSig).toString('base64'),
    signedAt,
  };
}
export function parseDurationMs(input) {
  if (typeof input === 'number' && Number.isFinite(input) && input > 0) return input * 1000;
  if (typeof input !== 'string') throw new Error('Invalid --max-age duration.');
  const m = /^(\d+(?:\.\d+)?)\s*(s|m|h|d)?$/i.exec(input.trim());
  if (!m) throw new Error(`Invalid duration "${input}". Use e.g. 30s, 15m, 24h, or 7d.`);
  const mult = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[(m[2] || 's').toLowerCase()];
  const ms = Number(m[1]) * mult;
  if (!Number.isFinite(ms) || ms <= 0) throw new Error(`Invalid duration "${input}".`);
  return ms;
}
export function verifyDigestSignature(actualDigest, sigEnvelope, signerPubKey, options = {}) {
  if (!Buffer.isBuffer(actualDigest) || actualDigest.length !== 32) {
    throw new Error('actualDigest must be a 32-byte SHA-256 Buffer.');
  }
  if (
    !sigEnvelope ||
    !SUPPORTED_PROTOCOL_VERSIONS.includes(sigEnvelope.version) ||
    sigEnvelope.type !== 'pq-seal-signature'
  ) {
    throw new Error('Invalid or unsupported signature envelope.');
  }
  if (!signerPubKey || signerPubKey.type !== 'signing-public-key') {
    throw new Error('Provided public key is not a pq-seal signing public key.');
  }

  const edPubBytes = assertBase64ByteLength(signerPubKey.ed25519, ED25519_SPKI_LEN, 'signerPubKey.ed25519');
  const pqPubBytes = assertBase64ByteLength(signerPubKey.ml_dsa65, ML_DSA_65_PUB_LEN, 'signerPubKey.ml_dsa65');

  if (typeof signerPubKey.id !== 'string' || signerPubKey.id.length === 0) {
    return { valid: false, reason: 'Signing public key is missing a valid "id" field.' };
  }
  if (typeof sigEnvelope.signerId !== 'string' || sigEnvelope.signerId.length === 0) {
    return { valid: false, reason: 'Signature envelope is missing a valid "signerId" field.' };
  }
  if (signerPubKey.id !== sigEnvelope.signerId) {
    return { valid: false, reason: `Signer ID mismatch: expected "${signerPubKey.id}", got "${sigEnvelope.signerId}".` };
  }
  if (sigEnvelope.version === PROTOCOL_VERSION && (typeof sigEnvelope.signedAt !== 'string' || sigEnvelope.signedAt.length === 0)) {
    return { valid: false, reason: 'Signature envelope is missing a valid "signedAt" timestamp.' };
  }

  if (typeof sigEnvelope.fileSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(sigEnvelope.fileSha256)) {
    return { valid: false, reason: 'Invalid fileSha256 format in signature envelope.' };
  }
  const expectedDigest = Buffer.from(sigEnvelope.fileSha256, 'hex');

  if (!crypto.timingSafeEqual(actualDigest, expectedDigest)) {
    return { valid: false, reason: 'File SHA-256 digest mismatch (file was modified).' };
  }

  const signerId = sigEnvelope.signerId;
  const message = buildSigningMessage(sigEnvelope.version, actualDigest, signerId, sigEnvelope.signedAt);

  let edValid = false;
  try {
    const edSigBytes = assertBase64ByteLength(sigEnvelope.ed25519Sig, ED25519_SIG_LEN, 'ed25519Sig');
    const edPubKey = crypto.createPublicKey({ key: edPubBytes, format: 'der', type: 'spki' });
    edValid = crypto.verify(null, message, edPubKey, edSigBytes);
  } catch {
    edValid = false;
  }
  if (!edValid) {
    return { valid: false, reason: 'Classical Ed25519 signature verification failed.' };
  }

  let pqValid = false;
  try {
    const pqSigBytes = assertBase64ByteLength(sigEnvelope.mlDsa65Sig, ML_DSA_65_SIG_LEN, 'mlDsa65Sig');
    pqValid = ml_dsa65.verify(new Uint8Array(pqSigBytes), new Uint8Array(message), new Uint8Array(pqPubBytes));
  } catch {
    pqValid = false;
  }
  if (!pqValid) {
    return { valid: false, reason: 'Post-Quantum ML-DSA-65 signature verification failed.' };
  }
  if (options.maxAgeMs !== undefined || options.minSignedAt !== undefined) {
  if (sigEnvelope.version !== PROTOCOL_VERSION) {
    return { valid: false, reason: 'Timestamp checks require pq-seal-v3 signatures (signedAt is not signed in v2).' };
  }
  const signedMs = Date.parse(sigEnvelope.signedAt);
  if (!Number.isFinite(signedMs)) {
    return { valid: false, reason: `Invalid signedAt timestamp "${sigEnvelope.signedAt}".` };
  }
  const nowMs = options.nowMs !== undefined ? options.nowMs : Date.now();
  const ageMs = nowMs - signedMs;
  if (ageMs < -60_000) {
    return { valid: false, reason: `Signature timestamp "${sigEnvelope.signedAt}" is in the future.` };
  }
  if (options.maxAgeMs !== undefined) {
    if (ageMs > options.maxAgeMs) {
      return { valid: false, reason: `Signature expired (signed at ${sigEnvelope.signedAt}, exceeds --max-age).` };
    }
  }
  if (options.minSignedAt !== undefined) {
    const minMs = typeof options.minSignedAt === 'number' ? options.minSignedAt : Date.parse(options.minSignedAt);
    if (!Number.isFinite(minMs)) {
      throw new Error(`Invalid --min-signed-at timestamp "${options.minSignedAt}".`);
    }
    if (signedMs < minMs) {
      return { valid: false, reason: `Signature timestamp (${sigEnvelope.signedAt}) is older than --min-signed-at.` };
    }
  }
}
  return { valid: true, signerId, fileSha256: sigEnvelope.fileSha256 };
}

export async function verifyFileStream(filePath, sigEnvelope, signerPubKey, options = {}) {
  if (
    !sigEnvelope ||
    !SUPPORTED_PROTOCOL_VERSIONS.includes(sigEnvelope.version) ||
    sigEnvelope.type !== 'pq-seal-signature'
  ) {
    throw new Error('Invalid or unsupported signature envelope.');
  }
  if (!signerPubKey || signerPubKey.type !== 'signing-public-key') {
    throw new Error('Provided public key is not a pq-seal signing public key.');
  }
  const actualDigest = await hashFileStream(filePath);
  return verifyDigestSignature(actualDigest, sigEnvelope, signerPubKey, options);
}