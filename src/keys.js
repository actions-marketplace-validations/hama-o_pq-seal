import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

export const PROTOCOL_VERSION = 'pq-seal-v3';
export const LEGACY_PROTOCOL_VERSION = 'pq-seal-v2';
export const SUPPORTED_PROTOCOL_VERSIONS = [LEGACY_PROTOCOL_VERSION, PROTOCOL_VERSION];

const WRAP_INFO_V2_PREFIX = Buffer.from(`${LEGACY_PROTOCOL_VERSION}:wrap:ML-KEM-768+X25519`);
const WRAP_INFO_V3_PREFIX = Buffer.from(`${PROTOCOL_VERSION}:wrap:XWing-HKDF-SHA256:ML-KEM-768+X25519:`);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// Strict byte-length constants (NIST FIPS 203 & RFC 7748 DER)
const X25519_SPKI_LEN = 44;
const X25519_PKCS8_LEN = 48;
const ML_KEM_768_DK_PKE_LEN = 1152;
const ML_KEM_768_PUB_LEN = 1184;
const ML_KEM_768_PRIV_LEN = 2400;
const ML_KEM_768_CT_LEN = 1088;
const SALT_LEN = 32;
const IV_LEN = 12;
const TAG_LEN = 16;
const ED25519_SPKI_LEN = 44;
const ML_DSA_65_PUB_LEN = 1952;
const FP_KEM_DOMAIN = Buffer.from('pq-seal:fp:kem:ML-KEM-768+X25519:', 'utf8');
const FP_SIG_DOMAIN = Buffer.from('pq-seal:fp:sig:ML-DSA-65+Ed25519:', 'utf8');
function buildKeyAtRestAAD(version) {
  return Buffer.from(`${version}:private-key:scrypt-aes256gcm`, 'utf8');
}

function buildV3WrapInfo(ephXBytes, recXBytes, pqCtBytes, pqPubBytes, recipientId) {
  const transcriptHash = crypto
    .createHash('sha256')
    .update(ephXBytes)
    .update(recXBytes)
    .update(pqCtBytes)
    .update(pqPubBytes)
    .digest();
  return Buffer.concat([WRAP_INFO_V3_PREFIX, transcriptHash, Buffer.from(recipientId, 'utf8')]);
}

function deriveMlKem768PublicKey(pqPrivBytes) {
  // NIST FIPS 203 Algorithm 16: dk = dk_PKE (1152 B) || ek (1184 B) || H(ek) (32 B) || z (32 B)
  return pqPrivBytes.subarray(ML_KEM_768_DK_PKE_LEN, ML_KEM_768_DK_PKE_LEN + ML_KEM_768_PUB_LEN);
}

export function assertBase64ByteLength(b64Value, expectedLen, fieldName) {
  if (typeof b64Value !== 'string' || b64Value.length === 0) {
    throw new Error(`Invalid or missing base64 field "${fieldName}".`);
  }
  const buf = Buffer.from(b64Value, 'base64');
  if (buf.length !== expectedLen) {
    throw new Error(`Invalid byte length for "${fieldName}": expected ${expectedLen} bytes, got ${buf.length}.`);
  }
  return buf;
}

export function validateScryptParams(kdf) {
  if (!kdf || typeof kdf !== 'object' || kdf.name !== 'scrypt') {
    throw new Error('Unsupported or missing KDF configuration (expected scrypt).');
  }
  const { N, r, p } = kdf;
  if (!Number.isInteger(N) || N < 16384 || N > 131072 || (N & (N - 1)) !== 0) {
    throw new Error(`Unsafe or out-of-bounds scrypt N parameter: ${N} (allowed power of 2 in [16384..131072]).`);
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error(`Out-of-bounds scrypt r parameter: ${r} (allowed [1..16]).`);
  }
  if (!Number.isInteger(p) || p < 1 || p > 4) {
    throw new Error(`Out-of-bounds scrypt p parameter: ${p} (allowed [1..4]).`);
  }
  if (Math.log2(N) >= 16 * r) {
    throw new Error(`Invalid scrypt parameters (N=${N}, r=${r}): violates RFC 7914 requirement N < 2^(16*r).`);
  }
  const MAX_SCRYPT_MEM = 256 * 1024 * 1024;
  const requiredMem = 128 * r * (N + p + 2);
  if (requiredMem > MAX_SCRYPT_MEM) {
    throw new Error(
      `scrypt parameters (N=${N}, r=${r}, p=${p}) exceed maximum memory cap (${MAX_SCRYPT_MEM} bytes).`
    );
  }
  const maxmem = Math.min(MAX_SCRYPT_MEM, 256 * N * r);
  return { N, r, p, maxmem };
}

export function validateHybridPublicKey(pubKey) {
  if (!pubKey || typeof pubKey !== 'object') {
    throw new Error('Invalid hybrid public key object.');
  }
  if (pubKey.version && !SUPPORTED_PROTOCOL_VERSIONS.includes(pubKey.version)) {
    throw new Error(`Unsupported public key version: ${pubKey.version}`);
  }
  assertBase64ByteLength(pubKey.x25519, X25519_SPKI_LEN, 'publicKey.x25519');
  assertBase64ByteLength(pubKey.ml_kem768, ML_KEM_768_PUB_LEN, 'publicKey.ml_kem768');
}

export function generateHybridKeypair(recipientId = 'default', passphrase) {
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 1) {
    throw new Error('A non-empty passphrase is required to protect the private key.');
  }

  const x25519 = crypto.generateKeyPairSync('x25519');
  const x25519Pub = x25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const x25519Priv = x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

  const pq = ml_kem768.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  const salt = crypto.randomBytes(SALT_LEN);
  const iv = crypto.randomBytes(IV_LEN);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  const rawPrivatePayload = Buffer.from(
    JSON.stringify({ x25519: x25519Priv, ml_kem768: pqPriv }),
    'utf8'
  );

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(buildKeyAtRestAAD(PROTOCOL_VERSION));
  const encryptedPriv = Buffer.concat([cipher.update(rawPrivatePayload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  rawPrivatePayload.fill(0);
  kek.fill(0);

  return {
    publicKey: {
      version: PROTOCOL_VERSION,
      id: recipientId,
      x25519: x25519Pub,
      ml_kem768: pqPub,
    },
    privateKey: {
      version: PROTOCOL_VERSION,
      id: recipientId,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: encryptedPriv.toString('base64'),
    },
  };
}

export function unlockPrivateKey(encryptedPrivateKey, passphrase) {
  if (!encryptedPrivateKey || !SUPPORTED_PROTOCOL_VERSIONS.includes(encryptedPrivateKey.version)) {
    throw new Error(`Unsupported private key version: ${encryptedPrivateKey?.version}`);
  }
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required to unlock the private key.');
  }

  const scryptOpts = validateScryptParams(encryptedPrivateKey.kdf);
  const salt = assertBase64ByteLength(encryptedPrivateKey.salt, SALT_LEN, 'privateKey.salt');
  const iv = assertBase64ByteLength(encryptedPrivateKey.iv, IV_LEN, 'privateKey.iv');
  const authTag = assertBase64ByteLength(encryptedPrivateKey.authTag, TAG_LEN, 'privateKey.authTag');
  if (typeof encryptedPrivateKey.ciphertext !== 'string' || encryptedPrivateKey.ciphertext.length === 0) {
    throw new Error('Missing privateKey.ciphertext.');
  }
  const ciphertext = Buffer.from(encryptedPrivateKey.ciphertext, 'base64');

  const kek = crypto.scryptSync(passphrase, salt, 32, scryptOpts);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(buildKeyAtRestAAD(encryptedPrivateKey.version));
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString('utf8'));
    plaintext.fill(0);

    assertBase64ByteLength(parsed.x25519, X25519_PKCS8_LEN, 'decrypted.x25519');
    assertBase64ByteLength(parsed.ml_kem768, ML_KEM_768_PRIV_LEN, 'decrypted.ml_kem768');

    return {
      version: encryptedPrivateKey.version,
      id: encryptedPrivateKey.id || 'default',
      x25519: parsed.x25519,
      ml_kem768: parsed.ml_kem768,
    };
  } catch (err) {
    if (err.message.startsWith('Invalid byte length')) throw err;
    throw new Error('Failed to unlock private key: invalid passphrase or corrupted key file.');
  } finally {
    kek.fill(0);
  }
}

function normalizeAadContext(aadContext) {
  if (aadContext === undefined) return null;
  if (Buffer.isBuffer(aadContext)) {
    if (aadContext.length !== 32) {
      throw new Error(`Invalid aadContext length: expected 32 bytes, got ${aadContext.length}.`);
    }
    return aadContext;
  }
  if (aadContext instanceof Uint8Array) {
    if (aadContext.byteLength !== 32) {
      throw new Error(`Invalid aadContext length: expected 32 bytes, got ${aadContext.byteLength}.`);
    }
    return Buffer.from(aadContext.buffer, aadContext.byteOffset, aadContext.byteLength);
  }
  throw new Error('Invalid aadContext: expected a 32-byte Buffer or Uint8Array.');
}

function assertCanonicalX25519Spki(spkiBytes, fieldName = 'x25519') {
  if ((spkiBytes[X25519_SPKI_LEN - 1] & 0x80) !== 0) {
    throw new Error(`Non-canonical X25519 public key in "${fieldName}": top bit (bit 255) must be 0.`);
  }
  if (spkiBytes[43] === 0x7f && spkiBytes[12] >= 0xed) {
    let allFf = true;
    for (let i = 13; i <= 42; i++) {
      if (spkiBytes[i] !== 0xff) {
        allFf = false;
        break;
      }
    }
    if (allFf) {
      throw new Error(`Non-canonical X25519 public key in "${fieldName}": u-coordinate >= 2^255 - 19.`);
    }
  }
}

export function wrapSecret(secretBuffer, recipientPublicKey, options = {}) {
  validateHybridPublicKey(recipientPublicKey);
  const recipientId = recipientPublicKey.id || 'default';
  const version = options.protocolVersion || PROTOCOL_VERSION;
  if (!SUPPORTED_PROTOCOL_VERSIONS.includes(version)) {
    throw new Error(`Unsupported wrap protocol version: ${version}`);
  }
  const aadContextBuf = version === PROTOCOL_VERSION ? normalizeAadContext(options.aadContext) : null;

  const ephemeralX25519 = crypto.generateKeyPairSync('x25519');
  const ephXBytes = ephemeralX25519.publicKey.export({ type: 'spki', format: 'der' });
  const recXBytes = assertBase64ByteLength(recipientPublicKey.x25519, X25519_SPKI_LEN, 'x25519');
  assertCanonicalX25519Spki(recXBytes, 'publicKey.x25519');
  const recipientX25519Pub = crypto.createPublicKey({
    key: recXBytes,
    format: 'der',
    type: 'spki',
  });
  if (!recipientX25519Pub.export({ type: 'spki', format: 'der' }).equals(recXBytes)) {
    throw new Error('Non-canonical X25519 SPKI encoding in "publicKey.x25519".');
  }

  let classicalSecret;
  let pqSecret;
  let ikm;
  let wrappingKey;
  try {
    classicalSecret = crypto.diffieHellman({
      privateKey: ephemeralX25519.privateKey,
      publicKey: recipientX25519Pub,
    });

    const pqPubBuf = assertBase64ByteLength(recipientPublicKey.ml_kem768, ML_KEM_768_PUB_LEN, 'ml_kem768');
    const encap = ml_kem768.encapsulate(new Uint8Array(pqPubBuf));
    pqSecret = encap.sharedSecret;
    const pqCtBuf = Buffer.from(encap.cipherText);

    const info =
      version === PROTOCOL_VERSION
        ? buildV3WrapInfo(ephXBytes, recXBytes, pqCtBuf, pqPubBuf, recipientId)
        : Buffer.concat([WRAP_INFO_V2_PREFIX, Buffer.from(recipientId, 'utf8')]);

    const aad = aadContextBuf ? Buffer.concat([info, aadContextBuf]) : info;

    const salt = crypto.randomBytes(SALT_LEN);
    ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
    wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

    const iv = crypto.randomBytes(IV_LEN);
    const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, iv);
    cipher.setAAD(aad);
    const wrapped = Buffer.concat([cipher.update(secretBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      id: recipientId,
      ephemeralX25519Pub: ephXBytes.toString('base64'),
      pqCipherText: pqCtBuf.toString('base64'),
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      wrappedSecret: wrapped.toString('base64'),
    };
  } finally {
    if (classicalSecret) classicalSecret.fill(0);
    if (pqSecret) pqSecret.fill(0);
    if (ikm) ikm.fill(0);
    if (wrappingKey) wrappingKey.fill(0);
  }
}

export function unwrapSecret(recipientEntry, unlockedPrivateKey, options = {}) {
  if (!recipientEntry || typeof recipientEntry !== 'object') {
    throw new Error('Invalid recipient entry in header.');
  }
  const recipientId = recipientEntry.id || 'default';
  const version = options.protocolVersion || PROTOCOL_VERSION;
  if (!SUPPORTED_PROTOCOL_VERSIONS.includes(version)) {
    throw new Error(`Unsupported unwrap protocol version: ${version}`);
  }
  const aadContextBuf = version === PROTOCOL_VERSION ? normalizeAadContext(options.aadContext) : null;

  const privXBytes = assertBase64ByteLength(unlockedPrivateKey.x25519, X25519_PKCS8_LEN, 'unlocked.x25519');
  const ephXBytes = assertBase64ByteLength(recipientEntry.ephemeralX25519Pub, X25519_SPKI_LEN, 'ephemeralX25519Pub');
  const pqCtBytes = assertBase64ByteLength(recipientEntry.pqCipherText, ML_KEM_768_CT_LEN, 'pqCipherText');
  const pqPrivBytes = assertBase64ByteLength(unlockedPrivateKey.ml_kem768, ML_KEM_768_PRIV_LEN, 'unlocked.ml_kem768');
  const salt = assertBase64ByteLength(recipientEntry.salt, SALT_LEN, 'recipient.salt');
  const iv = assertBase64ByteLength(recipientEntry.iv, IV_LEN, 'recipient.iv');
  const authTag = assertBase64ByteLength(recipientEntry.authTag, TAG_LEN, 'recipient.authTag');

  if (typeof recipientEntry.wrappedSecret !== 'string' || recipientEntry.wrappedSecret.length === 0) {
    throw new Error('Missing recipient.wrappedSecret.');
  }

  const recipientX25519Priv = crypto.createPrivateKey({ key: privXBytes, format: 'der', type: 'pkcs8' });
  const ephemeralX25519Pub = crypto.createPublicKey({ key: ephXBytes, format: 'der', type: 'spki' });

  let classicalSecret;
  let pqSecret;
  let ikm;
  let wrappingKey;
  try {
    classicalSecret = crypto.diffieHellman({
      privateKey: recipientX25519Priv,
      publicKey: ephemeralX25519Pub,
    });

    pqSecret = ml_kem768.decapsulate(new Uint8Array(pqCtBytes), new Uint8Array(pqPrivBytes));

    let info;
    if (version === PROTOCOL_VERSION) {
      const recXBytes = crypto.createPublicKey(recipientX25519Priv).export({ type: 'spki', format: 'der' });
      const pqPubBytes = deriveMlKem768PublicKey(pqPrivBytes);
      info = buildV3WrapInfo(ephXBytes, recXBytes, pqCtBytes, pqPubBytes, recipientId);
    } else {
      info = Buffer.concat([WRAP_INFO_V2_PREFIX, Buffer.from(recipientId, 'utf8')]);
    }

    const aad = aadContextBuf ? Buffer.concat([info, aadContextBuf]) : info;

    ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
    wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

    const decipher = crypto.createDecipheriv('aes-256-gcm', wrappingKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);

    return Buffer.concat([
      decipher.update(Buffer.from(recipientEntry.wrappedSecret, 'base64')),
      decipher.final(),
    ]);
  } finally {
    if (classicalSecret) classicalSecret.fill(0);
    if (pqSecret) pqSecret.fill(0);
    if (ikm) ikm.fill(0);
    if (wrappingKey) wrappingKey.fill(0);
  }
}
export function computePublicKeyFingerprint(pubKey) {
  if (!pubKey || typeof pubKey !== 'object') {
    throw new Error('Invalid public key object.');
  }

  let keyType;
  let digest;
  if (pubKey.type === 'signing-public-key') {
    const edBytes = assertBase64ByteLength(pubKey.ed25519, ED25519_SPKI_LEN, 'signingPublicKey.ed25519');
    const pqBytes = assertBase64ByteLength(pubKey.ml_dsa65, ML_DSA_65_PUB_LEN, 'signingPublicKey.ml_dsa65');
    digest = crypto.createHash('sha256').update(FP_SIG_DOMAIN).update(edBytes).update(pqBytes).digest();
    keyType = 'signing';
  } else {
    validateHybridPublicKey(pubKey);
    const xBytes = assertBase64ByteLength(pubKey.x25519, X25519_SPKI_LEN, 'publicKey.x25519');
    const pqBytes = assertBase64ByteLength(pubKey.ml_kem768, ML_KEM_768_PUB_LEN, 'publicKey.ml_kem768');
    digest = crypto.createHash('sha256').update(FP_KEM_DOMAIN).update(xBytes).update(pqBytes).digest();
    keyType = 'kem';
  }

  const hex = digest.toString('hex');
  const short = hex.slice(0, 16).match(/.{1,4}/g).join(':');
  return {
    id: pubKey.id || 'default',
    keyType,
    algorithm: 'sha256',
    hex,
    short,
    fingerprint: `sha256:${hex}`,
  };
}

export function normalizeFingerprintHex(expectedFp) {
  if (typeof expectedFp !== 'string' || expectedFp.trim().length === 0) {
    throw new Error('Expected fingerprint must be a non-empty string.');
  }
  const normalized = expectedFp
    .trim()
    .replace(/^sha256:/i, '')
    .replace(/[:\s]/g, '')
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error(
      `Invalid fingerprint format "${expectedFp}": expected a full 64-character SHA-256 hex digest (optionally prefixed with "sha256:").`
    );
  }
  return normalized;
}

export function matchesFingerprint(actualHex, expectedFp) {
  const expectedHex = normalizeFingerprintHex(expectedFp);
  if (typeof actualHex !== 'string' || !/^[0-9a-f]{64}$/i.test(actualHex)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(actualHex, 'hex'), Buffer.from(expectedHex, 'hex'));
}