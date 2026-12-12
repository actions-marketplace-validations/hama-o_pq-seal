export {
  PROTOCOL_VERSION,
  LEGACY_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  assertBase64ByteLength,
  validateScryptParams,
  validateHybridPublicKey,
  generateHybridKeypair,
  unlockPrivateKey,
  wrapSecret,
  unwrapSecret,
  computePublicKeyFingerprint,
  normalizeFingerprintHex,
  matchesFingerprint,
} from './keys.js';

export {
  MAGIC,
  FORMAT_VERSION,
  LEGACY_FORMAT_VERSION,
  DEFAULT_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_HEADER_SIZE,
  NONCE_PREFIX_LEN,
  encryptStream,
  decryptStream,
  encryptFileStream,
  decryptFileStream,
} from './stream.js';

export {
  splitSecret,
  combineShares,
} from './shamir.js';

export {
  generateSigningKeypair,
  unlockSigningKey,
  hashFileStream,
  signFileStream,
  verifyDigestSignature,
  verifyFileStream,
  parseDurationMs,
} from './signatures.js';

export {
  ENV_HEADER_PREFIX,
  LEGACY_ENV_HEADER_PREFIX,
  MAX_ENV_FILE_SIZE,
  sealEnvContent,
  unsealEnvContent,
  sealEnvFile,
  unsealEnvFile,
} from './env.js';

export {
  rotateFileStream,
  rotateEnvContent,
  rotateEnvFile,
} from './rotate.js';

export {
  inspectEnvContent,
  inspectFile,
} from './inspect.js';
export {
  unwrapShareFromFile,
  verifyShareForFile,
  encryptShareEnvelope,
  decryptShareEnvelope,
  combineSharesAndDecryptFile,
} from './shares.js';
export {
  parseEnvValues,
  runWithSealedEnv,
} from './run.js';
export {
  classifyCommitPath,
  checkContentForCommit,
  checkFilesForCommit,
  checkStagedGitFiles,
  installPreCommitHook,
} from './precommit.js';