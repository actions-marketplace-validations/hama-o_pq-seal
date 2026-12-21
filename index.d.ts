export interface ScryptKdfParams {
  name: 'scrypt';
  N: number;
  r: number;
  p: number;
  maxmem?: number;
}

export interface ThresholdPolicy {
  m: number;
  n: number;
}

export interface ThresholdOptions {
  /** Threshold M for M-of-N sealing (defaults to 1 for single recipient, or N for multiple). */
  threshold?: number;
}

export interface EncryptStreamOptions extends ThresholdOptions {
  /** Streaming chunk size in bytes (1024..16777216, default 65536). */
  chunkSize?: number;
}

export interface RotateOptions extends ThresholdOptions {
  /** Atomically replace the input file in place. */
  inPlace?: boolean;
}

export interface HybridPublicKey {
  version: string;
  id: string;
  x25519: string;
  ml_kem768: string;
}

export interface EncryptedPrivateKey {
  version: string;
  id: string;
  kdf: ScryptKdfParams;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface UnlockedPrivateKey {
  version: string;
  id: string;
  x25519: string;
  ml_kem768: string;
}

export interface WrappedRecipient {
  id: string;
  ephemeralX25519Pub: string;
  pqCipherText: string;
  salt: string;
  iv: string;
  authTag: string;
  wrappedSecret: string;
}

export interface SigningPublicKey {
  version: string;
  type: 'signing-public-key';
  id: string;
  ed25519: string;
  ml_dsa65: string;
}

export interface EncryptedSigningPrivateKey {
  version: string;
  type: 'signing-private-key';
  id: string;
  kdf: ScryptKdfParams;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface UnlockedSigningKey {
  version: string;
  id: string;
  ed25519: string;
  ml_dsa65: string;
}

export interface SignatureEnvelope {
  version: string;
  type: 'pq-seal-signature';
  suite: string;
  signerId: string;
  digestAlg: 'sha256';
  fileSha256: string;
  ed25519Sig: string;
  mlDsa65Sig: string;
  signedAt: string;
}

export interface EncryptStreamResult {
  bytesEncrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
}

export interface DecryptFileStreamOptions {
  /** Optional expected 64-char hex or 32-byte Buffer SHA-256 of the ciphertext (TOCTOU guard). */
  expectedSha256?: string | Buffer;
  /** Optional pre-reconstructed 32-byte DEK (used internally by share combine). */
  precomputedDek?: Buffer;
  /** Optional detached signature + public key verified against the in-pass ciphertext digest before rename. */
  verify?: {
    sigEnvelope: SignatureEnvelope;
    signerPubKey: SigningPublicKey;
  };
}

export interface DecryptStreamResult {
  bytesDecrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
  fileSha256?: string;
}

export interface RotateStreamResult {
  bytesRotated: number;
  chunks: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
  invalidatedSignature?: string | null;
}

export interface PublicKeyFingerprint {
  id: string;
  keyType: 'kem' | 'signing';
  algorithm: 'sha256';
  hex: string;
  short: string;
  fingerprint: string;
}

export interface VerifyResult {
  valid: boolean;
  signerId?: string;
  fileSha256?: string;
  reason?: string;
}

export interface SealEnvContentResult {
  sealedContent: string;
  encryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface UnsealEnvContentResult {
  plaintextContent: string;
  decryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface SealEnvFileResult {
  encryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface UnsealEnvFileResult {
  decryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface RotateEnvContentResult {
  sealedContent: string;
  rotatedCount: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
}

export interface RotateEnvResult {
  rotatedCount: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
}

// --- Protocol Constants ---
export declare const PROTOCOL_VERSION: string;
export declare const LEGACY_PROTOCOL_VERSION: string;
export declare const SUPPORTED_PROTOCOL_VERSIONS: string[];
export declare const ENV_HEADER_PREFIX: string;
export declare const LEGACY_ENV_HEADER_PREFIX: string;
export declare const MAX_ENV_FILE_SIZE: number;
export declare const MAGIC: Buffer;
export declare const FORMAT_VERSION: number;
export declare const LEGACY_FORMAT_VERSION: number;
export declare const DEFAULT_CHUNK_SIZE: number;
export declare const MIN_CHUNK_SIZE: number;
export declare const MAX_CHUNK_SIZE: number;
export declare const MAX_HEADER_SIZE: number;
export declare const NONCE_PREFIX_LEN: number;

// --- Keys & Low-Level Helpers ---
export declare function assertBase64ByteLength(
  b64Str: string,
  expectedLen: number,
  fieldName: string
): Buffer;

export declare function validateScryptParams(kdf: ScryptKdfParams): {
  N: number;
  r: number;
  p: number;
  maxmem: number;
};

export declare function validateHybridPublicKey(pubKey: HybridPublicKey): void;

export declare function generateHybridKeypair(
  id: string,
  passphrase: string
): { publicKey: HybridPublicKey; privateKey: EncryptedPrivateKey };

export declare function unlockPrivateKey(
  encryptedPrivateKey: EncryptedPrivateKey,
  passphrase: string
): UnlockedPrivateKey;

export interface WrapSecretOptions {
  protocolVersion?: string;
  /** Optional 32-byte SHA-256 header context bound into v3 AEAD AAD. */
  aadContext?: Buffer | Uint8Array;
}

export declare function wrapSecret(
  secretBytes: Buffer,
  recipientPubKey: HybridPublicKey,
  options?: WrapSecretOptions
): WrappedRecipient;

export declare function unwrapSecret(
  recipientEntry: WrappedRecipient,
  unlockedPrivateKey: UnlockedPrivateKey,
  options?: WrapSecretOptions
): Buffer;
export declare function computePublicKeyFingerprint(
  pubKey: HybridPublicKey | SigningPublicKey
): PublicKeyFingerprint;

export declare function normalizeFingerprintHex(expectedFp: string): string;
export declare function matchesFingerprint(actualHex: string, expectedFp: string): boolean;
// --- Shamir Secret Sharing over GF(2^8) ---
export declare function splitSecret(secret: Buffer, m: number, n: number): Buffer[];
export declare function combineShares(shares: Buffer[]): Buffer;

// --- Binary Streaming Encryption & Rotation ---
export declare function encryptFileStream(
  inputPath: string,
  outputPath: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: EncryptStreamOptions
): Promise<EncryptStreamResult>;

export declare function decryptFileStream(
  inputPath: string,
  outputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  options?: DecryptFileStreamOptions
): Promise<DecryptStreamResult>;

export declare function rotateFileStream(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateStreamResult>;

// --- Hybrid Signatures (ML-DSA-65 + Ed25519) ---
export declare function generateSigningKeypair(
  signerId: string,
  passphrase: string
): { publicKey: SigningPublicKey; privateKey: EncryptedSigningPrivateKey };

export declare function unlockSigningKey(
  encryptedSigningKey: EncryptedSigningPrivateKey,
  passphrase: string
): UnlockedSigningKey;

export declare function hashFileStream(filePath: string): Promise<Buffer>;

export declare function signFileStream(
  inputPath: string,
  unlockedSigningKey: UnlockedSigningKey
): Promise<SignatureEnvelope>;
export interface VerifyTimeOptions {
  maxAgeMs?: number;
  minSignedAt?: string | number | Date;
  nowMs?: number;
}

export declare function parseDurationMs(input: string | number): number;

export declare function verifyDigestSignature(
  actualDigest: Buffer,
  signatureEnvelope: SignatureEnvelope,
  signingPublicKey: SigningPublicKey,
  options?: VerifyTimeOptions
): VerifyResult;

export declare function verifyFileStream(
  inputPath: string,
  signatureEnvelope: SignatureEnvelope,
  signingPublicKey: SigningPublicKey,
  options?: VerifyTimeOptions
): Promise<VerifyResult>;

// --- .env Value-Only Sealing & Rotation ---
export declare function sealEnvContent(
  content: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): SealEnvContentResult;

export interface UnsealEnvOptions {
  precomputedDek?: Buffer;
}

export declare function unsealEnvContent(
  sealedContent: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  options?: UnsealEnvOptions
): UnsealEnvContentResult;

export declare function sealEnvFile(
  inputPath: string,
  outputPath: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): Promise<SealEnvFileResult>;

export declare function unsealEnvFile(
  inputPath: string,
  outputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  options?: UnsealEnvOptions
): Promise<UnsealEnvFileResult>;

export declare function rotateEnvContent(
  sealedContent: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): RotateEnvContentResult;

export declare function rotateEnvFile(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateEnvResult>;
// --- Metadata Inspection (Unauthenticated Header Info) ---
export interface InspectBinaryResult {
  format: 'pqsl-v3' | 'pqsl-v2';
  version: string;
  suite: string;
  threshold: ThresholdPolicy;
  recipients: string[];
  fileSize: number;
  headerSize: number;
  chunkSize: number;
  chunks: number;
  headerSha256: string;
  authenticated: false;
  notice: string;
}

export interface InspectEnvResult {
  format: 'pq-seal-env-v3' | 'pq-seal-env-v2';
  version: string;
  suite: string;
  threshold: ThresholdPolicy;
  recipients: string[];
  fileSize?: number;
  headerSha256: string;
  encryptedKeysCount: number;
  unencryptedKeysCount: number;
  keyNames: string[];
  expectedKeysCount: number | null;
  unrecognizedLinesCount: number;
  authenticated: false;
  notice: string;
}

export type InspectFileResult = InspectBinaryResult | (InspectEnvResult & { fileSize: number });

export declare function inspectEnvContent(sealedContent: string): InspectEnvResult;
export declare function inspectFile(filePath: string): Promise<InspectFileResult>;
// --- Generic Stream Encryption / Decryption (stdin/stdout compatible) ---
export declare function encryptStream(
  readable: AsyncIterable<Buffer | Uint8Array>,
  writable: NodeJS.WritableStream,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: EncryptStreamOptions
): Promise<EncryptStreamResult>;

export declare function decryptStream(
  readable: AsyncIterable<Buffer | Uint8Array>,
  writable: NodeJS.WritableStream,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[]
): Promise<DecryptStreamResult>;
// --- Cross-Device Share Transport (v3.11.0 / v3.12.0) ---
export interface ShareEnvelope {
  version: string;
  type: 'pq-seal-share';
  format: string;
  headerSha256: string;
  custodianId: string;
  threshold: ThresholdPolicy;
  share: string;
}

export interface EncryptedShareEnvelope {
  version: string;
  type: 'pq-seal-share-encrypted';
  format: string;
  headerSha256: string;
  custodianId: string;
  threshold: ThresholdPolicy;
  kdf: ScryptKdfParams;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export type AnyShareEnvelope = ShareEnvelope | EncryptedShareEnvelope;

export interface UnwrapShareOptions {
  /** Optional passphrase (>= 8 chars) to encrypt the .pqshare envelope at rest. */
  sharePassphrase?: string;
  /** Optional expected 64-char SHA-256 hex digest (optionally prefixed with "sha256:") of the full sealed archive. */
  expectedSha256?: string;
}

export interface VerifyShareOptions {
  /** Optional expected 64-char SHA-256 hex digest (optionally prefixed with "sha256:") of the full sealed archive. */
  expectedSha256?: string;
}

export interface VerifyShareResult {
  valid: boolean;
  custodianId: string;
  format: string;
  headerSha256: string;
  fileSha256: string;
  threshold: ThresholdPolicy;
}

export interface CombineSharesOptions {
  /** Passphrase(s) for passphrase-protected .pqshare envelopes. */
  sharePassphrases?: string | string[];
}

export interface CombineSharesResult {
  format: string;
  threshold: ThresholdPolicy;
  bytesDecrypted?: number;
  chunks?: number;
  decryptedCount?: number;
  fileSha256?: string;
}

export declare function unwrapShareFromFile(
  inputPath: string,
  unlockedKey: UnlockedPrivateKey,
  options?: UnwrapShareOptions
): Promise<AnyShareEnvelope>;

export declare function verifyShareForFile(
  inputPath: string,
  unlockedKey: UnlockedPrivateKey,
  options?: VerifyShareOptions
): Promise<VerifyShareResult>;

export declare function encryptShareEnvelope(
  shareEnvelope: ShareEnvelope,
  passphrase: string
): EncryptedShareEnvelope;

export declare function decryptShareEnvelope(
  encShareEnvelope: EncryptedShareEnvelope,
  passphrase: string
): ShareEnvelope;

export declare function combineSharesAndDecryptFile(
  inputPath: string,
  shareEnvelopes: AnyShareEnvelope[],
  outputPath: string,
  options?: CombineSharesOptions
): Promise<CombineSharesResult>;

// --- In-Memory Process Execution (pq-seal run, v3.12.0) ---
export interface RunWithSealedEnvOptions {
  baseEnv?: NodeJS.ProcessEnv;
  override?: boolean;
  stdio?: 'inherit' | 'pipe' | 'ignore' | Array<'inherit' | 'pipe' | 'ignore'>;
  /** Explicitly allow injecting blocked dangerous environment variables (default: false). */
  allowDangerousEnv?: boolean;
  /** Optional allowlist of .env variable names to inject; fails if any listed key is missing. */
  only?: string[];
  verify?: {
    sigEnvelope: SignatureEnvelope;
    signerPubKey: SigningPublicKey;
    timeOptions?: VerifyTimeOptions;
  };
}

export interface RunWithSealedEnvResult {
  code: number;
  signal: NodeJS.Signals | null;
  decryptedCount: number;
  threshold: ThresholdPolicy;
}

export declare function parseEnvValues(plaintextContent: string): Record<string, string>;

export declare function runWithSealedEnv(
  inputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  command: string,
  args?: string[],
  options?: RunWithSealedEnvOptions
): Promise<RunWithSealedEnvResult>;

// --- Git Pre-Commit Guard (v3.12.0) ---
export interface CommitViolation {
  file: string;
  reason: string;
}

export interface CommitCheckResult {
  ok: boolean;
  checkedCount: number;
  violations: CommitViolation[];
}

export interface InstallPreCommitHookOptions {
  force?: boolean;
}

export declare function classifyCommitPath(filePath: string): 'env' | 'share' | 'privkey' | null;
export declare function checkContentForCommit(
  filePath: string,
  contentBuffer: Buffer
): CommitViolation | null;
export declare function checkFilesForCommit(filePaths: string[]): CommitCheckResult;
export declare function checkStagedGitFiles(cwd?: string): CommitCheckResult;
export declare function installPreCommitHook(
  cwd?: string,
  options?: InstallPreCommitHookOptions
): string;