import fs from 'node:fs';
import path from 'node:path';

export const CONFIG_FILENAME = '.pqseal.json';
export const MAX_CONFIG_BYTES = 16 * 1024;
export const MAX_LIST_ITEMS = 32;

export const ALLOWED_CONFIG_KEYS = new Set([
  'keys',
  'pubKeys',
  'expectFp',
  'threshold',
  'envFile',
]);

const FORBIDDEN_KEY_NAMES = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const FINGERPRINT_HEX_REGEX = /^[0-9a-f]{8,64}$/i;
const MAX_REPORTED_KEY_LEN = 64;

function sanitizeErrorLabel(value) {
  const cleaned = String(value ?? '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
  return cleaned.length > MAX_REPORTED_KEY_LEN ? cleaned.slice(0, MAX_REPORTED_KEY_LEN) + '...' : cleaned;
}

function assertSafeRelativePath(rawPath, fieldName, baseDir) {
  const safeField = sanitizeErrorLabel(fieldName);
  if (typeof rawPath !== 'string' || rawPath.trim() === '') {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: path must be a non-empty string.`);
  }
  const value = rawPath.trim();
  if (CONTROL_CHAR_REGEX.test(value)) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: path contains control characters.`);
  }
  if (path.isAbsolute(value) || /^[a-zA-Z]:/.test(value) || value.startsWith('\\\\') || value.startsWith('//')) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: absolute paths are not allowed.`);
  }
  const segments = value.split(/[\\/]+/).filter(Boolean);
  if (segments.includes('..')) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: path traversal ("..") is not allowed.`);
  }
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, value);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: path escapes project directory.`);
  }

  // Symlink containment check: verify existing target or nearest existing ancestor stays inside baseDir
  let realBase = resolvedBase;
  try {
    realBase = fs.realpathSync(resolvedBase);
  } catch {
    // baseDir may not exist in pure unit tests
  }
  let probe = resolvedTarget;
  while (probe && probe !== resolvedBase) {
    if (fs.existsSync(probe)) {
      const realProbe = fs.realpathSync(probe);
      const realRel = path.relative(realBase, realProbe);
      if (realRel.startsWith('..') || path.isAbsolute(realRel) || (probe === resolvedTarget && (!realRel || realRel === '.'))) {
        throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: symlink escapes project directory.`);
      }
      break;
    }
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }

  return value;
}

function assertPathArray(arr, fieldName, baseDir) {
  const safeField = sanitizeErrorLabel(fieldName);
  if (!Array.isArray(arr)) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: expected an array of relative file paths.`);
  }
  if (arr.length > MAX_LIST_ITEMS) {
    throw new Error(`Invalid "${safeField}" in ${CONFIG_FILENAME}: too many entries (max ${MAX_LIST_ITEMS}).`);
  }
  return arr.map((item, idx) => assertSafeRelativePath(item, `${safeField}[${idx}]`, baseDir));
}

function assertFingerprintArray(arr) {
  if (!Array.isArray(arr)) {
    throw new Error(`Invalid "expectFp" in ${CONFIG_FILENAME}: expected an array of SHA-256 hex fingerprints.`);
  }
  if (arr.length > MAX_LIST_ITEMS) {
    throw new Error(`Invalid "expectFp" in ${CONFIG_FILENAME}: too many entries (max ${MAX_LIST_ITEMS}).`);
  }
  return arr.map((item, idx) => {
    if (typeof item !== 'string' || item.trim() === '') {
      throw new Error(`Invalid "expectFp[${idx}]" in ${CONFIG_FILENAME}: fingerprint must be a non-empty string.`);
    }
    const cleaned = item.trim();
    const hex = cleaned.toLowerCase().startsWith('sha256:') ? cleaned.slice(7) : cleaned;
    if (!FINGERPRINT_HEX_REGEX.test(hex)) {
      throw new Error(`Invalid "expectFp[${idx}]" in ${CONFIG_FILENAME}: malformed fingerprint.`);
    }
    return cleaned;
  });
}

export function validateProjectConfig(raw, baseDir = process.cwd()) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`Invalid ${CONFIG_FILENAME}: top-level value must be a JSON object.`);
  }

  const normalized = Object.create(null);
  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_KEY_NAMES.has(key) || !ALLOWED_CONFIG_KEYS.has(key)) {
      throw new Error(
        `Unknown or disallowed field "${sanitizeErrorLabel(key)}" in ${CONFIG_FILENAME}. ` +
        `Allowed fields: ${[...ALLOWED_CONFIG_KEYS].join(', ')}.`
      );
    }
  }

  if (Object.prototype.hasOwnProperty.call(raw, 'keys')) {
    normalized.keys = assertPathArray(raw.keys, 'keys', baseDir);
  }
  if (Object.prototype.hasOwnProperty.call(raw, 'pubKeys')) {
    normalized.pubKeys = assertPathArray(raw.pubKeys, 'pubKeys', baseDir);
  }
  if (Object.prototype.hasOwnProperty.call(raw, 'expectFp')) {
    normalized.expectFp = assertFingerprintArray(raw.expectFp);
  }
  if (Object.prototype.hasOwnProperty.call(raw, 'envFile')) {
    normalized.envFile = assertSafeRelativePath(raw.envFile, 'envFile', baseDir);
  }
  if (Object.prototype.hasOwnProperty.call(raw, 'threshold')) {
    const t = raw.threshold;
    if (typeof t !== 'number' || !Number.isInteger(t) || t < 1 || t > 255) {
      throw new Error(`Invalid "threshold" in ${CONFIG_FILENAME}: must be an integer between 1 and 255.`);
    }
    normalized.threshold = t;
  }

  if (
    normalized.threshold !== undefined &&
    normalized.pubKeys !== undefined &&
    normalized.pubKeys.length > 0 &&
    normalized.threshold > normalized.pubKeys.length
  ) {
    throw new Error(
      `Invalid "threshold" in ${CONFIG_FILENAME}: threshold (${normalized.threshold}) exceeds pubKeys count (${normalized.pubKeys.length}).`
    );
  }

  return normalized;
}

export function loadProjectConfig(cwd = process.cwd()) {
  const configPath = path.join(cwd, CONFIG_FILENAME);
  let stat;
  try {
    stat = fs.lstatSync(configPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing to load ${CONFIG_FILENAME}: must be a regular file (not a symlink or directory).`);
  }
  if (stat.size > MAX_CONFIG_BYTES) {
    throw new Error(`Refusing to load ${CONFIG_FILENAME}: exceeds maximum size of ${MAX_CONFIG_BYTES} bytes.`);
  }

  const text = fs.readFileSync(configPath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`Invalid JSON in ${CONFIG_FILENAME}.`);
  }

  // Guard against raw "__proto__" key which JSON.parse can define as own property
  if (Object.prototype.hasOwnProperty.call(parsed || {}, '__proto__')) {
    throw new Error(`Unknown or disallowed field "__proto__" in ${CONFIG_FILENAME}.`);
  }

  return validateProjectConfig(parsed, cwd);
}

export function resolveEnvConfigOverrides(env = process.env) {
  const split = (v) =>
    v !== undefined && String(v).trim() !== ''
      ? String(v).split(',').map((s) => s.trim()).filter(Boolean)
      : undefined;

  let threshold;
  if (env.PQ_SEAL_THRESHOLD !== undefined && String(env.PQ_SEAL_THRESHOLD).trim() !== '') {
    const parsed = Number.parseInt(String(env.PQ_SEAL_THRESHOLD).trim(), 10);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 255) {
      throw new Error('Invalid PQ_SEAL_THRESHOLD environment variable: must be an integer between 1 and 255.');
    }
    threshold = parsed;
  }

  return {
    keys: split(env.PQ_SEAL_KEYS),
    pubKeys: split(env.PQ_SEAL_PUB_KEYS),
    expectFp: split(env.PQ_SEAL_EXPECT_FP),
    threshold,
    envFile: env.PQ_SEAL_ENV_FILE && String(env.PQ_SEAL_ENV_FILE).trim() !== ''
      ? String(env.PQ_SEAL_ENV_FILE).trim()
      : undefined,
  };
}
