import fs from 'node:fs';
import path from 'node:path';
import { inspectFile } from './inspect.js';
import { MAX_ENV_FILE_SIZE } from './env.js';
import { CONFIG_FILENAME, loadProjectConfig } from './config.js';

export const MAX_JSON_FILE_SIZE = 256 * 1024; // 256 KiB cap for JSON and hook files
export const MAX_SCAN_FILES = 200;

const IGNORED_DIRS = new Set(['node_modules', '.git']);
const ALLOWED_ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template']);

export function sanitizeTerminalText(value) {
  return String(value ?? '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
}

function parseMinSemver(range) {
  if (typeof range !== 'string') return null;
  const m = range.trim().match(/^>=\s*(\d+)\.(\d+)(?:\.(\d+))?$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), m[3] !== undefined ? Number(m[3]) : 0];
}

function parseNodeVersion(ver) {
  if (typeof ver !== 'string') return null;
  const m = ver.trim().replace(/^v/, '').match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function readBoundedUtf8(filePath, maxBytes, stat) {
  if (stat.size > maxBytes) {
    throw new Error(`File size (${stat.size} bytes) exceeds limit (${maxBytes} bytes).`);
  }
  return fs.readFileSync(filePath, 'utf8');
}

function isPlaintextEnvName(name) {
  if (name === '.env' || name.endsWith('.env')) return true;
  if (!name.startsWith('.env.')) return false;
  if (name === '.env.pqseal' || name.endsWith('.pqseal') || name.endsWith('.pqsig')) return false;
  if (ALLOWED_ENV_TEMPLATES.has(name)) return false;
  return true;
}

function checkNodeVersion(addFinding) {
  try {
    const pkgRaw = fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const pkg = JSON.parse(pkgRaw);
    const engineRange = pkg?.engines?.node;
    const minVer = parseMinSemver(engineRange);
    const curVer = parseNodeVersion(process.versions.node);
    if (!minVer || !curVer) return;
    if (compareSemver(curVer, minVer) < 0) {
      addFinding(
        'WARN',
        'NODE_VERSION_OLD',
        `Node.js v${process.versions.node} does not satisfy required engines.node (${engineRange}).`
      );
    } else {
      addFinding(
        'OK',
        'NODE_VERSION_OK',
        `Node.js v${process.versions.node} satisfies engines.node (${engineRange}).`
      );
    }
  } catch {
    // Skip silently if package.json or engines.node cannot be parsed
  }
}

function checkEnvVars(env, addFinding) {
  if (env && typeof env.PQ_SEAL_PASSPHRASE === 'string' && env.PQ_SEAL_PASSPHRASE.length > 0) {
    addFinding(
      'WARN',
      'ENV_PASSPHRASE_SET',
      'PQ_SEAL_PASSPHRASE is set in the environment (inherited by child processes and visible in process inspection tools). Prefer --passphrase-file or interactive prompt.'
    );
  }
  if (env && typeof env.PQ_SEAL_SHARE_PASSPHRASE === 'string' && env.PQ_SEAL_SHARE_PASSPHRASE.length > 0) {
    addFinding(
      'WARN',
      'ENV_SHARE_PASSPHRASE_SET',
      'PQ_SEAL_SHARE_PASSPHRASE is set in the environment (inherited by child processes and visible in process inspection tools). Prefer --share-passphrase-file.'
    );
  }
}

function checkPreCommitHook(targetDir, platform, addFinding) {
  const gitPath = path.join(targetDir, '.git');
  let gitStat;
  try {
    gitStat = fs.lstatSync(gitPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      addFinding('INFO', 'GIT_NOT_FOUND', 'No .git directory found; pre-commit hook check skipped.');
      return;
    }
    addFinding('WARN', 'GIT_CHECK_ERROR', `Could not inspect .git: ${err.message}`, '.git');
    return;
  }

  if (gitStat.isSymbolicLink()) {
    addFinding('WARN', 'SYMLINK_SKIPPED', 'Skipping symlink .git (symlinks are never followed).', '.git');
    return;
  }

  if (gitStat.isFile()) {
    addFinding('INFO', 'GIT_WORKTREE', '.git is a file (worktree or submodule); pre-commit hook was not inspected.', '.git');
    return;
  }

  if (!gitStat.isDirectory()) {
    addFinding('INFO', 'GIT_NOT_FOUND', '.git is not a directory; pre-commit hook check skipped.', '.git');
    return;
  }

  const hookRel = '.git/hooks/pre-commit';
  const hookPath = path.join(gitPath, 'hooks', 'pre-commit');
  let hookStat;
  try {
    hookStat = fs.lstatSync(hookPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      addFinding(
        'WARN',
        'PRECOMMIT_MISSING',
        'pq-seal pre-commit hook is not installed. Run "pq-seal pre-commit --install".',
        hookRel
      );
      return;
    }
    addFinding('WARN', 'PRECOMMIT_CHECK_ERROR', `Could not inspect pre-commit hook: ${err.message}`, hookRel);
    return;
  }

  if (hookStat.isSymbolicLink()) {
    addFinding('WARN', 'SYMLINK_SKIPPED', 'Skipping symlink pre-commit hook (symlinks are never followed).', hookRel);
    return;
  }

  if (!hookStat.isFile()) {
    addFinding('WARN', 'PRECOMMIT_MISSING', 'pre-commit hook path is not a regular file.', hookRel);
    return;
  }

  if (platform !== 'win32' && (hookStat.mode & 0o111) === 0) {
    addFinding(
      'WARN',
      'PRECOMMIT_NOT_EXECUTABLE',
      'pre-commit hook is not executable; git will ignore it (chmod +x).',
      hookRel
    );
    return;
  }

  try {
    const content = readBoundedUtf8(hookPath, MAX_JSON_FILE_SIZE, hookStat);
    const hasActiveHook = content.split(/\r?\n/).some((line) => {
      const trimmed = line.trim();
      return trimmed.length > 0 && !trimmed.startsWith('#') && /\bpq-seal\b.*\bpre-commit\b/.test(trimmed);
    });
    if (hasActiveHook) {
      addFinding('OK', 'PRECOMMIT_OK', 'pq-seal pre-commit hook is installed.', hookRel);
    } else {
      addFinding(
        'WARN',
        'PRECOMMIT_MISSING',
        'Existing pre-commit hook does not invoke pq-seal pre-commit. Run "pq-seal pre-commit --install".',
        hookRel
      );
    }
  } catch (err) {
    addFinding('WARN', 'PRECOMMIT_CHECK_ERROR', `Could not read pre-commit hook: ${err.message}`, hookRel);
  }
}

function checkPrivateKeyFile(fileName, fullPath, stat, platform, addFinding) {
  if (stat.size === 0 || stat.size > MAX_JSON_FILE_SIZE) {
    addFinding(
      'FAIL',
      'PRIVKEY_INVALID',
      `Private key file size (${stat.size} bytes) exceeds safe bounds [1..${MAX_JSON_FILE_SIZE}].`,
      fileName
    );
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  } catch {
    addFinding('FAIL', 'PRIVKEY_INVALID', 'File is not valid JSON.', fileName);
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    addFinding('FAIL', 'PRIVKEY_INVALID', 'Invalid private key JSON: expected a JSON object.', fileName);
    return;
  }

  const keyId = typeof parsed.id === 'string' && parsed.id.length > 0 ? sanitizeTerminalText(parsed.id) : '(unknown)';

  if (platform === 'win32') {
    addFinding(
      'INFO',
      'PRIVKEY_PERMS_UNCHECKED',
      `Valid private key JSON (id="${keyId}"). POSIX file permissions are not checked on Windows.`,
      fileName
    );
  } else {
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      addFinding(
        'WARN',
        'PRIVKEY_PERMS',
        `Private key (id="${keyId}") has permissions 0${mode.toString(8)}; expected 0600 (run chmod 600).`,
        fileName
      );
    } else {
      addFinding('OK', 'PRIVKEY_OK', `Private key (id="${keyId}") has valid JSON and 0600 permissions.`, fileName);
    }
  }
}

function checkProjectConfigFile(targetDir, addFinding) {
  let cfg;
  try {
    cfg = loadProjectConfig(targetDir);
  } catch (err) {
    addFinding('FAIL', 'CONFIG_INVALID', `Invalid ${CONFIG_FILENAME}: ${err.message}`, CONFIG_FILENAME);
    return;
  }
  if (!cfg) return;

  let hadWarn = false;
  if (cfg.expectFp !== undefined) {
    hadWarn = true;
    addFinding(
      'WARN',
      'CONFIG_EXPECT_FP',
      'expectFp inside a repository file does not protect against a malicious repository; pass --expect-fp from outside.',
      CONFIG_FILENAME
    );
  }
  if (cfg.pubKeys !== undefined) {
    hadWarn = true;
    addFinding(
      'WARN',
      'CONFIG_PUBKEYS',
      'pubKeys is set in .pqseal.json; sealing commands require explicit --trust-config to use repository recipients.',
      CONFIG_FILENAME
    );
  }
  if (!hadWarn) {
    addFinding('OK', 'CONFIG_OK', 'Valid .pqseal.json configuration.', CONFIG_FILENAME);
  }
}

async function checkSealedFile(fileName, fullPath, stat, addFinding) {
  const isEnvSealed = fileName === '.env.pqseal' || fileName.endsWith('.env.pqseal');
  if (isEnvSealed && stat.size > MAX_ENV_FILE_SIZE) {
    addFinding(
      'FAIL',
      'SEALED_INVALID',
      `Sealed .env file (${stat.size} bytes) exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`,
      fileName
    );
    return;
  }

  let info;
  try {
    info = await inspectFile(fullPath);
  } catch (err) {
    addFinding('FAIL', 'SEALED_INVALID', `Failed to inspect sealed file: ${err.message}`, fileName);
    return;
  }

  if (typeof info.format === 'string' && info.format.startsWith('pq-seal-env')) {
    let hadIssue = false;
    if (
      info.expectedKeysCount !== null &&
      info.expectedKeysCount !== undefined &&
      info.encryptedKeysCount !== info.expectedKeysCount
    ) {
      hadIssue = true;
      addFinding(
        'FAIL',
        'ENV_SEALED_KEY_MISMATCH',
        `Sealed .env key count mismatch: found ${info.encryptedKeysCount} encrypted key(s), header expects ${info.expectedKeysCount}.`,
        fileName
      );
    }
    if ((info.unencryptedKeysCount || 0) > 0 || (info.unrecognizedLinesCount || 0) > 0) {
      hadIssue = true;
      addFinding(
        'WARN',
        'ENV_SEALED_PLAINTEXT_LINES',
        `Sealed .env contains ${info.unencryptedKeysCount || 0} unencrypted key(s) and ${info.unrecognizedLinesCount || 0} unrecognized line(s).`,
        fileName
      );
    }
    if (!hadIssue) {
      addFinding(
        'OK',
        'SEALED_OK',
        `Valid ${info.format} (${info.encryptedKeysCount} keys, ${info.threshold.m}-of-${info.threshold.n}).`,
        fileName
      );
    }
  } else {
    addFinding(
      'OK',
      'SEALED_OK',
      `Valid ${info.format} (${info.threshold.m}-of-${info.threshold.n}, ${info.chunks} chunk(s)).`,
      fileName
    );
  }
}

function checkShareFile(fileName, fullPath, stat, addFinding) {
  if (stat.size === 0 || stat.size > MAX_JSON_FILE_SIZE) {
    addFinding(
      'FAIL',
      'SHARE_INVALID',
      `Share file size (${stat.size} bytes) exceeds safe bounds [1..${MAX_JSON_FILE_SIZE}].`,
      fileName
    );
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  } catch {
    addFinding('FAIL', 'SHARE_INVALID', 'File is not valid JSON.', fileName);
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    addFinding('FAIL', 'SHARE_INVALID', 'Invalid .pqshare JSON: expected a JSON object.', fileName);
    return;
  }

  if (parsed.type === 'pq-seal-share') {
    addFinding(
      'WARN',
      'SHARE_UNPROTECTED',
      'Unprotected plaintext .pqshare file. Re-export with --protect or --share-passphrase-file.',
      fileName
    );
  } else if (parsed.type === 'pq-seal-share-encrypted') {
    addFinding('OK', 'SHARE_PROTECTED', 'Passphrase-protected .pqshare file.', fileName);
  } else {
    addFinding('FAIL', 'SHARE_INVALID', 'Unexpected .pqshare type.', fileName);
  }
}

function checkSigFile(fileName, fullPath, stat, targetDir, addFinding) {
  if (stat.size === 0 || stat.size > MAX_JSON_FILE_SIZE) {
    addFinding(
      'FAIL',
      'SIG_INVALID',
      `Signature file size (${stat.size} bytes) exceeds safe bounds [1..${MAX_JSON_FILE_SIZE}].`,
      fileName
    );
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  } catch {
    addFinding('FAIL', 'SIG_INVALID', 'File is not valid JSON.', fileName);
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    addFinding('FAIL', 'SIG_INVALID', 'Invalid .pqsig file: expected a JSON object.', fileName);
    return;
  }
  if (parsed.type !== 'pq-seal-signature') {
    addFinding('FAIL', 'SIG_INVALID', 'Unexpected signature type.', fileName);
    return;
  }

  let hadWarn = false;
  if (parsed.version === 2 || parsed.version === '2' || parsed.signedAt === undefined) {
    hadWarn = true;
    addFinding(
      'WARN',
      'SIG_LEGACY_V2',
      'Legacy v2 signature lacks a signed signedAt timestamp; re-sign with current pq-seal.',
      fileName
    );
  }

  const targetName = fileName.slice(0, -'.pqsig'.length);
  if (targetName.length > 0) {
    const targetPath = path.join(targetDir, targetName);
    try {
      fs.lstatSync(targetPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        hadWarn = true;
        addFinding(
          'WARN',
          'SIG_TARGET_MISSING',
          `Signed target file "${targetName}" not found alongside signature.`,
          fileName
        );
      }
    }
  }

  if (!hadWarn) {
    addFinding('OK', 'SIG_OK', `Valid pq-seal-signature v${parsed.version ?? '?'} envelope (signature not cryptographically verified by doctor).`, fileName);
  }
}

export async function runDoctor(dir = process.cwd(), options = {}) {
  const targetDir = path.resolve(dir || process.cwd());
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const maxFiles = typeof options.maxFiles === 'number' && options.maxFiles > 0 ? options.maxFiles : MAX_SCAN_FILES;

  const findings = [];
  const addFinding = (level, code, message, file) => {
    const entry = {
      level,
      code,
      message: sanitizeTerminalText(message),
    };
    if (file !== undefined) {
      entry.file = sanitizeTerminalText(file);
    }
    findings.push(entry);
  };

  let dirStat;
  try {
    dirStat = fs.lstatSync(targetDir);
  } catch (err) {
    addFinding('FAIL', 'DIR_NOT_FOUND', `Target directory not accessible: ${err.message}`, dir || '.');
    return buildResult(findings);
  }
  if (dirStat.isSymbolicLink()) {
    addFinding('WARN', 'SYMLINK_SKIPPED', 'Target path is a symlink; symlinks are not followed.', dir || '.');
    return buildResult(findings);
  }
  if (!dirStat.isDirectory()) {
    addFinding('FAIL', 'DIR_INVALID', 'Target path is not a directory.', dir || '.');
    return buildResult(findings);
  }

  // Check 7: Node.js version
  checkNodeVersion(addFinding);

  // Check 8: Passphrase env vars
  checkEnvVars(env, addFinding);

  // Check 6: .git/hooks/pre-commit
  checkPreCommitHook(targetDir, platform, addFinding);

  // Non-recursive directory listing (sorted for deterministic output)
  const rawEntries = fs.readdirSync(targetDir).sort();
  let scannedCount = 0;

  for (const name of rawEntries) {
    if (IGNORED_DIRS.has(name)) continue;

    if (scannedCount >= maxFiles) {
      addFinding(
        'WARN',
        'SCAN_TRUNCATED',
        `Directory contains more than ${maxFiles} entries; scan was truncated at ${maxFiles} files.`
      );
      break;
    }

    const fullPath = path.join(targetDir, name);
    let stat;
    try {
      stat = fs.lstatSync(fullPath);
    } catch (err) {
      addFinding('WARN', 'STAT_ERROR', `Could not stat entry: ${err.message}`, name);
      scannedCount++;
      continue;
    }

    if (stat.isSymbolicLink()) {
      addFinding('WARN', 'SYMLINK_SKIPPED', 'Skipping symlink (symlinks are never followed).', name);
      scannedCount++;
      continue;
    }

    if (stat.isDirectory()) {
      // Non-recursive by design
      continue;
    }

    if (!stat.isFile()) {
      continue;
    }

    scannedCount++;

    // Check 2: .pqseal.json
    if (name === CONFIG_FILENAME) {
      checkProjectConfigFile(targetDir, addFinding);
      continue;
    }

    // Check 1: *.priv.json and *.sign.priv.json
    if (name.endsWith('.priv.json')) {
      checkPrivateKeyFile(name, fullPath, stat, platform, addFinding);
      continue;
    }

    // Check 5: *.pqsig
    if (name.endsWith('.pqsig')) {
      checkSigFile(name, fullPath, stat, targetDir, addFinding);
      continue;
    }

    // Check 3: *.pqseal and *.env.pqseal
    if (name.endsWith('.pqseal')) {
      await checkSealedFile(name, fullPath, stat, addFinding);
      continue;
    }

    // Check 4b: *.pqshare
    if (name.endsWith('.pqshare')) {
      checkShareFile(name, fullPath, stat, addFinding);
      continue;
    }

    // Check 4a: Plaintext .env files
    if (isPlaintextEnvName(name)) {
      addFinding(
        'WARN',
        'PLAINTEXT_ENV',
        'Unsealed plaintext .env file found. Seal with "pq-seal seal-env" and remove plaintext copy.',
        name
      );
    }
  }

  return buildResult(findings);
}

function buildResult(findings) {
  const summary = { ok: 0, info: 0, warn: 0, fail: 0, total: findings.length };
  for (const f of findings) {
    if (f.level === 'OK') summary.ok++;
    else if (f.level === 'INFO') summary.info++;
    else if (f.level === 'WARN') summary.warn++;
    else if (f.level === 'FAIL') summary.fail++;
  }
  return { findings, summary };
}
