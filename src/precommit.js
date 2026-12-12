import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  ENV_HEADER_PREFIX,
  LEGACY_ENV_HEADER_PREFIX,
  MAX_ENV_FILE_SIZE,
  detectEnvHeaderLine,
  isBlankOrCommentEnvLine,
  parseEnvLine,
} from './env.js';

const SAFE_TEMPLATE_REGEX = /^\.env\.(example|sample|template|dist)$/i;
const MAX_SHARE_CHECK_SIZE = 256 * 1024;

export function classifyCommitPath(filePath) {
  const base = path.basename(String(filePath).replace(/\\/g, '/'));
  if (/\.priv\.json$/i.test(base)) return 'privkey';
  if (base.endsWith('.pqshare')) return 'share';
  if (SAFE_TEMPLATE_REGEX.test(base)) return null;
  if (base === '.env' || /^\.env\..+$/i.test(base) || /\.env(\.pqseal)?$/i.test(base)) {
    return 'env';
  }
  return null;
}

export function checkContentForCommit(filePath, contentBuffer) {
  const kind = classifyCommitPath(filePath);
  if (!kind) return null;
  if (kind === 'privkey') {
  return {
    file: filePath,
    reason: 'Private key file (*.priv.json) must not be committed to git.',
  };
}

  if (kind === 'share') {
    if (contentBuffer.length > MAX_SHARE_CHECK_SIZE) return null;
    try {
      const parsed = JSON.parse(contentBuffer.toString('utf8'));
      if (parsed && parsed.type === 'pq-seal-share') {
        return {
          file: filePath,
          reason: 'Unencrypted .pqshare file staged (protect with --protect or remove from git).',
        };
      }
    } catch {
      // Ignore non-JSON files
    }
    return null;
  }

  if (contentBuffer.length > MAX_ENV_FILE_SIZE) {
    return {
      file: filePath,
      reason: `Env file exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`,
    };
  }

  const lines = contentBuffer.toString('utf8').split(/\r?\n/);
  const detected = detectEnvHeaderLine(lines);
  if (!detected) {
    return {
      file: filePath,
      reason: 'Unsealed .env file (missing pq-seal-env header). Run "pq-seal seal-env" before committing.',
    };
  }

  for (let i = 0; i < lines.length; i++) {
    if (i === detected.index) continue;
    const line = lines[i];
    const trimmedStart = line.trimStart();
    if (trimmedStart.startsWith(ENV_HEADER_PREFIX) || trimmedStart.startsWith(LEGACY_ENV_HEADER_PREFIX)) {
      return {
        file: filePath,
        reason: `Duplicate pq-seal-env header on line ${i + 1}.`,
      };
    }
    if (isBlankOrCommentEnvLine(line)) continue;
    const parsed = parseEnvLine(line);
    if (!parsed) {
      return {
        file: filePath,
        reason: `Unrecognized or injected non-comment line on line ${i + 1}.`,
      };
    }
    if (!detected.encRegex.test(parsed.rawValue.trim())) {
      return {
        file: filePath,
        reason: `Unencrypted or malformed value for "${parsed.keyName}" on line ${i + 1}.`,
      };
    }
  }

  return null;
}

export function checkFilesForCommit(filePaths) {
  const violations = [];
  let checkedCount = 0;

  for (const filePath of filePaths) {
    const kind = classifyCommitPath(filePath);
    if (!kind) continue;
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      continue;
    }
    if (!stat.isFile()) continue;
    checkedCount++;

    if (kind === 'env' && stat.size > MAX_ENV_FILE_SIZE) {
      violations.push({
        file: filePath,
        reason: `Env file exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`,
      });
      continue;
    }

    const buf = fs.readFileSync(filePath);
    const v = checkContentForCommit(filePath, buf);
    if (v) violations.push(v);
  }

  return { ok: violations.length === 0, checkedCount, violations };
}

export function checkStagedGitFiles(cwd = process.cwd()) {
  let stagedRaw;
  try {
    stagedRaw = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    throw new Error(`Failed to inspect git staged files (are you inside a git repository?): ${err.message}`);
  }

  const stagedPaths = stagedRaw.split('\0').filter(Boolean);
  const violations = [];
  let checkedCount = 0;

  for (const relPath of stagedPaths) {
    const kind = classifyCommitPath(relPath);
    if (!kind) continue;
    checkedCount++;

    let blob;
    try {
      blob = execFileSync('git', ['cat-file', 'blob', `:${relPath}`], {
        cwd,
        maxBuffer: MAX_ENV_FILE_SIZE + 4096,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      if (err.code === 'ENOBUFS') {
        violations.push({
          file: relPath,
          reason: `Staged file exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`,
        });
        continue;
      }
      throw new Error(`Failed to read staged blob for "${relPath}": ${err.message}`);
    }

    const v = checkContentForCommit(relPath, blob);
    if (v) violations.push(v);
  }

  return { ok: violations.length === 0, checkedCount, violations };
}

export function installPreCommitHook(cwd = process.cwd(), { force = false } = {}) {
  let gitDir;
  try {
    gitDir = execFileSync('git', ['rev-parse', '--git-dir'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    throw new Error('Cannot install pre-commit hook: current directory is not a git repository.');
  }

  const hooksDir = path.resolve(cwd, gitDir, 'hooks');
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, 'pre-commit');

  if (!force && fs.existsSync(hookPath)) {
    throw new Error(`Refusing to overwrite existing git hook "${hookPath}". Pass --force to overwrite.`);
  }

  const script = [
    '#!/bin/sh',
    '# Installed by pq-seal pre-commit --install',
    'if command -v pq-seal >/dev/null 2>&1; then',
    '  exec pq-seal pre-commit',
    'else',
    '  exec npx --no-install pq-seal pre-commit',
    'fi',
    '',
  ].join('\n');

  fs.writeFileSync(hookPath, script, { encoding: 'utf8', mode: 0o755, flag: force ? 'w' : 'wx' });
  return hookPath;
}