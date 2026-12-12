import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  MAX_ENV_FILE_SIZE,
  isBlankOrCommentEnvLine,
  parseEnvLine,
  unsealEnvContent,
} from './env.js';
import { verifyDigestSignature } from './signatures.js';

export const DANGEROUS_ENV_REGEX =
  /^(LD_[A-Z0-9_]*|DYLD_[A-Z0-9_]*|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|PATH|PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|RUBYOPT|RUBYLIB|PERL5OPT|PERL5LIB|BASH_ENV|ENV|IFS|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_SSH_COMMAND|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|SSL_CERT_FILE)$/i;

const WIN_CMD_EXT_REGEX = /\.(cmd|bat)$/i;
export const WIN_CMD_META_REGEX = /[&|<>^"%!\r\n\0]/;

function resolveWindowsCmd(command, envPath) {
  if (/[\\/]/.test(command) || /^[A-Za-z]:/.test(command)) {
    return path.resolve(command);
  }
  const dirs = String(envPath || '')
    .split(';')
    .map((d) => d.trim().replace(/^"|"$/g, ''))
    .filter((d) => d && d !== '.' && d !== '.\\' && d !== './');
  for (const dir of dirs) {
    const candidate = path.join(dir, command);
    try {
      if (fsSync.statSync(candidate).isFile()) {
        return path.resolve(candidate);
      }
    } catch {
      // Ignore missing or inaccessible PATH entries
    }
  }
  throw new Error(
    `Windows .cmd/.bat command "${command}" was not found in PATH (refusing cmd.exe current-directory lookup). ` +
    'Pass an explicit path or invoke the underlying executable directly.'
  );
}

export function buildSpawnSpec(
  command,
  args = [],
  platform = process.platform,
  envPath = process.env.PATH || process.env.Path || ''
) {
  if (platform === 'win32' && WIN_CMD_EXT_REGEX.test(command)) {
    for (const token of [command, ...args]) {
      if (typeof token !== 'string' || WIN_CMD_META_REGEX.test(token)) {
        throw new Error(
          'Refusing to run Windows .cmd/.bat with shell metacharacters (& | < > ^ " % ! CR LF). ' +
          'Invoke the underlying executable directly (e.g. node) instead of a .cmd/.bat wrapper.'
        );
      }
    }
    const resolvedCmd = resolveWindowsCmd(command, envPath);
    if (WIN_CMD_META_REGEX.test(resolvedCmd)) {
      throw new Error(
        'Refusing to run Windows .cmd/.bat whose resolved path contains shell metacharacters (& | < > ^ " % ! CR LF).'
      );
    }
    const allTokens = [resolvedCmd, ...args];
    const cmdLine = allTokens.map((t) => (t === '' || /\s/.test(t) ? `"${t}"` : t)).join(' ');
    return {
      file: 'cmd.exe',
      args: ['/d', '/s', '/c', `"${cmdLine}"`],
      options: { windowsVerbatimArguments: true },
    };
  }
  return { file: command, args, options: {} };
}

function unquoteEnvValue(rawValue) {
  const trimmed = rawValue.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if (first === '"' && last === '"') {
      return trimmed
        .slice(1, -1)
        .replace(/\\([nrt"\\])/g, (_, ch) => {
          if (ch === 'n') return '\n';
          if (ch === 'r') return '\r';
          if (ch === 't') return '\t';
          return ch;
        });
    }
    if ((first === "'" && last === "'") || (first === '`' && last === '`')) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

export function parseEnvValues(plaintextContent) {
  const vars = Object.create(null);
  const lines = plaintextContent.split(/\r?\n/);
  for (const line of lines) {
    if (isBlankOrCommentEnvLine(line)) continue;
    const parsed = parseEnvLine(line);
    if (!parsed) continue;
    vars[parsed.keyName] = unquoteEnvValue(parsed.rawValue);
  }
  return vars;
}

export async function runWithSealedEnv(inputPath, unlockedKeys, command, args = [], options = {}) {
  if (!command || typeof command !== 'string') {
    throw new Error('A target command is required after "--".');
  }
  const spawnSpec = buildSpawnSpec(command, args);
  const stat = await fs.stat(inputPath);
  if (stat.size > MAX_ENV_FILE_SIZE) {
    throw new Error(`Sealed env file "${inputPath}" exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }

  // Read once into memory so optional signature verification and decryption operate on the exact same bytes (TOCTOU-safe)
  const rawBytes = await fs.readFile(inputPath);
  if (options.verify) {
    const digest = crypto.createHash('sha256').update(rawBytes).digest();
    const vRes = verifyDigestSignature(
      digest,
      options.verify.sigEnvelope,
      options.verify.signerPubKey,
      options.verify.timeOptions || {}
    );
    if (!vRes.valid) {
      throw new Error(`Signature verification failed before run: ${vRes.reason}`);
    }
  }

  const sealedContent = rawBytes.toString('utf8');
  const { plaintextContent, decryptedCount, threshold } = unsealEnvContent(sealedContent, unlockedKeys);
  const allSecretVars = parseEnvValues(plaintextContent);
  let secretVars = allSecretVars;

  if (options.only !== undefined) {
    if (!Array.isArray(options.only) || options.only.length === 0) {
      throw new Error('Option --only requires at least one environment variable name.');
    }
    const requested = [];
    const seen = new Set();
    for (const rawKey of options.only) {
      const k = typeof rawKey === 'string' ? rawKey.trim() : '';
      if (!k) throw new Error('Option --only contains an empty variable name.');
      if (!seen.has(k)) {
        seen.add(k);
        requested.push(k);
      }
    }
    const missing = requested.filter((k) => !(k in allSecretVars));
    if (missing.length > 0) {
      throw new Error(`Requested --only key(s) not found in sealed .env: ${missing.join(', ')}.`);
    }
    secretVars = Object.create(null);
    for (const k of requested) {
      secretVars[k] = allSecretVars[k];
    }
  }

  if (!options.allowDangerousEnv) {
    const blocked = Object.keys(secretVars).filter((k) => DANGEROUS_ENV_REGEX.test(k));
    if (blocked.length > 0) {
      throw new Error(
        `Refusing to inject dangerous environment variable(s) from sealed .env: ${blocked.join(', ')}. ` +
        `Pass --allow-dangerous-env to override explicitly.`
      );
    }
  }

  const childEnv = { ...(options.baseEnv || process.env) };
  // Never leak custodian or share passphrases to the child process unless explicitly defined in the sealed .env
  delete childEnv.PQ_SEAL_PASSPHRASE;
  delete childEnv.PQ_SEAL_SHARE_PASSPHRASE;

  const override = options.override !== false;
  for (const [k, v] of Object.entries(secretVars)) {
    if (override || childEnv[k] === undefined) {
      childEnv[k] = v;
    }
  }

  return new Promise((resolve, reject) => {
    const child = spawn(spawnSpec.file, spawnSpec.args, {
      stdio: options.stdio || 'inherit',
      env: childEnv,
      shell: false,
      ...spawnSpec.options,
    });

    const onSigInt = () => child.kill('SIGINT');
    const onSigTerm = () => child.kill('SIGTERM');
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    const cleanup = () => {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    };

    child.once('error', (err) => {
      cleanup();
      reject(new Error(`Failed to spawn "${command}": ${err.message}`));
    });

    child.once('exit', (code, signal) => {
      cleanup();
      resolve({ code: code ?? (signal ? 1 : 0), signal, decryptedCount, threshold });
    });
  });
}