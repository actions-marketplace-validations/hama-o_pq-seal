import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import {
  MAX_ENV_FILE_SIZE,
  isBlankOrCommentEnvLine,
  parseEnvLine,
  unsealEnvContent,
} from './env.js';
import { verifyDigestSignature } from './signatures.js';

export const DANGEROUS_ENV_REGEX =
  /^(NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_[A-Z_]+|PATH|NODE_PATH|PYTHONPATH|PYTHONSTARTUP|RUBYOPT|PERL5OPT|BASH_ENV|ENV|IFS)$/i;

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
  const secretVars = parseEnvValues(plaintextContent);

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
    const child = spawn(command, args, {
      stdio: options.stdio || 'inherit',
      env: childEnv,
      shell: false,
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