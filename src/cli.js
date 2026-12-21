#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptStream,
  decryptStream,
  runWithSealedEnv,
  encryptFileStream,
  decryptFileStream,
  generateSigningKeypair,
  unlockSigningKey,
  hashFileStream,
  signFileStream,
  verifyFileStream,
  sealEnvContent,
  unsealEnvContent,
  unsealEnvFile,
  rotateFileStream,
  rotateEnvFile,
  inspectFile,
  computePublicKeyFingerprint,
  matchesFingerprint,
  parseDurationMs,
  unwrapShareFromFile,
  verifyShareForFile,
  combineSharesAndDecryptFile,
  decryptShareEnvelope,
  checkFilesForCommit,
  installPreCommitHook,
  checkStagedGitFiles,
  MAX_ENV_FILE_SIZE,
} from './crypto.js';
import {
  CONFIG_FILENAME,
  loadProjectConfig,
  resolveEnvConfigOverrides,
  validateProjectConfig,
} from './config.js';
import { runDoctor } from './doctor.js';

const BOOLEAN_FLAGS = new Set(['in-place', 'help', 'version', 'json', 'force', 'no-override', 'protect', 'install', 'allow-dangerous-env', 'trust-config', 'allow-empty', 'strict']);
const MIN_PASSPHRASE_LENGTH = 8;

function assertInputFileExists(inputPath, label = 'Input file') {
  if (!inputPath || inputPath === '-') return;
  let stat;
  try {
    stat = fs.statSync(inputPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`${label} not found: "${inputPath}".`);
    }
    throw err;
  }
  if (!stat.isFile()) {
    throw new Error(`${label} is not a regular file: "${inputPath}".`);
  }
}

function assertOutputPathAvailable(outputPath, force = false) {
  if (outputPath === '-' || force) return;
  if (fs.existsSync(outputPath)) {
    throw new Error(`Refusing to overwrite existing file "${outputPath}". Pass --force to overwrite.`);
  }
}

async function peekNonEmptyStdin(readable, allowEmpty = false) {
  const iter = readable[Symbol.asyncIterator]();
  while (true) {
    const { value, done } = await iter.next();
    if (done) {
      if (!allowEmpty) {
        throw new Error('Empty input from stdin (0 bytes). Refusing to seal empty stream. Use --allow-empty to allow.');
      }
      return Readable.from([]);
    }
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
    if (buf.length > 0) {
      return Readable.from((async function* () {
        yield buf;
        while (true) {
          const next = await iter.next();
          if (next.done) break;
          yield next.value;
        }
      })());
    }
  }
}
const MAX_JSON_FILE_SIZE = 256 * 1024; // 256 KiB cap for key and signature JSON files
const PKG_VERSION = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;

function showHelp() {
  console.log(`
pq-seal v${PKG_VERSION} — Post-Quantum Threshold Secret Sealing, Key Rotation & .env Encryption

Usage:
  pq-seal keygen <prefix> [--id <name>] [--passphrase-file <file>]
  pq-seal keygen-sign <prefix> [--id <name>] [--passphrase-file <file>]
  pq-seal encrypt <file|-> <pubKey1[,pubKey2,...]> <out.pqseal|-> [--threshold <M>] [--sign <signPriv> [--sign-passphrase-file <file>]] [--allow-empty]
  pq-seal decrypt <file.pqseal|-> <privKey1[,privKey2,...]> <out|-> [--passphrase-file <f1[,f2,...]>] [--verify <signPub> [--sig <file.pqsig>] [--max-age <dur>] [--min-signed-at <ISO>]]
  pq-seal rotate <in.pqseal> <oldPrivKeys> <newPubKeys> [out.pqseal] [--threshold <M>] [--passphrase-file <f1[,f2,...]>] [--in-place]
  pq-seal seal-env <.env|-> <pubKey1[,pubKey2,...]> <out.env.pqseal|-> [--threshold <M>] [--allow-empty]
  pq-seal unseal-env <in.env.pqseal|-> <privKey1[,privKey2,...]> <out.env|-> [--passphrase-file <f1[,f2,...]>]
  pq-seal rotate-env <in.env.pqseal> <oldPrivKeys> <newPubKeys> [out.env.pqseal] [--threshold <M>] [--passphrase-file <f1[,f2,...]>] [--in-place]
  pq-seal sign <file> <signPrivKey> [out.pqsig] [--passphrase-file <file>]
  pq-seal verify <file> <sig.pqsig> <signPubKey> [--expect-fp <sha256>] [--max-age <dur>] [--min-signed-at <ISO>]
  pq-seal inspect <file> [--json]
  pq-seal fingerprint <pubKey1[,pubKey2,...]> [--json]
  pq-seal unwrap-share <file.pqseal|env.pqseal> <privKey> <out.pqshare> [--passphrase-file <file>] [--expect-sha256 <sha256>] [--protect | --share-passphrase-file <file>] [--force]
  pq-seal verify-share <file.pqseal|env.pqseal> <privKey> [--passphrase-file <file>] [--expect-sha256 <sha256>]
  pq-seal combine <file.pqseal|env.pqseal> <share1,share2[,...]> <out> [--share-passphrase-file <f1[,f2,...]>] [--force]
  pq-seal run <in.env.pqseal> <privKey1[,privKey2,...]> [--passphrase-file <f1[,f2,...]>] [--verify <signPub> [--sig <file.pqsig>]] [--only <K1,K2>] [--no-override] [--allow-dangerous-env] -- <cmd> [args...]
  pq-seal pre-commit [file1 file2...] [--install [--force]]
  pq-seal init [--env <.env.pqseal>] [-k <privKey>] [--pub-key <pubKey>] [--expect-fp <fp>] [--threshold <M>] [--force]
  pq-seal doctor [dir] [--json] [--strict]

  Key verification:
  Use --expect-fp <fp1[,fp2,...]> with encrypt, seal-env, rotate, rotate-env, verify, or decrypt --verify
  to pin recipient/signer public key SHA-256 fingerprints before use.

Passphrase input (recommended order):
  1. Interactive hidden prompt (default when no passphrase option is given)
  2. --passphrase-file <path> (automation; requires chmod 600 on Unix; strips one trailing newline only)
  3. PQ_SEAL_PASSPHRASE environment variable (CI environments)
  4. --passphrase <pass> / --sign-passphrase <pass> (discouraged for sensitive secrets: may leak in shell history/process lists)

Piping (stdin/stdout):
  Use "-" as input or output in encrypt, decrypt, seal-env, and unseal-env.
  Status messages are routed to stderr when writing to stdout ("-").
  When reading input from "-", passphrases must come from --passphrase-file or PQ_SEAL_PASSPHRASE.

List flags & PowerShell:
  Repeatable flags can replace comma lists: -k/--key, --old-key, --new-key, -s/--share,
  --passphrase-file, --share-passphrase-file, --expect-fp, and --only.
  Example: pq-seal encrypt in.txt out.pqseal -k a.pub.json -k b.pub.json --threshold 2
  PowerShell note: quote comma lists ("a.pub.json,b.pub.json") and quote "--" in run
  (pq-seal run .env.pqseal -k a.priv.json "--" node app.js), or use repeatable flags.

Options:
  --force         Overwrite existing output files (refused by default)
  --allow-empty   Allow sealing 0-byte stdin (encrypt -) or 0-variable .env (seal-env)
  -v, --version   Show version
  -h, --help      Show this help message
`);
}
function sanitizeTerminalText(value) {
  return String(value ?? '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
}
function logInfo(msg, toStderr = false) {
  if (toStderr) {
    process.stderr.write(`${msg}\n`);
  } else {
    console.log(msg);
  }
}

const REPEATABLE_FLAGS = new Set([
  'key',
  'pub-key',
  'old-key',
  'new-key',
  'share',
  'passphrase-file',
  'share-passphrase-file',
  'expect-fp',
  'only',
]);

function splitListArg(value) {
  if (value === undefined || value === null) return [];
  const items = Array.isArray(value) ? value : [value];
  return items
    .flatMap((item) => String(item).split(','))
    .map((s) => s.trim())
    .filter(Boolean);
}

function setFlagValue(flags, name, value) {
  if (REPEATABLE_FLAGS.has(name) && flags[name] !== undefined) {
    if (Array.isArray(flags[name])) {
      flags[name].push(value);
    } else {
      flags[name] = [flags[name], value];
    }
  } else {
    flags[name] = value;
  }
}

function parseFlags(rawArgs) {
  const positional = [];
  const flags = {};
  let passthrough = [];
  for (let i = 0; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg === '--') {
      passthrough = rawArgs.slice(i + 1);
      break;
    }
    if (arg === '-') {
      positional.push(arg);
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else if (arg === '-k' || arg === '-s') {
      const name = arg === '-k' ? 'key' : 'share';
      if (i + 1 >= rawArgs.length) {
        throw new Error(`Missing value for flag "${arg}".`);
      }
      setFlagValue(flags, name, rawArgs[i + 1]);
      i++;
    } else if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (BOOLEAN_FLAGS.has(name)) {
        flags[name] = true;
      } else {
        if (i + 1 >= rawArgs.length) {
          throw new Error(`Missing value for flag "--${name}".`);
        }
        setFlagValue(flags, name, rawArgs[i + 1]);
        i++;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, passthrough };
}

// Incremental non-TTY stdin line reader (never echoes back and supports multiple sequential prompts)
let stdinBuffer = '';
let stdinEnded = false;
let stdinWaiter = null;
let stdinListenerAttached = false;

function flushPipedStdinWaiter() {
  if (!stdinWaiter) return;
  const nlIndex = stdinBuffer.indexOf('\n');
  if (nlIndex !== -1) {
    let line = stdinBuffer.slice(0, nlIndex);
    if (line.endsWith('\r')) line = line.slice(0, -1);
    stdinBuffer = stdinBuffer.slice(nlIndex + 1);
    const { resolve } = stdinWaiter;
    stdinWaiter = null;
    if (!stdinEnded) process.stdin.pause();
    resolve(line);
  } else if (stdinEnded) {
    let line = stdinBuffer;
    if (line.endsWith('\r')) line = line.slice(0, -1);
    stdinBuffer = '';
    const { resolve } = stdinWaiter;
    stdinWaiter = null;
    resolve(line);
  }
}

function attachPipedStdinListener() {
  if (stdinListenerAttached) return;
  stdinListenerAttached = true;
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    stdinBuffer += chunk;
    flushPipedStdinWaiter();
  });
  process.stdin.on('end', () => {
    stdinEnded = true;
    flushPipedStdinWaiter();
  });
}

function readPipedLine() {
  attachPipedStdinListener();
  return new Promise((resolve) => {
    stdinWaiter = { resolve };
    if (stdinBuffer.includes('\n') || stdinEnded) {
      flushPipedStdinWaiter();
    } else {
      process.stdin.resume();
    }
  });
}

async function readStdinUtf8(maxBytes = MAX_ENV_FILE_SIZE) {
  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of process.stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > maxBytes) {
      throw new Error(`stdin input exceeds maximum allowed size (${maxBytes} bytes).`);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readBoundedEnvFile(filePath) {
  const stat = await fs.promises.stat(filePath);
  if (stat.size > MAX_ENV_FILE_SIZE) {
    throw new Error(`Env file "${filePath}" (${stat.size} bytes) exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  return fs.promises.readFile(filePath, 'utf8');
}

function readBoundedJsonFile(filePath, label = 'JSON file', { warnPermissions = false } = {}) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    throw new Error(`Cannot access ${label} "${filePath}": ${err.code || err.message}`);
  }
  if (!stat.isFile()) {
    throw new Error(`${label} path "${filePath}" is not a regular file.`);
  }
  if (stat.size === 0 || stat.size > MAX_JSON_FILE_SIZE) {
    throw new Error(
      `${label} "${filePath}" size (${stat.size} bytes) exceeds safe bounds [1..${MAX_JSON_FILE_SIZE}].`
    );
  }
  if (warnPermissions && process.platform !== 'win32') {
    const mode = stat.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      process.stderr.write(
        `[!] Warning: Private key file "${filePath}" has overly broad permissions (0${mode.toString(8)}). ` +
        `Recommended: chmod 600 "${filePath}".\n`
      );
    }
  }
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    throw new Error(`Malformed JSON in ${label} "${filePath}".`);
  }
}

function verifyExpectedFingerprints(pubKeys, expectFpFlag) {
  if (expectFpFlag === undefined) return;
  const expectedList = splitListArg(expectFpFlag);
  if (expectedList.length !== pubKeys.length) {
    throw new Error(
      `Expected ${pubKeys.length} fingerprint(s) in --expect-fp to match ${pubKeys.length} public key(s), got ${expectedList.length}.`
    );
  }
  for (let i = 0; i < pubKeys.length; i++) {
    const actual = computePublicKeyFingerprint(pubKeys[i]);
    if (!matchesFingerprint(actual.hex, expectedList[i])) {
      throw new Error(
        `Public key fingerprint mismatch for "${sanitizeTerminalText(actual.id)}": ` +
        `got ${actual.fingerprint}, expected ${expectedList[i]}.`
      );
    }
  }
}

function formatRecipientSummary(pubKeys) {
  return pubKeys
    .map((k) => {
      const fp = computePublicKeyFingerprint(k);
      return `${sanitizeTerminalText(fp.id)} (${fp.short})`;
    })
    .join(', ');
}

function writeStdoutUtf8(text) {
  return new Promise((resolve, reject) => {
    process.stdout.write(text, 'utf8', (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

async function writeAtomicTextFile(outputPath, content, mode) {
  const resolved = path.resolve(outputPath);
  const tempPath = path.join(
    path.dirname(resolved),
    `.${path.basename(resolved)}.tmp-${crypto.randomBytes(6).toString('hex')}`
  );
  const writeOpts = mode !== undefined
    ? { encoding: 'utf8', mode, flag: 'wx' }
    : { encoding: 'utf8', flag: 'wx' };
  try {
    await fs.promises.writeFile(tempPath, content, writeOpts);
    await fs.promises.rename(tempPath, outputPath);
  } catch (err) {
    await fs.promises.unlink(tempPath).catch(() => {});
    throw err;
  }
}

async function writeWithAtomicStream(outputPath, mode, streamFn) {
  const resolved = path.resolve(outputPath);
  const tempPath = path.join(
    path.dirname(resolved),
    `.${path.basename(resolved)}.tmp-${crypto.randomBytes(6).toString('hex')}`
  );
  const streamOpts = mode !== undefined ? { flags: 'wx', mode } : { flags: 'wx' };
  const ws = fs.createWriteStream(tempPath, streamOpts);
  const closed = new Promise((resolve, reject) => {
    ws.once('error', reject);
    ws.once('close', resolve);
  });
  let success = false;
  try {
    const res = await streamFn(ws);
    ws.end();
    await closed;
    await fs.promises.rename(tempPath, outputPath);
    success = true;
    return res;
  } finally {
    if (!success) {
      ws.destroy();
      await closed.catch(() => {});
      await fs.promises.unlink(tempPath).catch(() => {});
    }
  }
}

function askPassphrase(promptText) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    process.stderr.write(promptText);
    return readPipedLine();
  }

  return new Promise((resolve) => {
    process.stderr.write(promptText);
    const chars = [];
    const wasRaw = Boolean(process.stdin.isRaw);
    process.stdin.setRawMode(true);
    process.stdin.resume();

    const cleanup = () => {
      process.stdin.removeListener('data', onData);
      process.stdin.setRawMode(wasRaw);
      process.stdin.pause();
    };

    const onData = (chunk) => {
      const input = chunk.toString('utf8');
      if (input.startsWith('\u001b')) return;

      for (const ch of input) {
        if (ch === '\u0003') {
          cleanup();
          process.stderr.write('\n');
          process.exit(130);
        }
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          cleanup();
          process.stderr.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (ch === '\u0008' || ch === '\u007f') {
          if (chars.length > 0) chars.pop();
          continue;
        }
        if (ch >= ' ' || ch.codePointAt(0) > 0x7f) {
          chars.push(ch);
        }
      }
    };

    process.stdin.on('data', onData);
  });
}

function readPassphraseFile(filePath) {
  if (!filePath || typeof filePath !== 'string') {
    throw new Error('Passphrase file path cannot be empty.');
  }

  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    throw new Error(`Cannot access passphrase file "${filePath}": ${err.code || 'read error'}.`);
  }

  if (!stat.isFile()) {
    throw new Error(`Passphrase path "${filePath}" is not a regular file.`);
  }

  if (process.platform !== 'win32') {
    const mode = stat.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(
        `Insecure permissions (0${mode.toString(8)}) on passphrase file "${filePath}". ` +
        `Restrict permissions to owner-only (chmod 600) before using it.`
      );
    }
  }

  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read passphrase file "${filePath}": ${err.code || 'read error'}.`);
  }

  // Strip ONLY one trailing newline (\r\n or \n); never trim spaces in passphrases.
  const passphrase = raw.replace(/\r?\n$/, '');
  if (passphrase.length === 0) {
    throw new Error(`Passphrase file "${filePath}" is empty.`);
  }
  return passphrase;
}

async function resolveSinglePassphrase(
  passFlag,
  passFileFlag,
  promptText,
  passFlagName = '--passphrase',
  passFileFlagName = '--passphrase-file',
  stdinInUse = false,
  { confirmPromptText = null, minLength = 0 } = {}
) {
  if (passFlag !== undefined && passFileFlag !== undefined) {
    throw new Error(`Cannot specify both ${passFlagName} and ${passFileFlagName}.`);
  }
  if (passFileFlag !== undefined) {
    if (Array.isArray(passFileFlag)) {
      throw new Error(`${passFileFlagName} may only be specified once for this command.`);
    }
    return readPassphraseFile(passFileFlag);
  }
  if (passFlag !== undefined) {
    return passFlag;
  }
  if (process.env.PQ_SEAL_PASSPHRASE) {
    return process.env.PQ_SEAL_PASSPHRASE;
  }
  if (stdinInUse) {
    throw new Error(
      `Cannot prompt for passphrase on stdin while reading input from "-". ` +
      `Use ${passFileFlagName} or PQ_SEAL_PASSPHRASE.`
    );
  }
  const passphrase = await askPassphrase(promptText);
  if (minLength > 0 && passphrase.length < minLength) {
    throw new Error(`Passphrase must be at least ${minLength} characters long.`);
  }
  if (confirmPromptText && process.stdin.isTTY && typeof process.stdin.setRawMode === 'function') {
    const confirm = await askPassphrase(confirmPromptText);
    if (passphrase !== confirm) {
      throw new Error('Passphrases do not match.');
    }
  }
  return passphrase;
}

async function unlockCustodianKeys(privKeysArg, flags, { stdinInUse = false } = {}) {
  if (flags.passphrase !== undefined && flags['passphrase-file'] !== undefined) {
    throw new Error('Cannot specify both --passphrase and --passphrase-file.');
  }

  const privKeyPaths = splitListArg(privKeysArg);
  if (privKeyPaths.length === 0) {
    throw new Error('At least one private key path is required.');
  }
  const encryptedPrivs = privKeyPaths.map((p) =>
    readBoundedJsonFile(p, 'private key file', { warnPermissions: true })
  );

  const flagPassFiles = splitListArg(flags['passphrase-file']);
  if (flags['passphrase-file'] !== undefined && flagPassFiles.length === 0) {
    throw new Error('Passphrase file path cannot be empty.');
  }
  if (flagPassFiles.length > 1 && flagPassFiles.length !== encryptedPrivs.length) {
    throw new Error(
      `Expected 1 or ${encryptedPrivs.length} passphrase file(s) for ${encryptedPrivs.length} private key(s), got ${flagPassFiles.length}.`
    );
  }
  const loadedFilePasses = flagPassFiles.map((filePath) => readPassphraseFile(filePath));

  const flagPasses = flags.passphrase !== undefined ? flags.passphrase.split(',') : [];
  if (flagPasses.length > 1 && flagPasses.length !== encryptedPrivs.length) {
    throw new Error(
      `Expected 1 or ${encryptedPrivs.length} passphrase(s) for ${encryptedPrivs.length} private key(s), got ${flagPasses.length}.`
    );
  }

  const unlockedKeys = [];

  for (let i = 0; i < encryptedPrivs.length; i++) {
    const encKey = encryptedPrivs[i];
    const keyLabel = encKey.id || privKeyPaths[i];
    let pass;

    if (loadedFilePasses.length > 0) {
      pass = loadedFilePasses.length === 1 ? loadedFilePasses[0] : loadedFilePasses[i];
    } else if (flagPasses.length > 0) {
      pass = flagPasses.length === 1 ? flagPasses[0] : flagPasses[i];
    } else if (process.env.PQ_SEAL_PASSPHRASE) {
      pass = process.env.PQ_SEAL_PASSPHRASE;
    } else if (stdinInUse) {
      throw new Error(
        `Cannot prompt for passphrase on stdin while reading input from "-". ` +
        `Use --passphrase-file or PQ_SEAL_PASSPHRASE.`
      );
    } else {
      pass = await askPassphrase(`Enter passphrase for custodian "${keyLabel}": `);
    }

    unlockedKeys.push(unlockPrivateKey(encKey, pass));
  }
  return unlockedKeys;
}

function assertKeypairPathsAvailable(pubPath, privPath) {
  if (fs.existsSync(privPath)) {
    throw new Error(`Refusing to overwrite existing private key file "${privPath}". Remove or rename it first.`);
  }
  if (fs.existsSync(pubPath)) {
    throw new Error(`Refusing to overwrite existing public key file "${pubPath}". Remove or rename it first.`);
  }
}

function writeKeypairFiles(pubPath, pubObj, privPath, privObj) {
  assertKeypairPathsAvailable(pubPath, privPath);
  let privWritten = false;
  try {
    fs.writeFileSync(privPath, JSON.stringify(privObj, null, 2), { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    privWritten = true;
    fs.writeFileSync(pubPath, JSON.stringify(pubObj, null, 2), { encoding: 'utf8', mode: 0o644, flag: 'wx' });
  } catch (err) {
    if (privWritten) {
      try {
        fs.unlinkSync(privPath);
      } catch {
        // Best-effort cleanup to avoid leaving orphaned key files
      }
    }
    if (err.code === 'EEXIST') {
      throw new Error(`Refusing to overwrite existing key file "${err.path || privPath}".`);
    }
    throw err;
  }
}

function loadPublicKeys(pubKeysArg) {
  const paths = splitListArg(pubKeysArg);
  if (paths.length === 0) {
    throw new Error('At least one public key path is required.');
  }
  return paths.map((p) => readBoundedJsonFile(p, 'public key file'));
}
async function resolveShareProtectPassphrase(flags, custodianId) {
  if (flags['share-passphrase'] !== undefined && flags['share-passphrase-file'] !== undefined) {
    throw new Error('Cannot specify both --share-passphrase and --share-passphrase-file.');
  }
  if (flags['share-passphrase-file'] !== undefined) {
    if (Array.isArray(flags['share-passphrase-file'])) {
      throw new Error('--share-passphrase-file may only be specified once for unwrap-share.');
    }
    return readPassphraseFile(flags['share-passphrase-file']);
  }
  if (flags['share-passphrase'] !== undefined) {
    return flags['share-passphrase'];
  }
  if (flags.protect) {
    if (process.env.PQ_SEAL_SHARE_PASSPHRASE) return process.env.PQ_SEAL_SHARE_PASSPHRASE;
    return askPassphrase(`Enter passphrase to protect share for "${custodianId}": `);
  }
  return undefined;
}

async function unlockShareEnvelopes(shareEnvelopes, flags) {
  if (flags['share-passphrase'] !== undefined && flags['share-passphrase-file'] !== undefined) {
    throw new Error('Cannot specify both --share-passphrase and --share-passphrase-file.');
  }
  const encryptedCount = shareEnvelopes.filter((e) => e?.type === 'pq-seal-share-encrypted').length;
  if (encryptedCount === 0) return shareEnvelopes;

  const fileList = splitListArg(flags['share-passphrase-file']);
  if (fileList.length > 1 && fileList.length !== encryptedCount) {
    throw new Error(`Expected 1 or ${encryptedCount} --share-passphrase-file(s), got ${fileList.length}.`);
  }
  const loadedFilePasses = fileList.map((p) => readPassphraseFile(p));

  const rawPasses = flags['share-passphrase'] !== undefined ? flags['share-passphrase'].split(',') : [];
  if (rawPasses.length > 1 && rawPasses.length !== encryptedCount) {
    throw new Error(`Expected 1 or ${encryptedCount} --share-passphrase value(s), got ${rawPasses.length}.`);
  }

  let encIdx = 0;
  const out = [];
  for (const env of shareEnvelopes) {
    if (env?.type !== 'pq-seal-share-encrypted') {
      out.push(env);
      continue;
    }
    let pass;
    if (loadedFilePasses.length > 0) {
      pass = loadedFilePasses.length === 1 ? loadedFilePasses[0] : loadedFilePasses[encIdx];
    } else if (rawPasses.length > 0) {
      pass = rawPasses.length === 1 ? rawPasses[0] : rawPasses[encIdx];
    } else if (process.env.PQ_SEAL_SHARE_PASSPHRASE) {
      pass = process.env.PQ_SEAL_SHARE_PASSPHRASE;
    } else {
      pass = await askPassphrase(`Enter passphrase to unlock share for "${env.custodianId || 'unknown'}": `);
    }
    encIdx++;
    out.push(decryptShareEnvelope(env, pass));
  }
  return out;
}
function buildVerifyTimeOptions(flags) {
  const opts = {};
  if (flags['max-age'] !== undefined) opts.maxAgeMs = parseDurationMs(flags['max-age']);
  if (flags['min-signed-at'] !== undefined) opts.minSignedAt = flags['min-signed-at'];
  return opts;
}
function requireArgs(command, requiredArgs, usage) {
  for (const [name, value] of requiredArgs) {
    if (!value) {
      throw new Error(
        `Missing ${name} for ${command}.\n` +
        `Usage: ${usage}\n` +
        'Run "pq-seal --help" for full usage.'
      );
    }
  }
}

async function main() {
  const [, , command, ...rest] = process.argv;

  try {
    if (command === '--version' || command === '-v') {
      console.log(`pq-seal v${PKG_VERSION}`);
      return;
    }
    if (!command || command === '--help' || command === '-h') {
      showHelp();
      return;
    }

    const { positional, flags, passthrough } = parseFlags(rest);
    if (flags.version) {
      console.log(`pq-seal v${PKG_VERSION}`);
      return;
    }
    if (flags.help) {
      showHelp();
      return;
    }

    const envCfg = resolveEnvConfigOverrides(process.env);
    const CONFIG_COMMANDS = new Set(['run', 'seal-env', 'encrypt']);
    const projectCfg = CONFIG_COMMANDS.has(command) ? loadProjectConfig(process.cwd()) : null;
    const resolveCfg = (cliVal, envVal, cfgVal, fallback) => {
      if (cliVal !== undefined) return cliVal;
      if (envVal !== undefined) return envVal;
      if (cfgVal !== undefined) return cfgVal;
      return fallback;
    };

    if (command === 'init') {
      const configPath = path.join(process.cwd(), CONFIG_FILENAME);
      assertOutputPathAvailable(configPath, flags.force);
      const draft = {};
      draft.envFile = flags.env || '.env.pqseal';
      if (flags.key !== undefined) draft.keys = splitListArg(flags.key);
      if (flags['pub-key'] !== undefined) draft.pubKeys = splitListArg(flags['pub-key']);
      if (flags['expect-fp'] !== undefined) draft.expectFp = splitListArg(flags['expect-fp']);
      if (flags.threshold !== undefined) {
        const parsedT = Number.parseInt(flags.threshold, 10);
        if (!Number.isInteger(parsedT) || String(parsedT) !== String(flags.threshold).trim()) {
          throw new Error('Invalid --threshold value: must be an integer between 1 and 255.');
        }
        draft.threshold = parsedT;
      }
      const validated = validateProjectConfig(draft, process.cwd());
      const outObj = {};
      for (const k of ['envFile', 'keys', 'pubKeys', 'expectFp', 'threshold']) {
        if (validated[k] !== undefined) outObj[k] = validated[k];
      }
      await writeAtomicTextFile(configPath, `${JSON.stringify(outObj, null, 2)}\n`, 0o644);
      console.log(`[+] Initialized project config -> ${CONFIG_FILENAME}`);
      return;
    }

    if (command === 'keygen') {
      const prefix = positional[0] || 'identity';
      const id = flags.id || prefix;
      const pubPath = `${prefix}.pub.json`;
      const privPath = `${prefix}.priv.json`;
      assertKeypairPathsAvailable(pubPath, privPath);

      const passphrase = await resolveSinglePassphrase(
        flags.passphrase,
        flags['passphrase-file'],
        `Enter passphrase to protect key "${id}": `,
        '--passphrase',
        '--passphrase-file',
        false,
        {
          confirmPromptText: `Confirm passphrase for key "${id}": `,
          minLength: MIN_PASSPHRASE_LENGTH,
        }
      );
      if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
        throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`);
      }
      const { publicKey, privateKey } = generateHybridKeypair(id, passphrase);
      writeKeypairFiles(pubPath, publicKey, privPath, privateKey);
      console.log(`[+] Generated hybrid KEM keypair (id="${id}"): ${pubPath} & ${privPath}`);
    } else if (command === 'keygen-sign') {
      const prefix = positional[0] || 'signer';
      const id = flags.id || prefix;
      const pubPath = `${prefix}.sign.pub.json`;
      const privPath = `${prefix}.sign.priv.json`;
      assertKeypairPathsAvailable(pubPath, privPath);

      const passphrase = await resolveSinglePassphrase(
        flags.passphrase,
        flags['passphrase-file'],
        `Enter passphrase to protect signing key "${id}": `,
        '--passphrase',
        '--passphrase-file',
        false,
        {
          confirmPromptText: `Confirm passphrase for signing key "${id}": `,
          minLength: MIN_PASSPHRASE_LENGTH,
        }
      );
      if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
        throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`);
      }
      const { publicKey, privateKey } = generateSigningKeypair(id, passphrase);
      writeKeypairFiles(pubPath, publicKey, privPath, privateKey);
      console.log(`[+] Generated hybrid signing keypair (ML-DSA-65 + Ed25519, id="${id}"): ${pubPath} & ${privPath}`);
    } else if (command === 'encrypt') {
      let inputFile, pubKeysArg, outputFile;
      if (flags.key !== undefined) {
        if (positional.length > 2) throw new Error('Cannot specify both positional <pubKeys> and -k/--key.');
        [inputFile, outputFile] = positional;
        pubKeysArg = flags.key;
      } else {
        [inputFile, pubKeysArg, outputFile] = positional;
      }
      requireArgs(
        'encrypt',
        [['<input>', inputFile], ['<pubKeys>', pubKeysArg], ['<output>', outputFile]],
        'pq-seal encrypt <input> <pubKeys> <output> [--threshold <M>] [--sign <signPriv>] [--expect-fp <fp>] [--force]'
      );
      const fromStdin = inputFile === '-';
      const toStdout = outputFile === '-';
      assertOutputPathAvailable(outputFile, flags.force);
      if (toStdout && flags.sign) {
        throw new Error('Cannot use --sign when writing ciphertext to stdout ("-").');
      }
      const pubKeys = loadPublicKeys(pubKeysArg);
      const expectFpFromConfig = flags['expect-fp'] === undefined && envCfg.expectFp === undefined && projectCfg?.expectFp !== undefined;
      if (expectFpFromConfig) {
        console.error('[!] Note: Using expectFp from .pqseal.json (convenience check only; use --expect-fp on CLI/CI for out-of-band pinning).');
      }
      const effectiveExpectFp = resolveCfg(flags['expect-fp'], envCfg.expectFp, projectCfg?.expectFp, undefined);
      verifyExpectedFingerprints(pubKeys, effectiveExpectFp);
      const threshold = resolveCfg(
        flags.threshold !== undefined ? Number(flags.threshold) : undefined,
        envCfg.threshold,
        projectCfg?.threshold,
        undefined
      );
      let res;

      if (!fromStdin && !toStdout) {
        res = await encryptFileStream(inputFile, outputFile, pubKeys, { threshold });
      } else if (fromStdin && toStdout) {
        const stdinStream = await peekNonEmptyStdin(process.stdin, Boolean(flags['allow-empty']));
        res = await encryptStream(stdinStream, process.stdout, pubKeys, { threshold });
      } else if (fromStdin) {
        const stdinStream = await peekNonEmptyStdin(process.stdin, Boolean(flags['allow-empty']));
        res = await writeWithAtomicStream(outputFile, 0o600, (ws) =>
          encryptStream(stdinStream, ws, pubKeys, { threshold })
        );
      } else {
        const rs = fs.createReadStream(inputFile);
        res = await encryptStream(rs, process.stdout, pubKeys, { threshold });
      }

      const ids = formatRecipientSummary(pubKeys);
      logInfo(
        `[+] Sealed ${inputFile} (${res.bytesEncrypted} bytes, ${res.chunks} chunks) with ${res.threshold.m}-of-${res.threshold.n} [${ids}] -> ${outputFile}`,
        toStdout
      );

      if (flags.sign) {
        const encSignPriv = readBoundedJsonFile(flags.sign, 'signing private key file', { warnPermissions: true });
        const signPass = await resolveSinglePassphrase(
          flags['sign-passphrase'],
          flags['sign-passphrase-file'],
          `Enter passphrase for signing key "${encSignPriv.id}": `,
          '--sign-passphrase',
          '--sign-passphrase-file',
          fromStdin
        );
        const unlockedSign = unlockSigningKey(encSignPriv, signPass);
        const sigEnvelope = await signFileStream(outputFile, unlockedSign);
        const sigOut = `${outputFile}.pqsig`;
        assertOutputPathAvailable(sigOut, flags.force);
        fs.writeFileSync(sigOut, JSON.stringify(sigEnvelope, null, 2));
        console.log(`[+] Signed ${outputFile} (ML-DSA-65 + Ed25519) -> ${sigOut}`);
      }
    } else if (command === 'decrypt') {
      let inputFile, privKeysArg, outputFile;
      if (flags.key !== undefined) {
        if (positional.length > 2) throw new Error('Cannot specify both positional <privKeys> and -k/--key.');
        [inputFile, outputFile] = positional;
        privKeysArg = flags.key;
      } else {
        [inputFile, privKeysArg, outputFile] = positional;
      }
      requireArgs(
        'decrypt',
        [['<input>', inputFile], ['<privKeys>', privKeysArg], ['<output>', outputFile]],
        'pq-seal decrypt <input> <privKeys> <output> [--passphrase-file <files>] [--verify <signPub>] [--force]'
      );
      const fromStdin = inputFile === '-';
      const toStdout = outputFile === '-';
      if (!fromStdin) assertInputFileExists(inputFile);
      assertOutputPathAvailable(outputFile, flags.force);

      if (fromStdin && flags.verify) {
        throw new Error('Cannot use --verify when reading ciphertext from stdin ("-").');
      }
      if (toStdout && flags.verify) {
        throw new Error(
          'Cannot use --verify when writing decrypted plaintext to stdout ("-"). ' +
          'Decrypt to a file path for atomic TOCTOU-safe signature verification.'
        );
      }
      if (!flags.verify && flags['expect-fp'] !== undefined) {
        throw new Error('--expect-fp on decrypt requires --verify <signPub>.');
      }

      let decryptOpts = {};
      if (flags.verify) {
        const sigPath = flags.sig || `${inputFile}.pqsig`;
        const sigEnvelope = readBoundedJsonFile(sigPath, 'signature file');
        const signPub = readBoundedJsonFile(flags.verify, 'signing public key file');
verifyExpectedFingerprints([signPub], flags['expect-fp']);
const timeOpts = buildVerifyTimeOptions(flags);
const vRes = await verifyFileStream(inputFile, sigEnvelope, signPub, timeOpts);
        if (!vRes.valid) throw new Error(`Signature verification failed before decryption: ${vRes.reason}`);
        const signFp = computePublicKeyFingerprint(signPub);
        logInfo(
          `[+] Verified hybrid signature (ML-DSA-65 + Ed25519) from "${sanitizeTerminalText(vRes.signerId)}" (${signFp.short})`,
          toStdout
        );
        decryptOpts = {
          expectedSha256: vRes.fileSha256,
          verify: { sigEnvelope, signerPubKey: signPub },
        };
      }

      const unlockedKeys = await unlockCustodianKeys(privKeysArg, flags, { stdinInUse: fromStdin });
      let res;

      if (!fromStdin && !toStdout) {
        res = await decryptFileStream(inputFile, outputFile, unlockedKeys, decryptOpts);
      } else if (fromStdin && toStdout) {
        res = await decryptStream(process.stdin, process.stdout, unlockedKeys);
      } else if (fromStdin) {
        res = await writeWithAtomicStream(outputFile, 0o600, (ws) =>
          decryptStream(process.stdin, ws, unlockedKeys)
        );
      } else {
        const rs = fs.createReadStream(inputFile);
        res = await decryptStream(rs, process.stdout, unlockedKeys);
      }

      logInfo(
        `[+] Decrypted & verified ${inputFile} (${res.bytesDecrypted} bytes, ${res.chunks} chunks, ${res.threshold.m}-of-${res.threshold.n}) -> ${outputFile}`,
        toStdout
      );
    } else if (command === 'rotate') {
      const rem = [...positional];
      const inputFile = rem.shift();
      const oldPrivArg = flags['old-key'] !== undefined ? flags['old-key'] : rem.shift();
      const newPubArg = flags['new-key'] !== undefined ? flags['new-key'] : rem.shift();
      const outArg = rem.shift();
      if (rem.length > 0) throw new Error('Unexpected extra positional arguments for rotate (do not mix positional keys with --old-key/--new-key).');
      const inPlace = Boolean(flags['in-place']);
      const outputFile = inPlace ? (outArg || inputFile) : outArg;
      requireArgs(
        'rotate',
        [['<input>', inputFile], ['<oldPrivKeys>', oldPrivArg], ['<newPubKeys>', newPubArg], ['<output> (or --in-place)', outputFile]],
        'pq-seal rotate <input> <oldPrivKeys> <newPubKeys> <output|--in-place> [--threshold <M>] [--expect-fp <fp>] [--force]'
      );
      assertInputFileExists(inputFile);
      if (!inPlace) assertOutputPathAvailable(outputFile, flags.force);
      const newPubKeys = loadPublicKeys(newPubArg);
      verifyExpectedFingerprints(newPubKeys, flags['expect-fp']);
      const oldUnlocked = await unlockCustodianKeys(oldPrivArg, flags);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await rotateFileStream(inputFile, outputFile, oldUnlocked, newPubKeys, { threshold, inPlace });
      const newIds = formatRecipientSummary(newPubKeys);
      console.log(
        `[+] Rotated ${inputFile} (${res.bytesRotated} bytes, ${res.chunks} chunks) ` +
        `from ${res.oldThreshold.m}-of-${res.oldThreshold.n} -> ${res.newThreshold.m}-of-${res.newThreshold.n} [${newIds}] -> ${outputFile}`
      );
      if (res.invalidatedSignature) {
        console.error(
          `[!] Warning: Existing detached signature "${res.invalidatedSignature}" is now invalid and must be re-signed.`
        );
      }
    } else if (command === 'seal-env') {
      let inputFile, pubKeysArg, outputFile;
      if (flags.key !== undefined) {
        if (positional.length > 2) throw new Error('Cannot specify both positional <pubKeys> and -k/--key.');
        [inputFile, outputFile] = positional;
        pubKeysArg = flags.key;
      } else if (positional.length === 1) {
        [inputFile] = positional;
        pubKeysArg = resolveCfg(undefined, envCfg.pubKeys, projectCfg?.pubKeys, undefined);
        outputFile = resolveCfg(undefined, envCfg.envFile, projectCfg?.envFile, undefined);
      } else {
        [inputFile, pubKeysArg, outputFile] = positional;
      }
      if (!outputFile) {
        outputFile = resolveCfg(undefined, envCfg.envFile, projectCfg?.envFile, undefined);
      }
      requireArgs(
        'seal-env',
        [['<input.env>', inputFile], ['<pubKeys>', pubKeysArg], ['<out.env.pqseal>', outputFile]],
        'pq-seal seal-env <input.env> <pubKeys> <out.env.pqseal> [--threshold <M>] [--expect-fp <fp>] [--force]'
      );
      const fromStdin = inputFile === '-';
      const toStdout = outputFile === '-';
      if (!fromStdin && !toStdout && path.resolve(inputFile) === path.resolve(outputFile)) {
        throw new Error('Input and output paths must be different.');
      }
      assertOutputPathAvailable(outputFile, flags.force);
      const pubKeysFromConfig =
        flags.key === undefined &&
        positional.length === 1 &&
        envCfg.pubKeys === undefined &&
        projectCfg?.pubKeys !== undefined;
      const expectFpFromConfig =
        flags['expect-fp'] === undefined &&
        envCfg.expectFp === undefined &&
        projectCfg?.expectFp !== undefined;
      const pubKeys = loadPublicKeys(pubKeysArg);
      if (pubKeysFromConfig) {
        console.error(`[!] Using recipients from .pqseal.json: ${formatRecipientSummary(pubKeys)}`);
        if (!flags['trust-config']) {
          throw new Error(
            'Refusing to encrypt to recipients from .pqseal.json without --trust-config ' +
            '(an untrusted repository can modify both pubKeys and expectFp). ' +
            'Verify the recipient fingerprints above and re-run with --trust-config, or pass public keys explicitly.'
          );
        }
      }
      if (expectFpFromConfig) {
        console.error('[!] Note: Using expectFp from .pqseal.json (convenience check only; use --expect-fp on CLI/CI for out-of-band pinning).');
      }
      const effectiveExpectFp = resolveCfg(flags['expect-fp'], envCfg.expectFp, projectCfg?.expectFp, undefined);
      verifyExpectedFingerprints(pubKeys, effectiveExpectFp);
      const threshold = resolveCfg(
        flags.threshold !== undefined ? Number(flags.threshold) : undefined,
        envCfg.threshold,
        projectCfg?.threshold,
        undefined
      );

      const content = fromStdin ? await readStdinUtf8() : await readBoundedEnvFile(inputFile);
      const res = sealEnvContent(content, pubKeys, { threshold });
      if (res.encryptedCount === 0 && !flags['allow-empty']) {
        throw new Error('No variables found to seal. Use --allow-empty to seal an empty .env.');
      }
      if (toStdout) {
        await writeStdoutUtf8(res.sealedContent);
      } else {
        await writeAtomicTextFile(outputFile, res.sealedContent, 0o600);
      }

      const ids = formatRecipientSummary(pubKeys);
      logInfo(
        `[+] Sealed ${res.encryptedCount} .env keys (${res.threshold.m}-of-${res.threshold.n} [${ids}], git-diff friendly) -> ${outputFile}`,
        toStdout
      );
      if (res.commentSecretWarnings && res.commentSecretWarnings.length > 0) {
        process.stderr.write(
          `[!] Warning: Comment(s) on line(s) ${res.commentSecretWarnings.join(', ')} appear to contain secret-like text. ` +
          `Comments remain plaintext in .env.pqseal.\n`
        );
      }
    } else if (command === 'unseal-env') {
      let inputFile, privKeysArg, outputFile;
      if (flags.key !== undefined) {
        if (positional.length > 2) throw new Error('Cannot specify both positional <privKeys> and -k/--key.');
        [inputFile, outputFile] = positional;
        privKeysArg = flags.key;
      } else {
        [inputFile, privKeysArg, outputFile] = positional;
      }
      requireArgs(
        'unseal-env',
        [['<in.env.pqseal>', inputFile], ['<privKeys>', privKeysArg], ['<out.env>', outputFile]],
        'pq-seal unseal-env <in.env.pqseal> <privKeys> <out.env> [--passphrase-file <files>] [--force]'
      );
      const fromStdin = inputFile === '-';
      const toStdout = outputFile === '-';
      if (!fromStdin) assertInputFileExists(inputFile);
      assertOutputPathAvailable(outputFile, flags.force);
      const unlockedKeys = await unlockCustodianKeys(privKeysArg, flags, { stdinInUse: fromStdin });

      let res;
      if (!fromStdin && !toStdout) {
        res = await unsealEnvFile(inputFile, outputFile, unlockedKeys);
      } else {
        const content = fromStdin ? await readStdinUtf8() : await readBoundedEnvFile(inputFile);
        res = unsealEnvContent(content, unlockedKeys);
        if (toStdout) {
          await writeStdoutUtf8(res.plaintextContent);
        } else {
          await writeAtomicTextFile(outputFile, res.plaintextContent, 0o600);
        }
      }

      logInfo(
        `[+] Unsealed & verified ${res.decryptedCount} .env keys (${res.threshold.m}-of-${res.threshold.n}) -> ${outputFile}`,
        toStdout
      );
    } else if (command === 'rotate-env') {
      const rem = [...positional];
      const inputFile = rem.shift();
      const oldPrivArg = flags['old-key'] !== undefined ? flags['old-key'] : rem.shift();
      const newPubArg = flags['new-key'] !== undefined ? flags['new-key'] : rem.shift();
      const outArg = rem.shift();
      if (rem.length > 0) throw new Error('Unexpected extra positional arguments for rotate-env (do not mix positional keys with --old-key/--new-key).');
      const inPlace = Boolean(flags['in-place']);
      const outputFile = inPlace ? (outArg || inputFile) : outArg;
      requireArgs(
        'rotate-env',
        [['<in.env.pqseal>', inputFile], ['<oldPrivKeys>', oldPrivArg], ['<newPubKeys>', newPubArg], ['<out.env.pqseal> (or --in-place)', outputFile]],
        'pq-seal rotate-env <in.env.pqseal> <oldPrivKeys> <newPubKeys> <out|--in-place> [--threshold <M>] [--expect-fp <fp>] [--force]'
      );
      assertInputFileExists(inputFile);
      if (!inPlace) assertOutputPathAvailable(outputFile, flags.force);
      const newPubKeys = loadPublicKeys(newPubArg);
      verifyExpectedFingerprints(newPubKeys, flags['expect-fp']);
      const oldUnlocked = await unlockCustodianKeys(oldPrivArg, flags);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await rotateEnvFile(inputFile, outputFile, oldUnlocked, newPubKeys, { threshold, inPlace });
      const newIds = formatRecipientSummary(newPubKeys);
      console.log(
        `[+] Rotated ${res.rotatedCount} .env keys ` +
        `from ${res.oldThreshold.m}-of-${res.oldThreshold.n} -> ${res.newThreshold.m}-of-${res.newThreshold.n} [${newIds}] -> ${outputFile}`
      );
      if (res.invalidatedSignature) {
        console.error(
          `[!] Warning: Existing detached signature "${res.invalidatedSignature}" is now invalid and must be re-signed.`
        );
      }
    } else if (command === 'sign') {
      const [inputFile, signPrivFile, outSigFile] = positional;
      requireArgs(
        'sign',
        [['<input>', inputFile], ['<signPrivKey>', signPrivFile]],
        'pq-seal sign <input> <signPrivKey> [out.pqsig] [--passphrase-file <file>] [--force]'
      );
      assertInputFileExists(inputFile);
      const outPath = outSigFile || `${inputFile}.pqsig`;
      assertOutputPathAvailable(outPath, flags.force);
      const encSignPriv = readBoundedJsonFile(signPrivFile, 'signing private key file', { warnPermissions: true });
      const pass = await resolveSinglePassphrase(
        flags.passphrase,
        flags['passphrase-file'],
        `Enter passphrase for signing key "${encSignPriv.id}": `
      );
      const unlockedSign = unlockSigningKey(encSignPriv, pass);
      const sigEnvelope = await signFileStream(inputFile, unlockedSign);
      fs.writeFileSync(outPath, JSON.stringify(sigEnvelope, null, 2));
      console.log(`[+] Signed ${inputFile} (ML-DSA-65 + Ed25519, id="${unlockedSign.id}") -> ${outPath}`);
    } else if (command === 'verify') {
      const [inputFile, sigFile, signPubFile] = positional;
      requireArgs(
        'verify',
        [['<input>', inputFile], ['<sigFile>', sigFile], ['<signPubKey>', signPubFile]],
        'pq-seal verify <input> <sigFile> <signPubKey> [--expect-fp <fp>] [--max-age <dur>] [--min-signed-at <ISO>]'
      );
      const sigEnvelope = readBoundedJsonFile(sigFile, 'signature file');
      const signPub = readBoundedJsonFile(signPubFile, 'signing public key file');
      verifyExpectedFingerprints([signPub], flags['expect-fp']);
      const res = await verifyFileStream(inputFile, sigEnvelope, signPub, buildVerifyTimeOptions(flags));
      if (!res.valid) {
        console.error(`[!] INVALID SIGNATURE: ${res.reason}`);
        process.exit(1);
      }
      const signFp = computePublicKeyFingerprint(signPub);
      console.log(
        `[+] VALID hybrid signature (ML-DSA-65 + Ed25519) by "${sanitizeTerminalText(res.signerId)}" (${signFp.short}, SHA-256: ${res.fileSha256})`
      );
    } else if (command === 'fingerprint') {
      if (flags.key !== undefined && positional.length > 0) {
        throw new Error('Cannot specify both positional <pubKeys> and -k/--key.');
      }
      const pubKeysArg = flags.key !== undefined ? flags.key : positional[0];
      requireArgs(
        'fingerprint',
        [['<pubKeys>', pubKeysArg]],
        'pq-seal fingerprint <pubKeys> [--json]'
      );
      const pubKeys = loadPublicKeys(pubKeysArg);
      const results = pubKeys.map((k) => computePublicKeyFingerprint(k));
      if (flags.json) {
        console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
      } else {
        for (const fp of results) {
          console.log(`${sanitizeTerminalText(fp.id)} [${fp.keyType}]: ${fp.fingerprint} (${fp.short})`);
        }
      }
    } else if (command === 'inspect') {
      const [inputFile] = positional;
      requireArgs(
        'inspect',
        [['<input>', inputFile]],
        'pq-seal inspect <input> [--json]'
      );
      const info = await inspectFile(inputFile);
      if (flags.json) {
        console.log(JSON.stringify(info, null, 2));
      } else {
        const safeRecipients = info.recipients.map(sanitizeTerminalText).join(', ');
        console.log(`Format:        ${sanitizeTerminalText(info.format)}`);
        console.log(`Protocol:      ${sanitizeTerminalText(info.version)}`);
        console.log(`Suite:         ${sanitizeTerminalText(info.suite)}`);
        console.log(`Threshold:     ${info.threshold.m}-of-${info.threshold.n}`);
        console.log(`Recipients:    ${safeRecipients}`);
        if (info.format === 'pqsl-v3' || info.format === 'pqsl-v2') {
          console.log(`File Size:     ${info.fileSize} bytes`);
          console.log(`Header Size:   ${info.headerSize} bytes`);
          console.log(`Chunk Size:    ${info.chunkSize} bytes (${info.chunks} chunks)`);
        } else {
          const safeKeyNames = info.keyNames.map(sanitizeTerminalText).join(', ') || '(none)';
          console.log(`File Size:     ${info.fileSize} bytes`);
          console.log(`Sealed Keys:   ${info.encryptedKeysCount}`);
          if (info.expectedKeysCount !== null && info.expectedKeysCount !== info.encryptedKeysCount) {
            console.log(
              `Key Count:     MISMATCH (header expects ${info.expectedKeysCount}, found ${info.encryptedKeysCount})`
            );
          }
          if (info.unencryptedKeysCount > 0) {
            console.log(`Unsealed Keys: ${info.unencryptedKeysCount} (warning: unencrypted values present)`);
          }
          if (info.unrecognizedLinesCount > 0) {
            console.log(
              `Unrecognized:  ${info.unrecognizedLinesCount} (warning: potential plaintext leak or injected lines)`
            );
          }
          console.log(`Key Names:     ${safeKeyNames}`);
        }
        console.log(`Header SHA256: ${sanitizeTerminalText(info.headerSha256)}`);
        console.log(`Notice:        ${info.notice}`);
      }
      } else if (command === 'unwrap-share') {
   const [inputFile, privKeyPath, outSharePath] = positional;
   requireArgs(
     'unwrap-share',
     [['<input>', inputFile], ['<privKey>', privKeyPath], ['<out.pqshare>', outSharePath]],
     'pq-seal unwrap-share <input> <privKey> <out.pqshare> [--passphrase-file <file>] [--expect-sha256 <sha256>] [--protect] [--force]'
   );
   assertInputFileExists(inputFile);
   assertOutputPathAvailable(outSharePath, flags.force);
   const [unlocked] = await unlockCustodianKeys(privKeyPath, flags);
   const sharePassphrase = await resolveShareProtectPassphrase(flags, unlocked.id);
   const shareEnv = await unwrapShareFromFile(inputFile, unlocked, {
     sharePassphrase,
     expectedSha256: flags['expect-sha256'],
   });
   const archiveSha256 = (await hashFileStream(inputFile)).toString('hex');
   await writeAtomicTextFile(outSharePath, `${JSON.stringify(shareEnv, null, 2)}\n`, 0o600);
   console.log(
     `[+] Unwrapped share for custodian "${sanitizeTerminalText(shareEnv.custodianId)}" ` +
     `(${shareEnv.threshold.m}-of-${shareEnv.threshold.n}, ${shareEnv.format}` +
     `${sharePassphrase ? ', passphrase-protected' : ''}, archive SHA-256: ${archiveSha256}) -> ${outSharePath}`
   );
 } else if (command === 'verify-share') {
   const [inputFile, privKeyPath] = positional;
   requireArgs(
     'verify-share',
     [['<input>', inputFile], ['<privKey>', privKeyPath]],
     'pq-seal verify-share <input> <privKey> [--passphrase-file <file>] [--expect-sha256 <sha256>]'
   );
   assertInputFileExists(inputFile);
   const [unlocked] = await unlockCustodianKeys(privKeyPath, flags);
   const res = await verifyShareForFile(inputFile, unlocked, {
     expectedSha256: flags['expect-sha256'],
   });
   console.log(
     `[+] READY: Custodian "${sanitizeTerminalText(res.custodianId)}" can unwrap share for ${inputFile} ` +
     `(${res.threshold.m}-of-${res.threshold.n}, ${res.format}, archive SHA-256: ${res.fileSha256})`
   );
 } else if (command === 'combine') {
   let inputFile, sharesArg, outputFile;
   if (flags.share !== undefined) {
     if (positional.length > 2) throw new Error('Cannot specify both positional <shares> and -s/--share.');
     [inputFile, outputFile] = positional;
     sharesArg = flags.share;
   } else {
     [inputFile, sharesArg, outputFile] = positional;
   }
   requireArgs(
     'combine',
     [['<input>', inputFile], ['<shares>', sharesArg], ['<output>', outputFile]],
     'pq-seal combine <input> <shares> <output> [--share-passphrase-file <files>] [--force]'
   );
   assertInputFileExists(inputFile);
   assertOutputPathAvailable(outputFile, flags.force);
   const sharePaths = splitListArg(sharesArg);
   const shareEnvelopes = sharePaths.map((p) => readBoundedJsonFile(p, 'share file'));
   const targetInfo = await inspectFile(inputFile);
   const neededEnvelopes = shareEnvelopes.slice(0, targetInfo.threshold.m);
   const readyShares = await unlockShareEnvelopes(neededEnvelopes, flags);
   const res = await combineSharesAndDecryptFile(inputFile, readyShares, outputFile);
   console.log(
     `[+] Combined ${res.threshold.m}-of-${res.threshold.n} shares & decrypted ${inputFile} (${res.format}) -> ${outputFile}`
   );
   } else if (command === 'run') {
   let inputFile, privKeysArg;
   if (flags.key !== undefined) {
     if (positional.length > 1) throw new Error('Cannot specify both positional <privKeys> and -k/--key.');
     [inputFile] = positional;
     privKeysArg = flags.key;
   } else {
     [inputFile, privKeysArg] = positional;
   }
   inputFile = resolveCfg(inputFile, envCfg.envFile, projectCfg?.envFile, undefined);
   privKeysArg = resolveCfg(privKeysArg, envCfg.keys, projectCfg?.keys, undefined);
   const [targetCmd, ...targetArgs] = passthrough;
   requireArgs(
     'run',
     [['<in.env.pqseal>', inputFile], ['<privKeys>', privKeysArg], ['-- <cmd>', targetCmd]],
     'pq-seal run <in.env.pqseal> <privKeys> [--passphrase-file <files>] [--verify <signPub>] [--only <K1,K2>] [--no-override] [--allow-dangerous-env] -- <cmd> [args...]'
   );
   assertInputFileExists(inputFile);
   if (!flags.verify && flags['expect-fp'] !== undefined) {
     throw new Error('--expect-fp on run requires --verify <signPub>.');
   }
   let verifyOpt;
   if (flags.verify) {
     const sigPath = flags.sig || `${inputFile}.pqsig`;
     const sigEnvelope = readBoundedJsonFile(sigPath, 'signature file');
     const signPub = readBoundedJsonFile(flags.verify, 'signing public key file');
     verifyExpectedFingerprints([signPub], flags['expect-fp']);
     verifyOpt = {
       sigEnvelope,
       signerPubKey: signPub,
       timeOptions: buildVerifyTimeOptions(flags),
     };
   }
   let onlyOpt;
   if (flags.only !== undefined) {
     onlyOpt = splitListArg(flags.only);
     if (onlyOpt.length === 0) {
       throw new Error('--only requires at least one environment variable name.');
     }
   }
   const unlockedKeys = await unlockCustodianKeys(privKeysArg, flags);
   const res = await runWithSealedEnv(inputFile, unlockedKeys, targetCmd, targetArgs, {
     override: !flags['no-override'],
     allowDangerousEnv: Boolean(flags['allow-dangerous-env']),
     verify: verifyOpt,
     only: onlyOpt,
   });
   if (res.code !== 0) process.exit(res.code);
   } else if (command === 'pre-commit') {
   if (flags.install) {
     const hookPath = installPreCommitHook(process.cwd(), { force: Boolean(flags.force) });
     console.log(`[+] Installed pq-seal pre-commit hook -> ${hookPath}`);
     return;
   }
   const res = positional.length > 0
     ? checkFilesForCommit(positional)
     : checkStagedGitFiles(process.cwd());
   if (!res.ok) {
     for (const v of res.violations) {
       console.error(`[!] BLOCKED (${sanitizeTerminalText(v.file)}): ${v.reason}`);
     }
     process.exit(1);
   }
   console.log(`[+] pre-commit check passed (${res.checkedCount} candidate file(s) verified).`);
    } else if (command === 'doctor') {
      if (positional.length > 1) {
        throw new Error('Usage: pq-seal doctor [dir] [--json] [--strict]');
      }
      const targetDir = positional[0] || process.cwd();
      const result = await runDoctor(targetDir);
      if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        for (const f of result.findings) {
          const filePart = f.file ? ` (${f.file})` : '';
          console.log(`[${f.level}] ${f.code}${filePart}: ${f.message}`);
        }
        const s = result.summary;
        console.log(`\nSummary: ${s.ok} ok, ${s.info} info, ${s.warn} warn, ${s.fail} fail (${s.total} total)`);
      }
      if (result.summary.fail > 0 || (flags.strict && result.summary.warn > 0)) {
        process.exitCode = 1;
      }
    } else {
      showHelp();
    }
  } catch (err) {
    console.error(`[!] Error: ${err.message}`);
    process.exit(1);
  }
}

main();