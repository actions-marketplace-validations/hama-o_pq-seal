# pq-seal

**Zero-Server, Post-Quantum Threshold Secret Sealing & Hybrid File Encryption.**
`pq-seal` requires **no server, no cloud KMS, and no account**—protecting critical files (`.env`, backups, vault archives) locally against *Harvest Now, Decrypt Later* quantum attacks while enforcing **M-of-N Separation of Duties**.

[![npm version](https://img.shields.io/npm/v/%40hama-o%2Fpq-seal.svg)](https://www.npmjs.com/package/@hama-o/pq-seal)
[![Security Tests](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-pq--seal-blue?logo=github)](https://github.com/marketplace/actions/pq-seal-post-quantum-secret-sealing)
[![Security Audit](https://img.shields.io/badge/Security%20Audit-Independent%20Review%20(v3.13.0)-brightgreen)](docs/reviews/2026-12-independent-security-audit.md)

> **Live Web UI (100% Client-Side, Local Bundle):** [Try pq-seal online](https://hama-o.github.io/pq-seal/) | **Protocol Spec & KATs:** [SPEC.md](SPEC.md) | **Threat Model:** [THREAT_MODEL.md](THREAT_MODEL.md) | **Independent Audit:** [Report](docs/reviews/2026-12-independent-security-audit.md) | **Self-Audit:** [AUDIT.md](AUDIT.md) | **Security Policy:** [SECURITY.md](SECURITY.md) | **Changelog:** [CHANGELOG.md](CHANGELOG.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/hama-o/pq-seal/main/docs/assets/pq-seal-demo.svg" alt="pq-seal CLI Demo" width="760" />
</p>

## Architecture (4-Layer Design — `pq-seal-v3`)
```text
Plaintext File ──▶ Chunked AES-256-GCM (64 KB streaming, headerHash + chunkIndex + isFinal AAD)
                        ▲
                 Random 256-bit DEK
                        │
        Shamir's Secret Sharing over GF(2^8) (M-of-N shares, table-free)
                        │
   Per-Custodian Hybrid KEM (ML-KEM-768 / FIPS 203 + X25519 + X-Wing-style HKDF-SHA256)
                        │
   Optional Detached Hybrid Signature (ML-DSA-65 / FIPS 204 + Ed25519, signed timestamp)
```

## Key Features (v3.14.0)
- **M-of-N Post-Quantum Threshold Sealing:** Split recovery authority across `N` custodians requiring any `M` to cooperate (`2 <= M <= N <= 255`), using branchless, table-free `GF(2^8)` Shamir arithmetic.
- **Hardened Hybrid KEM (`pq-seal-v3`):** Combines `ML-KEM-768 + X25519` with X-Wing-style transcript hashing (`ephPub || recPub || pqCt || recPqPub`) and header-context AAD binding, with immutable `v3.7.0` fixtures verifying backward compatibility for legacy `pq-seal-v2` files.
- **TOCTOU-Safe Hybrid Signatures (`ML-DSA-65 + Ed25519`):** Supports **Encrypt-then-Sign** and **Verify-then-Decrypt** with mandatory `signerId` matching, authenticated `signedAt` timestamps, and in-pass ciphertext `SHA-256` verification before atomic `fsync`/`rename`.
- **Public Key Fingerprints & Pinning:** Compute deterministic `SHA-256` key fingerprints (`pq-seal fingerprint`) and enforce out-of-band key verification via `--expect-fp <sha256>` across `encrypt`, `seal-env`, `rotate`, `rotate-env`, `verify`, and `decrypt --verify`.
- **Fail-Closed, Git-Diff-Friendly `.env` Sealing:** Encrypts only `.env` values while keeping variable names and comments readable. Rejects multiline/unclosed-quote values (e.g., raw PEM blocks), duplicate keys, injected lines, and control-character smuggling (`F-09`); enforces a `10 MiB` cap and protects against key-swapping (`keyName` AAD) and silent deletion (`keyCount`).
- **Binary Streaming Format (`PQSL v3`) & Unix Piping:** Constant-memory chunked encryption with `stdin`/`stdout` (`-`) support, strict parser bounds, atomic `wx` + `0o600` + `fsync` writes, header binding, reordering protection, and truncation detection.
- **Hardened CLI & Keys at Rest:** Private keys (`*.priv.json`, `*.sign.priv.json`) are protected with `scrypt` + `AES-256-GCM`, overwrite-protected (`wx` + `0o600`), bounded to `256 KiB` before `JSON.parse`, with Unix permission warnings (`> 0600`), hidden interactive passphrase prompts, and `--passphrase-file` (`chmod 600` enforced on Unix).
- **Safe Metadata Inspection (`inspect`) & Zero-Plaintext Rotation:** Inspect `M-of-N` policies and `.env` key names without a private key (`--json` supported) with ANSI sanitization, and rotate/revoke custodians in place (`rotate` / `rotate-env --in-place`) with `fsync` durability and `.pqsig` invalidation warnings.
- **Zero-Server Web UI (Strict CSP, Zero `'unsafe-inline'`):** 100% client-side browser app with locally bundled `@noble/*` cryptography (zero external CDNs), DOM-free crypto module (`docs/pqseal-web.js`), strict `script-src 'self'; style-src 'self'; connect-src 'none'` CSP, `100 MiB` browser file cap, and automated `CLI ↔ Web` interoperability tests in CI.
- **TypeScript, Supply-Chain & CI/CD Ready:** Ships with CI-verified `index.d.ts`, deterministic KATs in `SPEC.md`, SHA-pinned GitHub Actions, OIDC Trusted Publishing (`npm publish --provenance`), and an official GitHub Action executing from its pinned lockfile.
- **Cross-Device Share Transport (`unwrap-share`, `verify-share`, `combine`):** Custodians can unwrap or verify their Shamir share on separate machines without sharing long-term private keys, with `headerSha256` replay binding and duplicate-coordinate protection.
- **Signature Freshness & Overwrite Guards:** Enforce `--max-age` / `--min-signed-at` on `v3` signatures, require `--force` before overwriting existing output files, and enforce an 8-character minimum passphrase on `keygen`/`keygen-sign`.
- **Zero-Disk Execution (`pq-seal run`) & Git Guard (`pre-commit`):** Run apps with decrypted `.env.pqseal` variables injected purely in memory (never touching disk, scrubbing `PQ_SEAL_PASSPHRASE`), protect `.pqshare` envelopes with passphrases (`--protect`), and block accidental unsealed commits with `pq-seal pre-commit --install`.

## Roadmap
- [x] **v2.0.0 – v2.3.0:** `scrypt` private keys, `PQSL v2` binary streaming, M-of-N Shamir threshold sharing, hybrid signatures (`ML-DSA-65` + `Ed25519`), and client-side Web UI.
- [x] **v3.0.0 – v3.4.0:** Formal `SPEC.md`, `AUDIT.md`, parser hardening & fuzzing, `.env` value sealing, zero-plaintext key rotation, npm package (`@hama-o/pq-seal`), and official GitHub Action.
- [x] **v3.5.0 – v3.7.0:** TypeScript definitions (`index.d.ts`), CodeQL hardening, hidden passphrase prompts, `--passphrase-file`, table-free `GF(2^8)` Shamir, `inspect`, and `stdin`/`stdout` piping.
- [x] **v3.8.0 – v3.8.1:** Protocol `pq-seal-v3` (X-Wing KEM binding, share context AAD, signed `signedAt`, `v2` compatibility), fail-closed `.env` parser + control-char smuggling fix (`F-09`), local Web UI bundle with reproducible CI diff checks, and lockfile-pinned GitHub Action defaults.
- [x] **v3.9.0:** TOCTOU-safe `verify-then-decrypt`, key/signature/`env` size caps & Unix key permission warnings, `fingerprint` & `--expect-fp` pinning, zero-`'unsafe-inline'` Web UI with DOM-free `CLI ↔ Web` CI interop tests, immutable `v3.7.0` compat fixtures, `THREAT_MODEL.md`, deterministic `SPEC.md` KATs, SHA-pinned CI, and OIDC Trusted Publishing (`--provenance`).
- [x] **v3.10.0:** Explicit `--force` overwrite guard, 8-char minimum keygen passphrase, fair 1 MB file-to-file benchmark, macOS FIFO/process-substitution fix, and cross-OS CI + clean `npm pack` smoke test.
- [x] **v3.11.0:** Cross-device share transport (`unwrap-share`, `verify-share`, `combine`) for binary and `.env` files, plus signature timestamp verification (`--max-age`, `--min-signed-at`).
- [x] **v3.12.0:** In-memory `pq-seal run`, passphrase-protected `.pqshare` envelopes, git `pre-commit` guard, and Web/CLI `.env` escaped-quote parity (`F-15`, PR #7).
- [x] **v3.13.0:** Read-only `pq-seal doctor` security auditor, `--allow-empty` empty-input pipeline guard, and `.pqseal.json` config error redaction.
- [x] **v3.14.0:** Independent manual whitebox security audit of core cryptography (`0 Critical / 0 High / 0 Medium`) and full remediation of actionable findings (`PQS-001`..`PQS-008`), including `--expect-sha256` full-archive pinning for detached share release.

## Security & Independent Audit

`pq-seal` has undergone an **independent manual whitebox security audit** covering its core cryptographic implementation (`v3.13.0`, commit `c426ba8`), including:
- Hybrid KEM combiner & key-at-rest wrapping (`src/keys.js`)
- Shamir Secret Sharing over GF(2^8) & `.pqshare` AAD/replay bindings (`src/shares.js`, `src/shamir.js`)
- Hybrid ML-DSA-65 + Ed25519 signature verification & version paths (`src/signatures.js`)

The full report — authored by independent security researcher [**Muhammad Shahid**](https://www.upwork.com/freelancers/~01a5472861c36d18a8) — along with our remediation log is published openly in [`docs/reviews/`](docs/reviews/2026-12-independent-security-audit.md).

We maintain full transparency and **welcome additional independent audits** and community security reviews at any time. See [`SECURITY.md`](SECURITY.md) and [`REVIEW_GUIDE.md`](REVIEW_GUIDE.md) for scope, threat model, and disclosure details.

## Installation (npm)
```bash
# Run directly without cloning
npx @hama-o/pq-seal --help

# Install globally (exposes the `pq-seal` CLI command)
npm install -g @hama-o/pq-seal

# Or install as a project dependency
npm install @hama-o/pq-seal
```

### Run from Source
```bash
git clone https://github.com/hama-o/pq-seal.git
cd pq-seal
npm install
npm test
npm run benchmark
```

## Quick Start (5 Commands)
```bash
# 1. Generate a custodian keypair (ML-KEM-768 + X25519; prompts twice to confirm passphrase)
pq-seal keygen alice

# 2. Initialize project defaults (.pqseal.json — never stores passphrases)
pq-seal init --env .env.pqseal -k alice.priv.json --pub-key alice.pub.json

# 3. Seal your .env values (variable names stay Git-diffable)
pq-seal seal-env .env --trust-config

# 4. Run your app with secrets injected in memory only (no plaintext .env on disk)
pq-seal run -- node app.js

# 5. Install the pre-commit guard to block accidental .env / *.priv.json / .pqshare commits
pq-seal pre-commit --install
```

## CLI Usage

*(If running from source without global install, replace `pq-seal` with `node src/cli.js`.)*

> **Passphrase Security:** Omit passphrase flags to use the **hidden interactive prompt** (recommended). For automation, use `--passphrase-file <path>` (with `chmod 600` on Unix) or `PQ_SEAL_PASSPHRASE`. Avoid `--passphrase` for sensitive secrets as it may appear in shell history or process lists.

### 1. M-of-N Post-Quantum Threshold Sealing (2-of-3)
```bash
# Generate hybrid KEM keypairs for 3 custodians (prompts securely for hidden passphrase)
pq-seal keygen alice
pq-seal keygen bob
pq-seal keygen charlie

# Seal a file requiring any 2 of 3 custodians
pq-seal encrypt vault.env alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2

# Recover using any 2 custodians (interactive prompt or --passphrase-file alice.pass,charlie.pass)
pq-seal decrypt vault.pqseal alice.priv.json,charlie.priv.json recovered.env --passphrase-file alice.pass,charlie.pass
```

### 2. Hybrid Signatures (Encrypt-then-Sign & Verify-then-Decrypt)
```bash
# Generate separate signing keypair (ML-DSA-65 + Ed25519)
pq-seal keygen-sign officer

# Encrypt and sign in one step
pq-seal encrypt vault.env alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2 --sign officer.sign.priv.json --sign-passphrase-file officer.pass

# Verify signature BEFORE decrypting
pq-seal decrypt vault.pqseal alice.priv.json,charlie.priv.json recovered.env --passphrase-file alice.pass,charlie.pass --verify officer.sign.pub.json

# Verify signature freshness (rejects signatures older than 24h or legacy v2 signatures)
pq-seal verify vault.pqseal vault.pqseal.pqsig officer.sign.pub.json --max-age 24h
```

### 3. Git-Diff-Friendly `.env` Value Encryption
> **Note on `.env` syntax:** `seal-env` enforces strict single-line `KEY=VALUE` assignments to prevent plaintext leakage. For multiline secrets (such as raw PEM blocks), escape newlines as `\n` or use binary `pq-seal encrypt`.

```bash
# Encrypt only .env values (variable names & comments stay readable; protected against key-swapping & deletion)
pq-seal seal-env .env alice.pub.json,bob.pub.json,charlie.pub.json .env.pqseal --threshold 2

# Decrypt back to plaintext .env using any 2 custodians
pq-seal unseal-env .env.pqseal alice.priv.json,charlie.priv.json .env.restored --passphrase-file alice.pass,charlie.pass
```

### 4. Zero-Plaintext Key Rotation & Revocation
> **Revocation Warning:** Rotating keys prevents a revoked custodian from decrypting the new file, but cannot prevent them from decrypting historical copies in `git history` or old backups. Always rotate the underlying credentials (DB passwords, API tokens) as well when revoking a compromised custodian.

```bash
# Revoke bob and authorize dave in-place without writing plaintext to disk
pq-seal rotate-env .env.pqseal alice.priv.json,charlie.priv.json alice.pub.json,charlie.pub.json,dave.pub.json --threshold 2 --passphrase-file alice.pass,charlie.pass --in-place
```

### 5. Metadata Inspection (`inspect`)
```bash
# Inspect threshold policy, recipients, and .env key names without a private key
pq-seal inspect vault.pqseal
pq-seal inspect .env.pqseal --json
```

### 6. Unix Piping (`stdin` / `stdout`)
```bash
# Stream a compressed backup directly into pq-seal without touching plaintext on disk
tar -czf - ./data | pq-seal encrypt - alice.pub.json,bob.pub.json backup.tar.gz.pqseal --threshold 2

# Stream decrypted output to stdout (status messages go to stderr)
pq-seal decrypt backup.tar.gz.pqseal alice.priv.json,bob.priv.json - --passphrase-file alice.pass,bob.pass | tar -xzf -
```
### 7. Public Key Fingerprints & Pinning (`fingerprint` & `--expect-fp`)
```bash
# Compute deterministic SHA-256 fingerprint for KEM or signing public keys
pq-seal fingerprint alice.pub.json
pq-seal fingerprint alice.pub.json,bob.pub.json --json

# Pin recipient public key fingerprint during sealing (aborts on mismatch)
pq-seal seal-env .env alice.pub.json .env.pqseal --expect-fp sha256:<64-hex-chars>

# Pin signer public key fingerprint during verify-then-decrypt
pq-seal decrypt vault.pqseal alice.priv.json recovered.env --verify officer.sign.pub.json --expect-fp sha256:<64-hex-chars>
```
### 8. Cross-Device Share Transport (`unwrap-share`, `verify-share`, `combine`)
```bash
# On Alice's machine: check readiness and unwrap her share (0600)
pq-seal verify-share vault.pqseal alice.priv.json
pq-seal unwrap-share vault.pqseal alice.priv.json alice.pqshare

# On Charlie's machine: unwrap his share
pq-seal unwrap-share vault.pqseal charlie.priv.json charlie.pqshare

# On the combiner host: reconstruct DEK and decrypt without private keys
pq-seal combine vault.pqseal alice.pqshare,charlie.pqshare recovered.env
```

## Programmatic API (Node.js ESM)
```javascript
import {
  generateHybridKeypair,
  unlockPrivateKey,
  sealEnvContent,
  unsealEnvContent,
  inspectFile,
} from '@hama-o/pq-seal';

const alice = generateHybridKeypair('alice', 'StrongPass2026!');
const { sealedContent } = sealEnvContent('API_KEY=sk_live_123', alice.publicKey);

// Decrypt in memory without writing plaintext secrets to disk
const unlocked = unlockPrivateKey(alice.privateKey, 'StrongPass2026!');
const { plaintextContent } = unsealEnvContent(sealedContent, unlocked);
console.log(plaintextContent);
```
### 9. In-Memory Execution (`run`), Project Config (`.pqseal.json`) & Pre-Commit Guard
```bash
# Run an application with decrypted .env secrets in memory (no plaintext .env on disk)
pq-seal run .env.pqseal alice.priv.json,charlie.priv.json --passphrase-file alice.pass,charlie.pass -- node app.js

# Or use repeatable flags (-k) and --only allowlist to inject only specific variables
pq-seal run .env.pqseal -k alice.priv.json -k charlie.priv.json --only DATABASE_URL,API_KEY -- node app.js

# Or initialize .pqseal.json once (paths/fingerprints/threshold only — never passphrases) and run directly
pq-seal init --env .env.pqseal -k alice.priv.json --pub-key alice.pub.json --threshold 1
pq-seal run -- node app.js

# Protect unwrapped .pqshare files with a passphrase
pq-seal unwrap-share vault.pqseal alice.priv.json alice.pqshare --protect

# Install git pre-commit hook to block unsealed .env, *.priv.json, or unencrypted .pqshare commits
pq-seal pre-commit --install
```

### 10. Read-Only Security Audit (`doctor`)

```bash
# Audit the current directory (or pass a target directory)
pq-seal doctor [dir]

# Machine-readable JSON output for CI
pq-seal doctor --json

# Fail (exit 1) on warnings as well as errors
pq-seal doctor --strict
```

**What `doctor` checks (non-recursive, read-only, offline):**
- Private key JSON validity and `0600` permissions on Unix (`*.priv.json`, `*.sign.priv.json`).
- `.pqseal.json` schema validity, plus warnings for `expectFp` and `pubKeys` inside a repository file.
- Sealed file headers (`*.pqseal`, `*.env.pqseal`) via `inspectFile`, including unencrypted/unrecognized lines and key-count mismatches.
- Plaintext `.env` files (excluding `.env.pqseal` and `.env.example`/`.sample`/`.template`) and unprotected `.pqshare` files.
- Signature envelopes (`*.pqsig`) for valid JSON, legacy `v2` format, and missing target files.
- Git pre-commit hook installation (`.git/hooks/pre-commit` only; custom `core.hooksPath` setups such as Husky are not inspected), Node.js `engines.node` compatibility, and risky `PQ_SEAL_PASSPHRASE` / `PQ_SEAL_SHARE_PASSPHRASE` environment variables.
- Intended for project directories (scans up to 200 entries non-recursively; not designed for system root directories).

**What `doctor` does NOT do:**
- Never decrypts files or keys, never verifies cryptographic signatures (no public keys required), never prompts for passphrases, never writes to disk, never follows symlinks, and never makes network calls.

## Windows & PowerShell
PowerShell parses unquoted commas as arrays and consumes bare `--` as its own argument separator. Use one of these safe forms:

```powershell
# Option A (recommended): repeatable flags instead of comma-separated lists
pq-seal encrypt secret.txt secret.pqseal -k alice.pub.json -k bob.pub.json --threshold 2
pq-seal run .env.pqseal -k alice.priv.json -k bob.priv.json "--" node app.js

# Option B: quote comma lists and quote "--"
pq-seal encrypt secret.txt "alice.pub.json,bob.pub.json" secret.pqseal --threshold 2
pq-seal run .env.pqseal "alice.priv.json,bob.priv.json" "--" node app.js

# Option C: use .pqseal.json defaults (no key paths needed on the command line)
pq-seal run "--" node app.js
```

* **`.cmd` / `.bat` execution:** Because `pq-seal run` keeps `shell: false` for security, invoke executables directly (e.g. `"--" node app.js`) when possible. If you pass a `.cmd` or `.bat` wrapper on Windows (e.g. `npm.cmd start`), `pq-seal` validates that the command and all arguments contain no `cmd.exe` shell metacharacters (`& | < > ^ " % ! CR LF`) before running via `cmd.exe /d /c call`; arguments containing those characters are rejected fail-closed.
* **File permissions:** POSIX `0o600` modes apply on Unix-like systems only. On Windows, rely on NTFS ACLs and full-disk encryption (e.g., BitLocker).

## Benchmark (vs. RSA-4096)
Measured on a **1 MB file** (file-to-file on disk: `pq-seal v3` 64 KB streaming + atomic `fsync` vs. `RSA-4096 + AES-256-GCM` whole-file read/write):

| Operation | pq-seal v3 (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |
| :--- | :--- | :--- |
| **Key Generation** | 105.32 ms *(incl. scrypt)* | 1279.46 ms *(unencrypted)* |
| **Encrypt File (1 MB)** | 16.06 ms *(chunked + atomic fsync)* | 5.01 ms *(whole-file write)* |
| **Decrypt File (1 MB)** | 16.68 ms *(chunked + atomic fsync)* | 10.41 ms *(whole-file write)* |
| **Quantum Resistant?** | Hybrid ML-KEM-768 (FIPS 203) + X25519 | No (Vulnerable to Shor's Algorithm) |


> **Streaming & file-size limits:** `encrypt`, `decrypt`, `combine`, and `sign` process files via streaming in 64 KB chunks with constant memory (~90 MB) for any practical file size (tested on 600 MB archives; ~0.03% authentication-tag overhead). The 10 MB limit (`MAX_ENV_FILE_SIZE`) applies only to `.env` files (`seal-env`), and 256 KB applies to JSON keys and signatures. Use the CLI (not the browser web UI) for large files.

## What `pq-seal` Does NOT Do
* **Scoped independent audit (not a full-repo enterprise audit):** The core cryptographic modules (`src/keys.js`, `src/shares.js`, `src/shamir.js`, `src/signatures.js`) have undergone an independent manual whitebox audit (see [`docs/reviews/`](docs/reviews/2026-12-independent-security-audit.md)), and we welcome additional full-scope community or third-party audits.
* **Not distributed MPC:** `M-of-N` recovery reconstructs the DEK in memory on the decrypting host (Threshold Secret Sharing); the host must be trusted at decryption time.
* **No Verifiable Secret Sharing (VSS):** A corrupted share causes AEAD authentication to fail without identifying which custodian's share was faulty.
* **No protection against a compromised host:** An attacker with root/admin access or process-memory visibility (`/proc/<pid>/environ`, debuggers, core dumps) can read secrets while `pq-seal run` executes.
* **No guaranteed memory wiping or hardware constant-time guarantees in JS:** Sensitive `Buffer`s are zeroed in `finally` blocks where possible, but Node.js/V8 garbage collection, immutable strings, and JIT compilation prevent hardware-level guarantees.
* **No cloud KMS, HSM, or hardware token integration:** Keys are local passphrase-encrypted JSON files (no AWS/GCP/Azure KMS, HashiCorp Vault, PKCS#11, or YubiKey backend), and there is no built-in PKI/CA.
* **No retroactive revocation or metadata hiding:** Rotating keys does not invalidate historical copies in `git history` or old backups; file sizes, recipient IDs, and `.env` variable names/comments/approximate value lengths remain visible.
* **No secret storage or out-of-band pinning in config:** `.pqseal.json` strictly rejects passphrases, passphrase files, and security-weakening options. Because `.pqseal.json` lives in the repository, `expectFp` inside it is a convenience check only—not out-of-band pinning (an attacker who controls a cloned repo could change both `pubKeys` and `expectFp`). For real pinning, always pass `--expect-fp` on the CLI or in CI.

## Why pq-seal?

> **Keys held by many hands: no single person holds the secret, and every file can be signed and source-verified.**

`age` and `SOPS` are excellent, and both now support post-quantum keys. Choose `pq-seal` when your problem looks like this:

1. **Multi-party key ceremonies across separate machines.** Each custodian unwraps *their own* share on *their own* device, protected by a passphrase for transport. Private keys never leave their owners, and one custodian alone cannot read the secret.
2. **Provenance, not just confidentiality.** Hybrid signatures (ML-DSA-65 + Ed25519) with freshness checks (`--max-age`) let you refuse to open or run a sealed file that a trusted signer did not sign.
3. **An offline Web UI** that interoperates with the CLI, for people who would rather not install anything.

### Example: three partners, any two can open the secret
```bash
# 1. Each partner generates a key pair on their own machine
pq-seal keygen alice
pq-seal keygen bob
pq-seal keygen carol

# 2. Seal the secret to all three public keys; 2 of 3 are required to open it
pq-seal encrypt secret.txt "alice.pub.json,bob.pub.json,carol.pub.json" vault.pqseal --threshold 2

# 3. (Optional) The officer signs the sealed file; anyone can check it
pq-seal keygen-sign officer
pq-seal sign vault.pqseal officer.sign.priv.json
pq-seal verify vault.pqseal vault.pqseal.pqsig officer.sign.pub.json --max-age 24h

# 4. Two partners each extract a passphrase-protected share on their OWN device
pq-seal unwrap-share vault.pqseal alice.priv.json alice.pqshare --protect
pq-seal unwrap-share vault.pqseal bob.priv.json   bob.pqshare   --protect

# 5. Whoever collects the two share files can open the secret
pq-seal combine vault.pqseal "alice.pqshare,bob.pqshare" secret.out.txt
```

With only one share, `combine` refuses: `Threshold requires at least 2 of 3 shares, got 1.`

> **Windows / PowerShell:** keep the quotes around comma-separated lists (`"a,b"`), otherwise PowerShell splits them into separate arguments.

> **Security note:** `combine` reconstructs the key in memory on the machine that runs it, so that machine must be trusted at that moment. This is threshold secret sharing, not distributed computation (see [What `pq-seal` Does NOT Do](#what-pq-seal-does-not-do)).

**Not the right tool?** If you need cloud KMS/HSM integration, use `SOPS`. If you want minimal, widely used file encryption, use `age`. See the comparison below.

## Comparison with `age` and `SOPS`
| Capability | `pq-seal` | `age` | `SOPS` |
| :--- | :--- | :--- | :--- |
| **Post-quantum hybrid encryption** | Built-in default (ML-KEM-768 + X25519, custom transcript combiner — see [SPEC.md Section 4.1](SPEC.md#41-design-rationale-custom-x-wing-inspired-combiner-vs-ietf-x-wing--hpke)) | Native hybrid ML-KEM-768 + X25519 recipients (since 1.3.0; default for new keys in 1.4.0) | Via `age` key backend |
| **Native M-of-N threshold (Shamir)** | Built-in (`--threshold M`) + cross-device `.pqshare` transport | No native Shamir splitting (multi-recipient is 1-of-N) | Supported via key groups (`--shamir-secret-sharing-threshold`) |
| **Diff-friendly structured encryption** | `.env` value-only encryption with key-binding AAD | Whole-file / stream encryption only | YAML, JSON, ENV, INI, binary |
| **Built-in detached signatures** | Hybrid ML-DSA-65 + Ed25519 with timestamp freshness checks | No (encryption only, by design) | No (internal MAC authentication only) |
| **In-memory secret execution** | `pq-seal run` (dangerous-env blocklist + `--only`) | External wrapper / piping | `sops exec-env` / `sops exec-file` |
| **Cloud KMS / HSM / SSH keys** | Not supported (local passphrase-encrypted JSON keys) | SSH keys + plugins (e.g. YubiKey) | Native AWS/GCP/Azure KMS, HashiCorp Vault (Transit), PGP, `age` |
| **Runtime & maturity** | Node.js (>=20.19) + browser Web UI; independently audited core cryptography (v3.13.0) | Static Go binary; widely adopted | Static Go binary; widely adopted |

*Comparison last verified: December 2026.*

**When to choose which:** Use `age` for minimal, widely used file encryption (now post-quantum by default); use `SOPS` for structured secrets backed by cloud KMS; use `pq-seal` when you need **built-in hybrid signatures, cross-device threshold share transport (`.pqshare`), and an offline Web UI** alongside post-quantum encryption and `.env` execution, without cloud KMS dependencies.

* **Migrating existing secrets?** See [docs/MIGRATION.md](docs/MIGRATION.md) for zero-plaintext-on-disk pipe recipes from `.env`, `age`, and `SOPS` (and [docs/KEY_CEREMONY.md](docs/KEY_CEREMONY.md) for multi-party key ceremonies).

## Security & Audit Status

| Stage | Status |
| :--- | :--- |
| Internal self-audit | Done: findings and remediations in [AUDIT.md](AUDIT.md), formal spec & KATs in [SPEC.md](SPEC.md), threat model in [THREAT_MODEL.md](THREAT_MODEL.md) |
| Community review | In progress: [PR #7](https://github.com/hama-o/pq-seal/pull/7) (web/CLI `.env` quote-parsing parity, fixed as `F-15`, credited in [CHANGELOG.md](CHANGELOG.md)); [Issue #5](https://github.com/hama-o/pq-seal/issues/5) open for further review |
| Independent third-party cryptographic audit | **Done (core cryptography, v3.13.0):** [Full Report](docs/reviews/2026-12-independent-security-audit.md) by [Muhammad Shahid](https://www.upwork.com/freelancers/~01a5472861c36d18a8); open to additional independent reviews |

See [SECURITY.md](SECURITY.md) for full audit scope, operational warnings, and vulnerability disclosure. Additional independent third-party or community reviews are always welcome.

## GitHub Actions (CI/CD)
Decrypt `.env.pqseal`, rotate keys, inspect metadata, or verify & decrypt build artifacts in one step:

```yaml
- name: Unseal production .env
  uses: hama-o/pq-seal@v3
  with:
    command: unseal-env
    input: .env.pqseal
    keys: ci-deploy.priv.json
    output: .env
    passphrase: ${{ secrets.PQ_SEAL_PASSPHRASE }}
```
