# Changelog

All notable changes to `@hama-o/pq-seal` are documented in this file.

## [3.14.0] - 2026-12-21
### Security (Independent Core Cryptography Audit Remediations)
Published the verbatim independent manual whitebox cryptographic security review of `v3.13.0` (commit `c426ba8`) by [Muhammad Shahid](https://www.upwork.com/freelancers/~01a5472861c36d18a8) in [`docs/reviews/`](docs/reviews/2026-12-independent-security-audit.md) (**0 Critical, 0 High, 0 Medium**, 2 Low, 6 Informational) and remediated all actionable findings:
- **Future-Dated Signature Freshness Guard (`PQS-001`, `src/signatures.js`):** Applied the `+60s` future-timestamp rejection whenever either `--max-age` or `--min-signed-at` is enabled (previously enforced only inside the `--max-age` branch).
- **Archive-Specific Authorization Binding (`PQS-008`, `src/shares.js`, `src/cli.js`):** Added `--expect-sha256 <sha256>` (and `expectedSha256` API option) to `unwrap-share` and `verify-share` to verify the complete archive SHA-256 digest before releasing a share, and displayed the full archive SHA-256 in CLI output.
- **Strict `aadContext` Validation (`PQS-002`, `src/keys.js`, `index.d.ts`):** Accepted only 32-byte `Buffer` or `Uint8Array` values for `aadContext` (throwing on invalid types/lengths) and documented `WrapSecretOptions` in `index.d.ts`.
- **Protected Share Metadata & Version Validation (`PQS-003`, `PQS-005`, `src/shares.js`):** Enforced strict integer threshold bounds (`1 <= m <= n <= 255`) and `version === "pq-seal-v3"` validation in `decryptShareEnvelope`.
- **RFC 7914 & Runtime `scrypt` Bounds (`PQS-006`, `src/keys.js`, `SPEC.md`):** Rejected runtime-invalid `scrypt` tuples violating `N < 2^(16*r)` or exceeding the 256 MiB memory cap (`128 * r * (N + p + 2)`).
- **Canonical X25519 Key Validation & ML-KEM Cleanup (`PQS-007`, `src/keys.js`):** Rejected non-canonical X25519 recipient SPKI encodings on wrap and explicitly zeroed ML-KEM shared-secret buffers in `finally` blocks.
- **Regression Suite:** Added `tests/audit-remediations.test.js` covering `PQS-001` through `PQS-008`.

## [3.13.0] - 2026-12-14
### Security
- **Config Error Redaction (`src/config.js`):** Replaced raw `JSON.parse` error messages and echoed field values in `.pqseal.json` errors with fixed messages (and sanitized/length-bounded unknown field names) so malformed config files never leak file content prefixes in CLI or `doctor` output.

### Added
- **Read-Only Security Audit (`pq-seal doctor`, `src/doctor.js`):** Added an offline, non-recursive directory auditor (`pq-seal doctor [dir] [--json] [--strict]`) that checks private key JSON/permissions, `.pqseal.json` schema and repository-trust warnings, sealed file headers (`*.pqseal`/`*.env.pqseal`), plaintext `.env` and unprotected `.pqshare` files, `.pqsig` envelopes, Git pre-commit hook installation, Node.js `engines.node`, and passphrase environment variables — without decrypting, prompting for passphrases, following symlinks, or writing files. All output is sanitized against ANSI/OSC control sequences.

### Safety
- **Empty-Input Pipeline Guard (`--allow-empty`):** `seal-env` now refuses to write an output file when 0 variables are found (empty input or comments-only `.env`), and `encrypt -` refuses 0-byte `stdin` streams before creating any output file or writing to `stdout`. This prevents silent data loss when an upstream pipe producer (such as `age -d` or `sops decrypt`) fails without `pipefail`. Pass `--allow-empty` to explicitly permit empty sealing.

## [3.12.1] - 2026-12-12
### Security
- **Broader Dangerous Environment Variable Blocklist (`src/run.js`):** Expanded `DANGEROUS_ENV_REGEX` to block `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `PATH`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `RUBYOPT`, `RUBYLIB`, `PERL5OPT`, `PERL5LIB`, `BASH_ENV`, `ENV`, `IFS`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `GIT_SSH_COMMAND`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `SSL_CERT_FILE` by default (explicit `--allow-dangerous-env` override preserved).
- **Allowlist Env Injection (`pq-seal run --only KEY1,KEY2`):** Added `--only` allowlist filtering to inject only explicitly listed variables from sealed `.env.pqseal` files and fail closed if any requested key is missing.
- **Passphrase Environment Scrubbing (`src/run.js`):** Scrubs both `PQ_SEAL_PASSPHRASE` and `PQ_SEAL_SHARE_PASSPHRASE` from child process environments.
- **Verify-Before-Run (`pq-seal run --verify`):** Supports hybrid signature verification (with optional `--expect-fp`, `--max-age`, `--min-signed-at`) over the exact in-memory bytes before unsealing and spawning.
- **Windows `.cmd`/`.bat` Safe Spawning (`src/run.js`):** Rejects `.cmd`/`.bat` commands or arguments containing `cmd.exe` metacharacters (`& | < > ^ " % ! CR LF`) fail-closed and runs validated batch scripts via `cmd.exe /d /s /c` with `shell: false` for Node.js `CVE-2024-27980` compatibility.
- **Pre-Commit Private Key Guard (`src/precommit.js`):** Blocks staging or committing `*.priv.json` private key files alongside unsealed `.env` and unencrypted `.pqshare` files.
- **Minimal Share Unlocking (`combine`):** Confirmed and regression-tested that `combine` unlocks only the first `M` shares required by the file's threshold without prompting for or decrypting extra shares.

## [3.12.0] - 2026-12-12
### Added
- **In-Memory Execution (`pq-seal run`, `src/run.js`):** Decrypts `.env.pqseal` directly in memory and injects variables into a child process (`-- <cmd> [args...]`) without writing plaintext `.env` files to disk; scrubs `PQ_SEAL_PASSPHRASE` from the child environment, supports `--no-override`, and forwards `SIGINT`/`SIGTERM` and exit codes.
- **Passphrase-Protected `.pqshare` Files (`src/shares.js`, `src/cli.js`):** Added `--protect`, `--share-passphrase-file`, and `--share-passphrase` to `unwrap-share` and `combine`, encrypting share envelopes (`pq-seal-share-encrypted`) via `scrypt` + `AES-256-GCM` with AAD bound to `format`, `headerSha256`, `custodianId`, and `threshold` (backward-compatible with plain `.pqshare` files).
- **Git Pre-Commit Guard (`pq-seal pre-commit`, `src/precommit.js`):** Inspects staged git blobs (`git cat-file blob`) or explicit paths to block unsealed `.env`, tampered `.env.pqseal`, and unencrypted `.pqshare` files; supports `--install [--force]` to write `.git/hooks/pre-commit`.
- **TypeScript Definitions & Tests:** Updated `index.d.ts` for all `v3.11.0`/`v3.12.0` APIs and added `tests/v312-run-sharepass.test.js`.
### Security
- **Web UI `.env` Escaped-Quote Parity (`F-15`):** Updated `hasUnclosedQuote` in `docs/pqseal-web.js` to handle backslash-escaped quotes across `'`, `"`, and `` ` `` matching `src/env.js`, and added `WebInterop 5` parity tests in `tests/web-interop.test.js`. Thanks to `@flaviomartil` (PR #7)!

## [3.11.0] - 2026-12-12
### Added
- **Cross-Device Share Transport (`src/shares.js`, `src/cli.js`):** Added `unwrap-share`, `verify-share`, and `combine` commands for both binary `.pqseal` and `.env.pqseal` files, binding each `.pqshare` envelope to `headerSha256` and `format`, rejecting duplicate `custodianId` or Shamir `x` coordinates, and delegating decryption via `precomputedDek` without duplicating crypto loops.
- **Signature Timestamp Policy (`src/signatures.js`, `src/cli.js`):** Added `--max-age <30s|15m|24h|7d>` and `--min-signed-at <ISO>` to `verify` and `decrypt --verify`, rejecting >60s future clock skew and legacy `v2` signatures.
- **Documentation & Tests:** Added Section 3 to `THREAT_MODEL.md`, `.pqshare` & timestamp specs to `SPEC.md`, updated `AUDIT.md`/`SECURITY.md`, and added `tests/v311-shares-time.test.js`.

## [3.10.0] - 2026-12-11

- **macOS FIFO/Process-Substitution Fix (`src/stream.js`):** Replaced mixed `FileHandle`/stream wrappers for non-regular files with direct sequential `FileHandle.read(..., null)` reads, fixing silent hangs on macOS FIFOs and `/dev/fd/*`.

### Security & Reliability
- **Explicit Overwrite Guard (`--force`):** CLI commands (`encrypt`, `decrypt`, `seal-env`, `unseal-env`, `sign`, and non-`--in-place` `rotate` / `rotate-env`) now refuse to overwrite existing output files by default; pass `--force` to overwrite intentionally.
- **Minimum Passphrase Length:** `keygen` and `keygen-sign` now enforce a minimum passphrase length of 8 characters (unlocking existing keys remains backward-compatible).
- **Consistent `0o600` Permissions:** Standardized `0o600` permissions on atomic temp files written from `stdin` (`encrypt`, `seal-env`) on Unix-like systems.
- **Fair File-to-File Benchmark:** Updated `tests/benchmark.js` and `README.md` to compare file-to-file encryption/decryption fairly on a 1 MB payload.
- **Cross-Platform CI & Clean npm Install Verification:** Expanded CI matrix to `ubuntu-latest`, `windows-latest`, and `macos-latest` (Node 20 & 22) and added a clean `npm pack` + install smoke test job (`test-npm-pack`).

## [3.9.1] - 2026-12-11
### Security & Bug Fixes
- **Non-Regular File / FIFO Handling (`src/stream.js`):** Fixed silent `0 bytes` data loss when encrypting non-regular files (such as Unix FIFOs or process substitution `<(...)`) by streaming them sequentially via `encryptStream`; rejected directories explicitly and guarded against infinite loops if an input file is truncated mid-read.
- **`.env` Escaped-Quote Fail-Closed Fix (`src/env.js`):** Updated `hasUnclosedQuote` to handle backslash-escaped quotes across single (`'`), double (`"`), and backtick (`` ` ``) delimiters, preventing multiline smuggling discrepancies with `dotenv`. Set explicit `0o600` mode on sealed `.env` temp files (Unix).
- **Atomic Verification Guard (`src/cli.js`):** Blocked combining `decrypt --verify` with `stdout` (`-`) output to preserve TOCTOU-safe signature verification.
- **Web UI Passphrase Hygiene (`docs/index.html`, `docs/app.js`):** Removed hardcoded `DemoPass2026!` defaults and in-memory `passphraseHint`; `Quick Setup` now generates a fresh random per-session passphrase via `crypto.getRandomValues()`.
- **Regression Tests:** Added `tests/hardening-v391.test.js` covering all four fixes.

## [3.9.0] - 2026-12-10
### Security
- **TOCTOU Race Protection on `verify-then-decrypt` (`F-10`):** `decryptFileStream` now computes the `SHA-256` digest of the exact ciphertext bytes read from the open file descriptor during decryption and verifies both `expectedSha256` and the detached hybrid signature (`verifyDigestSignature`) before `fsync`/`rename`, atomically deleting the `0600`/`wx` temp file on mismatch.
- **Input Size Caps & Private Key Permission Warnings (`F-11`):** Enforced a `256 KiB` cap on key/signature JSON files in the CLI, a `10 MiB` cap on `.env` files/stdin (`MAX_ENV_FILE_SIZE`), and SSH-style Unix warnings on `stderr` when private key permissions are broader than `0600`.
- **Zero-`'unsafe-inline'` Web UI & CSP Hardening (`F-12`):** Split `docs/index.html` into a DOM-free crypto module (`docs/pqseal-web.js`), UI controller (`docs/app.js`), and stylesheet (`docs/styles.css`), tightening CSP to `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'` and enforcing a `100 MiB` browser file cap.
- **Supply-Chain Hardening:** Pinned all GitHub Actions in `.github/workflows/ci.yml` and `release.yml` by full commit SHA and configured OIDC Trusted Publishing (`npm publish --provenance`) gated by a manually approved `npm-release` GitHub Environment.

### Added
- **Public Key Fingerprints & Pinning:** Added `pq-seal fingerprint <pubKey> [--json]`, recipient short fingerprint summaries on seal/rotate, and `--expect-fp <sha256>` pinning across `encrypt`, `seal-env`, `rotate`, `rotate-env`, `verify`, and `decrypt --verify` (plus `computePublicKeyFingerprint`, `normalizeFingerprintHex`, `matchesFingerprint` API exports and TypeScript definitions).
- **`THREAT_MODEL.md` & Known-Answer Tests (KATs):** Documented explicit security goals, non-goals, and `.env` metadata/value-length leakage; added deterministic `pq-seal-v3` KATs in `SPEC.md` and `tests/kat.test.js`.
- **Immutable `v3.7.0` Backward-Compatibility Fixtures & `CLI ↔ Web` Interop Suite:** Replaced synthetic `v2` compatibility data with real immutable fixtures generated by `@hama-o/pq-seal@3.7.0` (`tests/fixtures/v2/` with SHA-256 manifest), and added `tests/web-interop.test.js` testing bidirectional `CLI ↔ Web` encryption/decryption in CI.

## [3.8.1] - 2026-12-10
### Security
- **`.env` Control-Character Smuggling Fix (`F-09`):** Rejected unsafe control characters (lone CR, NUL, VT, FF, NEL, U+2028/U+2029, C0/DEL; tab remains allowed) inside `.env` comment and blank lines in both `src/env.js` (used by `seal-env`, `unseal-env`, and `inspect`) and `docs/index.html`, preventing parser-differential variable injection (`tests/env.test.js` `Env 9`).
- **GitHub Action Supply-Chain Fix (`action.yml`):** Changed default `package-version` from `'3.7.0'` to `'local'` so workflows using `hama-o/pq-seal@v3` always execute the tagged repository code with dependencies installed from the pinned `package-lock.json` (`npm ci --omit=dev`).

### Added
- **Legacy `pq-seal-v2` Compatibility Test Suite (`tests/compat-v2.test.js`):** Automated verification of unlocking `v2` KEM/signing keys, inspecting/decrypting/rotating `PQSL v2` binary archives and `pq-seal-env-v2` files (upgrading to `v3`), and verifying `v2` detached signatures.
- **CI Supply-Chain Verification & Dependabot:** Added `npm run build:web` with pinned `esbuild`, automated reproducible Web UI bundle diff checks (`git diff --exit-code docs/vendor/noble-bundle.js`), `npm audit`, and `.github/dependabot.yml`.

## [3.8.0] - 2026-12-09
### Security & Protocol (`pq-seal-v3`)
- Upgraded protocol to `pq-seal-v3` with X-Wing-style Hybrid KEM transcript binding (`SHA-256(ephX25519Pub || recX25519Pub || pqCipherText || recMlKemPub)`), non-circular header context AAD on wrapped shares, and authenticated `signedAt` timestamps with mandatory `signerId` matching (retaining full read compatibility for `pq-seal-v2`).
- Rewrote `.env` sealing as a fail-closed parser rejecting multiline/unclosed-quote values, duplicate keys, and injected non-assignment lines, with authenticated `keyCount` deletion detection.
- Removed all external `esm.sh` CDN imports from `docs/index.html`, bundled `@noble/*` locally into `docs/vendor/noble-bundle.js`, added a strict `Content-Security-Policy` (`connect-src 'none'`), and upgraded browser Shamir to branchless table-free `GF(2^8)`.
- Unified `.env` parsing between `src/env.js` and `src/inspect.js`, added `unrecognizedLinesCount` warnings, and stripped ANSI/control escape sequences from untrusted headers in `src/cli.js`.
- Added `fsync` before atomic `rename` in `src/rotate.js` and `src/stream.js`, plus warnings when rotation invalidates an existing `.pqsig` file.

## [3.7.0] - 2026-12-08
- Added hidden interactive passphrase prompts, `--passphrase-file` (`chmod 600` check on Unix), `keygen` overwrite protection, branchless table-free Shamir `GF(2^8)`, `inspect` command, `stdin`/`stdout` piping (`-`), and CI TypeScript verification (`tests/types.test.ts`).

## [3.0.0 – 3.6.0]
- Formalized `SPEC.md` and `AUDIT.md`, parser fuzzing & hardening, git-diff-friendly `.env` sealing, zero-plaintext key rotation (`rotate` / `rotate-env --in-place`), official GitHub Action, bundled `index.d.ts`, and CodeQL hardening.