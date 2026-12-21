# Threat Model — `@hama-o/pq-seal`

This document defines what `pq-seal` is designed to protect against, what it explicitly does **not** protect against, and the operational assumptions required for secure use.

## 1. Security Goals & In-Scope Threats

| Threat | Mitigation in `pq-seal` |
| :--- | :--- |
| **"Harvest Now, Decrypt Later" (Quantum Adversary)** | Hybrid KEM (`ML-KEM-768` FIPS 203 + `X25519`) combined with X-Wing-style transcript hashing (`pq-seal-v3`). Confidentiality holds if **either** primitive remains unbroken. |
| **Single Custodian Compromise / Insider Threat** | M-of-N threshold sealing via Shamir's Secret Sharing over `GF(2^8)` (table-free, branchless). Fewer than `M` shares reveal zero information about the Data Encryption Key (DEK). |
| **Ciphertext Tampering, Truncation & Reordering** | Chunked `AES-256-GCM` with per-chunk nonces, sequential indices, final-chunk flag (`0x01`), and `headerHash` bound into every chunk's AAD. Atomic writes (`wx`, `0600`, `fsync`, `rename`) discard unauthenticated output. |
| **Key-Swapping, Deletion & Smuggling in `.env`** | Each variable value is encrypted with `headerHash || ":env:" || keyName` as AAD. Authenticated `keyCount` detects silent deletion. Fail-closed parser rejects multiline values, duplicate keys, injected lines, and unsafe control characters (`F-09`). |
| **TOCTOU Race on `verify-then-decrypt`** | `decryptFileStream` computes the SHA-256 digest of the exact ciphertext bytes read from the open file descriptor during decryption and verifies the hybrid signature (`ML-DSA-65 + Ed25519`) before `fsync`/`rename`. |
| **Private Key Theft at Rest** | Private keys are encrypted with `scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM` with version-bound AAD, created with `0600` permissions on Unix, and warn on overly broad permissions. |
| **Web UI Supply-Chain & Exfiltration** | Zero third-party CDNs; `@noble/*` is bundled locally with reproducible CI diff checks. Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'`). |
| **Cross-File Share Replay & Duplicate Share Forgery** | Each `.pqshare` envelope binds `headerSha256` and `format`; `combine` rejects mismatched headers, duplicate `custodianId`, and duplicate/zero Shamir `x` coordinates. |
| **Stale or Replayed Signatures** | Optional `--max-age` and `--min-signed-at` policies enforce freshness on `pq-seal-v3` signed timestamps and reject legacy `v2` signatures. |
| **Plaintext `.env` Sprawl on Disk** | `pq-seal run` decrypts `.env.pqseal` directly in memory into the child process environment (scrubbing `PQ_SEAL_PASSPHRASE`), avoiding plaintext `.env` files on disk. |
| **Accidental Commit of Unsealed Secrets** | `pq-seal pre-commit` inspects staged git blobs and blocks unsealed `.env`, tampered `.env.pqseal`, and unencrypted `.pqshare` files. |

pq-seal run blocks execution-hijacking variables (NODE_OPTIONS, LD_PRELOAD, PATH, etc.) by default unless --allow-dangerous-env is passed, and supports --verify for TOCTOU-safe signature checks. Note that child process environment variables remain readable by processes running as the same OS user (e.g., /proc/<pid>/environ on Linux).

## 2. Explicit Non-Goals & Out-of-Scope Threats

1. **Compromised Endpoint / Malicious OS / Root Attacker:**
   If the machine running `pq-seal` (or the browser) is compromised with malware, keyloggers, or memory scrapers, plaintext secrets and passphrases can be captured while in use.
2. **Metadata Leakage (especially in `.env` mode):**
   * **`.env` variable names, ordering, comments, and total key count** are intentionally left in plaintext to preserve readable `git diff` history.
   * **Approximate value lengths are leaked:** `AES-256-GCM` ciphertext length equals plaintext length. An observer with access to `.env.pqseal` can infer the exact byte length of passwords, API keys, or tokens (no length padding is applied in `v3`). If value lengths are sensitive, use binary `pq-seal encrypt` on an archive or pad values before sealing.
   * **Binary `.pqseal` files** expose recipient IDs, threshold policy (`M-of-N`), chunk size, and approximate file size.
3. **Unauthenticated `.env` Comments & Blank Lines (until `v4`):**
   While control-character smuggling in comments/blank lines is rejected fail-closed, the literal text of comments and whitespace outside `KEY=VALUE` assignments is not covered by the header MAC in `pq-seal-env-v3`.
4. **Public Key Distribution & Identity Verification (PKI):**
   `pq-seal` does not include a Certificate Authority or Web of Trust. An attacker who can substitute a recipient's `.pub.json` file before sealing can redirect secrets. **Mitigation:** Verify keys out-of-band using `pq-seal fingerprint <pubKey>` and pin them in automation with `--expect-fp <sha256>`.
5. **Malicious Dealer / Single-Host Key Generation:**
   During M-of-N sealing or rotation, the dealer machine temporarily holds the plaintext DEK in memory while splitting shares. `pq-seal` does not implement Verifiable Secret Sharing (VSS) commitments (each share is AEAD-wrapped to its recipient, so a rogue custodian cannot forge another custodian's share, but a malicious dealer could distribute inconsistent shares).
6. **JavaScript Runtime Memory Zeroization:**
   `Buffer` and `Uint8Array` objects holding key material are explicitly zeroed via `.fill(0)` in `finally` blocks, but V8 garbage collection may retain copies of immutable JS strings (such as passphrases or Base64-encoded fields) until collected.
7. **Streaming to `stdout` (`-`):**
   When decrypting binary streams to `stdout`, each chunk is authenticated before emission, but earlier chunks are written before later chunks are verified. Always decrypt to a file path for atomic all-or-nothing delivery.
8. **Side-Channel Attacks Beyond Cache-Timing in Shamir:**
   While Shamir `GF(2^8)` avoids secret-indexed lookup tables, full constant-time guarantees depend on the underlying Node.js OpenSSL / WebCrypto and `@noble/post-quantum` implementations.
9. **Unix File Permissions (`0o600`) on Windows:**
   POSIX file modes (`0o600`) enforced on private keys, decrypted files, and temporary files apply to **Unix-like systems (Linux/macOS)** only. On **Windows**, Node.js POSIX modes do not configure NTFS ACLs or provide equivalent user isolation; rely on OS-level NTFS permissions and full-disk encryption (e.g., BitLocker).

## 3. Cross-Device Share Transport (`unwrap-share` / `combine`)

When custodians unwrap Shamir shares on separate machines and transport them to a combiner host (`pq-seal unwrap-share` -> `pq-seal combine`), the following additional threats apply:

1. **Share Interception in Transit:**
   Each unwrapped share file (`type: "pq-seal-share", version: "pq-seal-v3" `) contains raw Shamir share material for a single file's DEK. If an attacker intercepts `M` unwrapped shares (or `M-1` shares plus compromises one custodian), they can reconstruct the DEK and decrypt the target file. **Mitigation:** Protect `.pqshare` files with a passphrase (`--protect` or `--share-passphrase-file`, which encrypts the share via `scrypt` + `AES-256-GCM` with header-bound AAD), transmit them over end-to-end encrypted channels, enforce `0600` permissions, and delete them immediately after `combine`.
2. **Cross-File Share Mixing / Replay:**
   An attacker might feed shares unwrapped for File A into a `combine` operation for File B. **Mitigation:** Every `.pqshare` envelope binds `headerSha256` (and `format`) to the exact sealed file header; `combine` rejects any share whose `headerSha256` does not match the target file.
3. **Combiner Host Compromise:**
   The machine running `combine` reconstructs the DEK and plaintext in memory. Separation of duties protects **long-term custodian private keys** (which never leave each custodian's device), not the single-file plaintext on a compromised combiner host.
4. **Signature Timestamp Policy (`--max-age` / `--min-signed-at`):**
   Timestamp enforcement relies on the local clock of the verifying machine and is strictly rejected on legacy `pq-seal-v2` signatures where `signedAt` is not cryptographically bound.
5. **Mixed-Archive / Archive Substitution During Share Release (`PQS-008`):**
   An attacker presenting a crafted file (e.g., header from Archive A paired with ciphertext body from Archive B) could trick custodians into releasing shares that decrypt Archive A. **Mitigation:** Custodians should verify the full archive SHA-256 digest out-of-band and enforce it via `--expect-sha256 <sha256>` on `unwrap-share` and `verify-share`.