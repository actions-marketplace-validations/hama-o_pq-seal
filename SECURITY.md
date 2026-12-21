# Security Policy

## Project Maturity & Audit Status
`pq-seal` is an open-source cryptographic engineering project implementing NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 204 (`ML-DSA-65`), `X25519`, `Ed25519`, and `AES-256-GCM`.

## Independent Security Audits

| Date | Version / Commit | Auditor | Scope | Report |
| :--- | :--- | :--- | :--- | :--- |
| Dec 2026 | `v3.13.0` (`c426ba8`) | [**Muhammad Shahid**](https://www.upwork.com/freelancers/~01a5472861c36d18a8) (Independent Security Researcher) | Core Cryptography (`src/keys.js`, `src/shares.js`, `src/shamir.js`, `src/signatures.js`) | [Full Report](docs/reviews/2026-12-independent-security-audit.md) |

**Audit Policy:** `pq-seal` is an independently audited, open-source project. All reported findings from the review above have been verified and addressed (see the linked report for details). We remain open and ready for further independent third-party or community audits — anyone wishing to inspect or audit the codebase can start with [`REVIEW_GUIDE.md`](REVIEW_GUIDE.md) and [`SPEC.md`](SPEC.md).

**Verification Layers:** In addition to the independent core cryptography audit above, `pq-seal` maintains an internal self-audit ([AUDIT.md](AUDIT.md)), an explicit threat model ([THREAT_MODEL.md](THREAT_MODEL.md)), deterministic KATs ([SPEC.md](SPEC.md)), adversarial tests, and continuous static analysis (GitHub CodeQL).

| Version | Supported | Status |
| :--- | :--- | :--- |
| `v3.14.x` | Yes | Current release line (independent core cryptography audit remediations `PQS-001`..`PQS-008`, `--expect-sha256` on share release, `pq-seal doctor`, `pq-seal run`, protected `.pqshare`) |
| `v3.10.x – v3.13.x` | Yes | Previous stable releases (security fixes only; upgrade to `v3.14.x` recommended) |
| `< v3.10.0` | No | End of life |

> **Backward Compatibility:** `v3.14.x` writes the hardened `pq-seal-v3` format by default while retaining full read/decrypt/verify/rotate compatibility with legacy `pq-seal-v2` archives, `.env.pqseal` files, keys, and `.pqsig` signatures (verified continuously against immutable `v3.7.0` fixtures).

## Operational Security Warnings

### Custodian Revocation vs. Git History & Old Backups
Running `pq-seal rotate` or `pq-seal rotate-env --in-place` generates a brand-new `DEK` and prevents a revoked custodian from decrypting the **new** file or any future secrets added to it. However, **key rotation cannot retroactively prevent a revoked custodian from decrypting older copies** of the file stored in `git history`, CI artifacts, or previous backups.

If a custodian departs under adverse circumstances or a private key is suspected of compromise, you **must also rotate the underlying secrets themselves** (database passwords, API tokens, signing credentials) in addition to running `pq-seal rotate`.

### Detached Signatures After Rotation
Rotating a sealed file changes its ciphertext and header, which **invalidates any pre-existing detached `.pqsig` signature**. Always re-sign rotated archives if signature verification is part of your workflow.

### Public Key Verification & Pinning
`pq-seal` does not include a built-in PKI or Certificate Authority. Always verify recipient and signer `.pub.json` files out-of-band using `pq-seal fingerprint <pubKey>` and pin them in automation with `--expect-fp <sha256>`.

### `.env` Metadata & Value-Length Disclosure
In `.env` mode, variable names, ordering, comments, and approximate plaintext value lengths remain visible (because `AES-256-GCM` ciphertext length equals plaintext length). See [THREAT_MODEL.md](THREAT_MODEL.md) for full details and mitigations.

### File Permissions on Windows
POSIX file modes (`0o600`) applied to private keys and decrypted files are enforced on Unix-like systems (Linux/macOS) only. On Windows, rely on NTFS ACLs and full-disk encryption (e.g., BitLocker).

### Unwrapped Share Files (`.pqshare`)
Files produced by `pq-seal unwrap-share` contain raw Shamir share material (Base64-encoded without a passphrase) for a single target file. Always transmit `.pqshare` files over end-to-end encrypted channels, keep `0600` permissions, and securely delete them immediately after running `pq-seal combine`.
Prefer passphrase-protected shares (`pq-seal unwrap-share ... --protect` or `--share-passphrase-file`) whenever `.pqshare` files cross devices or untrusted storage. Before releasing a share, authenticate the full target archive with `--expect-sha256 <sha256>` (obtained over a trusted channel) to prevent mixed-archive share release (`PQS-008`).

### Signature Timestamp Policies (`--max-age` / `--min-signed-at`)
Timestamp freshness checks rely on the verifying machine's local clock (allowing up to 60 seconds of future skew) and intentionally reject legacy `pq-seal-v2` signatures because `signedAt` was not authenticated in `v2`.

## Reporting a Vulnerability
If you discover a cryptographic flaw, implementation bug, or security vulnerability:

1. **Do not** open a public GitHub Issue with exploit details.
2. Report it privately using GitHub's **Private Vulnerability Reporting** (Security tab -> Advisories -> Report a vulnerability).
3. Include a clear description, reproduction steps, and potential impact.

We aim to acknowledge all security reports within 72 hours.