# Independent Cryptographic Security Audit — `pq-seal` v3.13.0

## Audit Summary

| Field | Details |
| :--- | :--- |
| **Target** | `pq-seal` `v3.13.0` (commit `c426ba8`) |
| **Review Date** | 21 December 2026 |
| **Auditor** | [**Muhammad Shahid**](https://www.upwork.com/freelancers/~01a5472861c36d18a8) (Independent Security Researcher) |
| **Review Type** | Manual white-box cryptographic security review with executable validation & OpenSSL differential testing |
| **Scope** | `src/keys.js`, `src/shamir.js`, `src/shares.js`, `src/signatures.js` |
| **Findings Summary** | **0 Critical, 0 High, 0 Medium**, 2 Low, 6 Informational |
| **Full Report (PDF)** | [`Independent_Security_Review.pdf`](./Independent_Security_Review.pdf) (published verbatim) |

> **Key Outcome:** No critical, high, or medium severity vulnerabilities were found. No evidence of signature forgery or plaintext recovery without the required private keys or `M` custodian shares was identified.

---

## Findings & Remediation Log (`v3.14.0`)

All actionable findings were verified with regression tests in `tests/audit-remediations.test.js` and remediated in `v3.14.0` without breaking `pq-seal-v3` or legacy `pq-seal-v2` wire compatibility. Format-breaking hardening items are scheduled for `pq-seal-v4`.

| ID | Severity | Finding | Location | Status & Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **PQS-001** | Low | Future-dated signatures accepted when only `--min-signed-at` is set | `src/signatures.js` | **Fixed (`v3.14.0`):** Moved the `+60s` future-timestamp rejection outside the `maxAgeMs` branch so it applies whenever either `--max-age` or `--min-signed-at` is set. |
| **PQS-008** | Low | Missing archive-specific authorization binding during detached share release | `src/shares.js`, `src/cli.js` | **Fixed (`v3.14.0`):** Added `--expect-sha256` to `unwrap-share` and `verify-share` (plus `expectedSha256` API option) to verify the full archive SHA-256 digest before releasing a share, and displayed the full archive SHA-256 in CLI output. |
| **PQS-002** | Informational | Non-Buffer `aadContext` silently ignored | `src/keys.js`, `index.d.ts` | **Fixed (`v3.14.0`):** Enforced strict 32-byte `Buffer` or `Uint8Array` validation for `aadContext` (throwing on invalid types/lengths) and documented `WrapSecretOptions` in `index.d.ts`. |
| **PQS-003** | Informational | Share-at-rest AAD encoding is not injective | `src/shares.js` | **Mitigated (`v3.14.0`):** Enforced strict integer validation of `threshold.m` and `threshold.n` (`1 <= m <= n <= 255`) on `decryptShareEnvelope` and `encryptShareEnvelope`. Length-prefixed AAD fields planned for `pq-seal-v4`. |
| **PQS-004** | Informational | `v3` signing message is not injective in `(signerId, signedAt)` | `src/signatures.js` | **Acknowledged / Scheduled for `v4`:** Practically mitigated in `v3` by mandatory matching against the verifier's trusted `signerPubKey.id`. Length-prefixed signing inputs planned for `pq-seal-v4`. |
| **PQS-005** | Informational | Key-file and share-envelope labels are not authenticated | `src/keys.js`, `src/signatures.js`, `src/shares.js` | **Partially Fixed (`v3.14.0`) / Scheduled for `v4`:** Enforced strict `version === "pq-seal-v3"` check in `decryptShareEnvelope`. Key `id` remains an unauthenticated human label in `v3` (use `pq-seal fingerprint` / `--expect-fp` for cryptographic identity); authenticating `id` is planned for `pq-seal-v4`. |
| **PQS-006** | Informational | `scrypt` bounds admit parameters that OpenSSL rejects | `src/keys.js`, `SPEC.md` | **Fixed (`v3.14.0`):** Added RFC 7914 (`N < 2^(16*r)`) and 256 MiB runtime memory (`128 * r * (N + p + 2) <= 256 MiB`) checks to `validateScryptParams` and updated `SPEC.md`. |
| **PQS-007** | Informational | Non-canonical X25519 recipient public key yields unopenable entry | `src/keys.js` | **Fixed (`v3.14.0`):** Rejected non-canonical X25519 SPKI encodings (bit 255 set, u-coordinate >= 2^255 - 19, or non-canonical DER) during `wrapSecret`. |
| *Hardening* | Observation (§3.1) | Separate ML-KEM `sharedSecret` arrays not explicitly zeroed | `src/keys.js` | **Fixed (`v3.14.0`):** Explicitly zeroed `pqSecret` in `finally` blocks on both `wrapSecret` and `unwrapSecret`. |