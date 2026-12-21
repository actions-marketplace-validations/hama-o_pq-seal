# pq-seal v3.14.0 — Focused Reviewer Guide

Thank you for taking a look at `pq-seal`. You do **not** need to read the entire repository (~5.7k LOC). Below are the exact high-value security questions, the files to inspect, and how to run the test suite in under a minute.

- **Fixed Review Target:** tag [`v3.14.0`](https://github.com/hama-o/pq-seal/releases/tag/v3.14.0)
- **Completed Independent Audit (Core Crypto):** [`docs/reviews/2026-12-independent-security-audit.md`](docs/reviews/2026-12-independent-security-audit.md) (`src/keys.js`, `src/shamir.js`, `src/shares.js`, `src/signatures.js` at `v3.13.0` / `c426ba8`; remediated in `v3.14.0`)
- **Protocol Spec & KATs:** [`SPEC.md`](SPEC.md) | **Threat Model:** [`THREAT_MODEL.md`](THREAT_MODEL.md) | **Self-Audit:** [`AUDIT.md`](AUDIT.md)
- **Quick Local Setup:**
```bash
git clone https://github.com/hama-o/pq-seal.git
cd pq-seal && git checkout v3.14.0
npm ci && npm test
```

---

## Priority Review Questions (Pick Any 1–2 Areas)

### 1. Hybrid KEM Combiner & Share Wrapping AAD (`SPEC.md` §4, §4.1)
- **Files:** `src/keys.js`, `src/stream.js`, `src/env.js`
- **Questions:**
  - Is the custom X-Wing-inspired combiner (`HKDF-SHA256` with `transcriptHash = SHA-256(ephX25519Pub_DER || recX25519Pub_DER || pqCipherText || recMlKemPub)` and `recipientId`) vulnerable to ciphertext/key substitution, multi-recipient re-binding, or domain-separation ambiguities?
  - Does the non-circular `aadContext` hash on wrapped shares prevent header-downgrade or cross-format replay between `PQSL v3` binary files and `pq-seal-env-v3`?

### 2. Shamir `GF(2^8)` & Cross-Device `.pqshare` Envelopes (`SPEC.md` §6, §6.1)
- **Files:** `src/shamir.js`, `src/shares.js`
- **Questions:**
  - Are there edge cases in branchless `GF(2^8)` arithmetic (`0x11b`) or Lagrange interpolation (e.g., `M=2`, `N=255`, duplicate/zero `x` coordinates, malformed share lengths)?
  - In `pq-seal-share-encrypted`, is the AAD binding (`format`, `headerSha256`, `custodianId`, `m`, `n`) sufficient to prevent cross-file or cross-custodian share substitution?

### 3. `.env` Fail-Closed Parser & CLI/Web Parity (`SPEC.md` §8)
- **Files:** `src/env.js`, `src/inspect.js`, `docs/pqseal-web.js`
- **Questions:**
  - Can an attacker craft a `.env` file that passes `seal-env` (or the Web UI) while smuggling unencrypted lines, control characters, or multiline values that `dotenv` parses differently?
  - Can `keyCount` deletion detection or `keyName` AAD binding be bypassed?

### 4. CLI / OS Trust Boundaries (`run`, `doctor`, `config`, `pre-commit`)
- **Files:** `src/run.js`, `src/doctor.js`, `src/config.js`, `src/precommit.js`, `src/cli.js`
- **Questions:**
  - Can a sealed `.env.pqseal` bypass `DANGEROUS_ENV_REGEX` in `pq-seal run` (or exploit Windows `.cmd`/`.bat` argument handling) to achieve unexpected code execution?
  - Can a malicious cloned repository trick `pq-seal doctor` or `.pqseal.json` loading into symlink traversal, terminal escape injection, or file writes/leaks?

---

## Explicitly Out of Scope (Known Non-Goals)
Per [`THREAT_MODEL.md`](THREAT_MODEL.md), please do not spend time reporting:
- Compromised host / root attacker reading `/proc/<pid>/environ` or memory during decryption.
- V8/JavaScript GC retaining immutable string copies or lack of hardware constant-time guarantees.
- `.env` metadata visibility (key names, comments, approximate value lengths) or lack of VSS/KMS/PKI.

## How to Report Findings
- **Security vulnerabilities:** GitHub Private Vulnerability Reporting (*Security -> Advisories -> Report a vulnerability*) per [`SECURITY.md`](SECURITY.md).
- **Design feedback / non-exploitable hardening:** Comment on [Issue #5](https://github.com/hama-o/pq-seal/issues/5). All contributors are credited in `CHANGELOG.md` and `AUDIT.md`.