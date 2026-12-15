# Post-Audit Roadmap (`pq-seal`)

This document tracks architectural improvements that are **intentionally deferred** until after an independent cryptographic review of `pq-seal-v3`. Freezing the wire format during review keeps the audit target small, stable, and verifiable.

## Why Format Changes Are Deferred
Breaking wire-format changes (`pq-seal-v4`) should incorporate feedback from external cryptographers rather than introducing unreviewed complexity beforehand. All `v3.13.x` releases remain strictly compatible with `pq-seal-v3` (and read-compatible with legacy `pq-seal-v2`).

---

## Deferred Items (Candidates for `pq-seal-v4` / Post-Audit)

1. **Standardized Hybrid KEM (`IETF X-Wing` / `HPKE`):**
   - Current `pq-seal-v3` uses a custom `HKDF-SHA256` transcript combiner for native `WebCrypto` compatibility (`SPEC.md` §4.1).
   - Post-audit, evaluate migrating new writes in `pq-seal-v4` to standardized IETF X-Wing or RFC 9180 HPKE once finalized, while preserving `v3`/`v2` read compatibility.

2. **Authenticated `.env` Comments & Optional Value-Length Padding:**
   - In `pq-seal-env-v3`, variable names, comments, and exact value byte lengths remain visible (`THREAT_MODEL.md` §2).
   - Post-audit, consider authenticating full file structure (including comments/blank lines) and offering optional padded `.env` value modes for length-sensitive tokens.

3. **Verifiable Secret Sharing (VSS) Commitments:**
   - Currently, a corrupted Shamir share triggers a generic `AES-256-GCM` decryption failure without identifying the faulty share (`SPEC.md` §6).
   - Post-audit, evaluate lightweight per-share commitments to pinpoint invalid or malicious shares during multi-party recovery.

4. **Hardware Token / KMS Key Backends:**
   - Explore optional plugin/backend support for hardware-backed keys (e.g., YubiKey/PKCS#11 or OS keychains) without adding cloud-server requirements to the core offline CLI.

5. **Independent Security Review & Grant Funding:**
   - Gather targeted community/academic feedback on `v3.13.0` (`REVIEW_GUIDE.md`).
   - Pursue a scoped independent review and/or open-source security audit funding (e.g., NLnet, OSTIF, Sovereign Tech Agency) prior to declaring `pq-seal` suitable for high-value production secrets.