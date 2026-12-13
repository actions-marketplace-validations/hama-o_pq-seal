# Key Ceremony & Disaster Recovery Guide

This guide describes an operational workflow for multi-party secret custody with `pq-seal`. Each custodian keeps their own private key on their own device, verifies public keys out-of-band, and participates in recovery without ever sharing their private key.

> **Security model reminder:** `combine` reconstructs the data encryption key (DEK) in memory on the machine where it runs. Treat that recovery machine as trusted for the duration of the operation. This is threshold secret sharing (Shamir over GF(2^8)), not distributed computation (MPC).

---

## 1. Key Generation on Separate Devices

Each custodian generates their own hybrid KEM key pair locally on their own machine (never on a shared server):

```bash
# On Alice's machine
pq-seal keygen alice

# On Bob's machine
pq-seal keygen bob

# On Carol's machine
pq-seal keygen carol
```

Only the `*.pub.json` files are shared. Keep `*.priv.json` strictly local and backed up offline (encrypted). On Unix-like systems, `pq-seal` writes private keys with `0600` permissions.

---

## 2. Out-of-Band Fingerprint Verification

Before sealing any secret, each custodian prints their public key SHA-256 fingerprint and confirms it over an independent channel (voice call, video call, or in-person meeting):

```bash
pq-seal fingerprint alice.pub.json
pq-seal fingerprint bob.pub.json
pq-seal fingerprint carol.pub.json
```

Record the verified SHA-256 hex fingerprints outside the repository (e.g., in an internal runbook or CI secret) and pass them via `--expect-fp` during sealing and verification.

> **Note on `.pqseal.json`:** Never rely on `expectFp` stored inside a repository's `.pqseal.json` as out-of-band pinning. An attacker with commit access can replace both `pubKeys` and `expectFp`. Always pass `--expect-fp` explicitly on the CLI or in CI.

---

## 3. Sealing (M-of-N) and Detached Hybrid Signing

Seal the secret to all three custodians with a `2-of-3` threshold while pinning their verified fingerprints:

```bash
pq-seal encrypt secret.txt \
  -k alice.pub.json -k bob.pub.json -k carol.pub.json \
  vault.pqseal \
  --threshold 2 \
  --expect-fp <ALICE_FP> --expect-fp <BOB_FP> --expect-fp <CAROL_FP>
```

Optionally, a designated release or security officer signs the sealed archive with a separate hybrid signing key (ML-DSA-65 + Ed25519):

```bash
# One-time on the officer's machine
pq-seal keygen-sign officer
pq-seal fingerprint officer.sign.pub.json

# Sign the sealed archive
pq-seal sign vault.pqseal officer.sign.priv.json

# Anyone can verify authenticity and freshness before opening
pq-seal verify vault.pqseal vault.pqseal.pqsig officer.sign.pub.json \
  --expect-fp <OFFICER_FP> \
  --max-age 24h
```

---

## 4. Cross-Device Recovery (`unwrap-share --protect` + `combine`)

When recovery is needed, any `M` custodians (here 2 of 3) unwrap their own share on their own device. Always use `--protect` (or `--share-passphrase-file` in automation) so the `.pqshare` transport file is encrypted at rest during transit:

```bash
# On Alice's machine (prompts interactively for Alice's key passphrase, then share transport passphrase)
pq-seal unwrap-share vault.pqseal alice.priv.json alice.pqshare --protect

# On Bob's machine
pq-seal unwrap-share vault.pqseal bob.priv.json bob.pqshare --protect
```

Alice and Bob transmit `alice.pqshare` and `bob.pqshare` to the recovery operator (and share the transport passphrases over a separate channel). Because `combine` does not verify detached signatures on its own, the operator first verifies authenticity and freshness, then reconstructs the plaintext:

```bash
# Verify the detached signature before combining shares
pq-seal verify vault.pqseal vault.pqseal.pqsig officer.sign.pub.json \
  --expect-fp <OFFICER_FP> \
  --max-age 24h

# Combine the threshold shares
pq-seal combine vault.pqseal -s alice.pqshare -s bob.pqshare secret.recovered.txt
```

Delete the temporary `.pqshare` files and plaintext output as soon as the operation completes.

---

## 5. Periodic Custodian Readiness Checks (`verify-share`)

Do not wait for an incident to discover that a custodian lost their key or forgot their passphrase. Schedule periodic drills where each custodian verifies they can still unwrap their share without exposing the secret or writing any output file:

```bash
# Each custodian runs on their own device
pq-seal verify-share vault.pqseal alice.priv.json
pq-seal verify-share vault.pqseal bob.priv.json
pq-seal verify-share vault.pqseal carol.priv.json
```

---

## 6. Disaster Recovery Scenarios

### Scenario A: Lost Custodian (Key Lost or Custodian Unavailable)
Example: Carol lost her private key, and Dave is joining as the replacement custodian. Treat a lost key as potentially recoverable by someone else later?rotate the archive even if compromise is not proven.

1. Dave generates a new key pair on his machine (`pq-seal keygen dave`) and confirms his fingerprint out-of-band.
2. Alice and Bob (the remaining 2 of 3 custodians) rotate the archive to revoke Carol and authorize Dave with a brand-new DEK:

```bash
pq-seal rotate vault.pqseal \
  --old-key alice.priv.json --old-key bob.priv.json \
  --new-key alice.pub.json --new-key bob.pub.json --new-key dave.pub.json \
  vault.rotated.pqseal \
  --threshold 2 \
  --expect-fp <ALICE_FP> --expect-fp <BOB_FP> --expect-fp <DAVE_FP>
```

3. Re-sign `vault.rotated.pqseal` with the officer's signing key and have Alice, Bob, and Dave run `verify-share`.

### Scenario B: Compromised Custodian (Private Key Exposed)
Example: Bob's laptop or private key is suspected compromised.

1. **Rotate the archive immediately** using the uncompromised custodians (Alice and Carol) to revoke Bob and generate a fresh DEK (same `rotate` command as above, replacing Bob with a new key or custodian).
2. **Rotate every secret stored inside the file** (API keys, passwords, tokens, TLS keys) at its source. Rotating the `.pqseal` wrapper only protects *future* versions: a compromised custodian may already have recovered or copied the plaintext in a past ceremony, and old copies of the archive (`git` history, backups) remain decryptable by anyone holding `M` old shares or keys, including the compromised one.
3. Re-seal the newly rotated secrets, re-sign the file, and discard old `.pqshare` transport files.

---

## 7. Common Errors & Pitfalls

| Symptom / Error | Cause | Fix |
| :--- | :--- | :--- |
| PowerShell splits comma-separated keys or shares into multiple arguments | PowerShell treats unquoted `a,b` as an array token | Wrap lists in quotes (`"alice.pub.json,bob.pub.json"`) or use repeatable flags (`-k a -k b`, `-s s1 -s s2`). |
| `Threshold requires at least M of N shares, got K` | Fewer than `M` valid shares were supplied to `combine` or `decrypt` | Collect at least `M` distinct custodians' keys or `.pqshare` files. |
| `Share from "<id>" does not match target file header (possible cross-file mix/replay).` | A `.pqshare` was unwrapped from a different archive or an older pre-`rotate` version | Re-run `unwrap-share` against the exact current archive. |
| `Public key fingerprint mismatch for "<id>": got ..., expected ...` | Wrong key file, swapped key order, or tampered key | Re-verify fingerprints out-of-band via `pq-seal fingerprint <pubKey>`. |
| `Signature expired` / `--max-age` rejection | Signature timestamp is older than the allowed window (or clock skew) | Verify system clock and request a fresh signature from the officer. |
| `Insecure permissions (0644) on passphrase file "..."` | Passphrase file on Unix has group/world read bits | Run `chmod 600 <passphrase-file>` (on Windows, restrict via NTFS ACLs). |
