# pq-seal v3 Cryptographic Protocol Specification

- **Status:** Stable (Reference Implementation: v3.14.0)
- **Protocol Identifier:** `pq-seal-v3` (with backward-compatible read/decrypt/verify/rotate support for legacy `pq-seal-v2`)
- **Primary Goals:** Post-Quantum Hybrid Encryption, Streaming Large-File Support, Passphrase-Protected Keys, M-of-N Threshold Secret Sharing, and Fail-Closed `.env` Value Sealing.

---

## 1. Design Philosophy & Terminology

`pq-seal v3` separates data encryption, post-quantum key encapsulation, and threshold recovery into four distinct layers:

1. **Data Layer:** Streaming Authenticated Encryption (`AES-256-GCM`) using a random 256-bit Data Encryption Key (`DEK`).
2. **Threshold Layer:** Splitting the `DEK` into `N` shares requiring `M` shares to reconstruct using branchless, table-free Shamir's Secret Sharing over $GF(2^8)$.
3. **Hybrid KEM Layer:** Independently encapsulating each share (or the `DEK` when `M=1, N=1`) to each recipient's hybrid public key (`ML-KEM-768` + `X25519`) with X-Wing-style transcript binding and header context AAD.
4. **Identity & Key Protection Layer:** Protecting private keys at rest (`scrypt` + `AES-256-GCM`) and authenticating envelopes via hybrid signatures (`ML-DSA-65` + `Ed25519`).

> **Important Distinction:** `pq-seal` implements **Threshold Secret Sharing** (splitting and reconstructing a key in memory when `M` participants cooperate), **not** distributed **Threshold Cryptography (MPC)** (where decryption occurs without ever reconstructing the key on a single machine). The decrypting host must be trusted at the moment of reconstruction.

---

## 2. Cryptographic Primitives

| Component | Algorithm | Standard / Reference |
| :--- | :--- | :--- |
| **Post-Quantum KEM** | `ML-KEM-768` | NIST FIPS 203 |
| **Classical KEM** | `X25519` (Ephemeral-Static ECDH) | RFC 7748 |
| **Key Derivation (KEM)** | `HKDF-SHA256` with transcript hashing | RFC 5869 / X-Wing-style combiner |
| **Symmetric AEAD** | `AES-256-GCM` (96-bit nonce, 128-bit tag) | NIST SP 800-38D |
| **Password KDF (Keys at Rest)** | `scrypt` (`N=32768, r=8, p=1`, 32-byte salt) | RFC 7914 |
| **Secret Sharing** | Shamir's Secret Sharing over $GF(2^8)$ (`0x11b`, table-free) | Shamir (1979) |
| **Hybrid Signatures** | `ML-DSA-65` + `Ed25519` | NIST FIPS 204 / RFC 8032 |

---

## 3. Private Key Protection at Rest (`*.priv.json`)

Private keys MUST NOT be stored in plaintext on disk.

1. A random 32-byte `salt` and 12-byte `iv` are generated.
2. A 32-byte Key Encryption Key (`KEK`) is derived from the user's passphrase via `scrypt(passphrase, salt, N=32768, r=8, p=1, dkLen=32)`.
3. The serialized JSON payload containing `{ x25519, ml_kem768 }` is encrypted using `AES-256-GCM` with versioned AAD:
   - `AAD = "<version>:private-key:scrypt-aes256gcm"` (`pq-seal-v3` for newly generated keys; `pq-seal-v2` accepted on unlock).
4. The resulting `*.priv.json` stores `{ version, id, kdf, salt, iv, authTag, ciphertext }` with `0o600` permissions and `wx` overwrite protection.

---

## 4. Hybrid Key Encapsulation (Per-Recipient Wrapping)

To wrap a secret payload `P` (either a 32-byte `DEK` or a 33-byte `shareIndex || shareValue`) for recipient `i` in `pq-seal-v3`:

1. Generate an ephemeral `X25519` keypair `(ephPriv, ephPub)` and compute `ss_classical = X25519(ephPriv, recPub.x25519)`.
2. Run `ML-KEM-768.Encapsulate(recPub.ml_kem768)` to obtain `(pqCipherText, ss_pq)`.
3. Generate a random 32-byte `salt` and 12-byte `iv`.
4. Compute the X-Wing-style transcript hash binding ephemeral and static public keys plus PQ ciphertext:
   ```text
   transcriptHash = SHA-256(ephX25519Pub_DER || recX25519Pub_DER || pqCipherText || recMlKemPub)
   info           = "pq-seal-v3:wrap:XWing-HKDF-SHA256:ML-KEM-768+X25519:" || transcriptHash || recipientId
   ```
5. Derive a 32-byte wrapping key `WK`:
   ```text
   IKM = ss_classical || ss_pq
   WK  = HKDF-SHA256(IKM, salt, info, 32)
   ```
6. Construct the non-circular share wrapping AAD:
   ```text
   AAD = info || aadContext
   ```
   where `aadContext` is `SHA-256(JSON.stringify(nonCircularHeaderFields))` (binding `version`, `suite`, `threshold`, and `chunkSize`/`noncePrefix` for binary streams, or `format`/`keyCount` for `.env` files).
7. Encrypt `P` with `AES-256-GCM(WK, iv, P, AAD)` to produce `(wrappedSecret, authTag)`.

*(Legacy `pq-seal-v2` archives use `info = "pq-seal-v2:wrap:ML-KEM-768+X25519" || recipientId` and `AAD = info`, and remain supported for decryption and rotation.)*

### 4.1 Design Rationale (Custom X-Wing-Inspired Combiner vs. IETF X-Wing / HPKE)
- **Security Goal:** Prevent ciphertext/key re-binding and key-substitution attacks by mixing both shared secrets (`X25519` + `ML-KEM-768`) with a full transcript hash (`ephX25519Pub || recX25519Pub || pqCipherText || recMlKemPub`) and binding non-circular header metadata into the share-wrapping AAD.
- **Not Literal X-Wing or HPKE:** `pq-seal-v3` uses a **custom hybrid combiner** inspired by X-Wing's transcript-binding principle—it is **not** wire-compatible with the IETF X-Wing draft (which specifies `SHA3-256` and a 32-byte seed-derived key format) or RFC 9180 HPKE, and does not carry X-Wing's published security proof.
- **Why `HKDF-SHA256`:** Chosen for native `WebCrypto` compatibility across Node.js and browsers without introducing additional JS cryptographic dependencies or bloating the local Web UI bundle. Any future adoption of standardized X-Wing/HPKE would be introduced as a new versioned format (`pq-seal-v4`) while preserving `v3`/`v2` read compatibility.

---

## 5. Binary Streaming File Format (`.pqseal` v3)

To support multi-gigabyte files without Base64 expansion or loading entire files into RAM, `pq-seal` uses a framed binary container:

```text
+---------------+---------+--------------+------------------+-------------------------+
| Magic (4 B)   | Ver(1B) | HdrLen (4 B) | Header JSON (UTF8)| Encrypted Chunks (...)  |
| "PQSL"        | 0x03    | uint32 BE    | HdrLen bytes     | [CT + 16B Tag] per chunk|
+---------------+---------+--------------+------------------+-------------------------+
```

*(Legacy `0x02` / `pq-seal-v2` files remain readable.)*

### 5.1 Header JSON Structure
```json
{
  "version": "pq-seal-v3",
  "suite": "ML-KEM-768+X25519+AES-256-GCM",
  "chunkSize": 65536,
  "threshold": { "m": 2, "n": 3 },
  "noncePrefix": "<base64 of 7 random bytes>",
  "recipients": [
    {
      "id": "alice",
      "ephemeralX25519Pub": "<base64>",
      "pqCipherText": "<base64>",
      "salt": "<base64>",
      "iv": "<base64>",
      "authTag": "<base64>",
      "wrappedSecret": "<base64>"
    }
  ]
}
```

### 5.2 Streaming AEAD Construction (Truncation & Reordering Protection)
Let `headerHash = SHA-256(Magic || Version || HdrLen || HeaderBytes)`.

The plaintext is split into sequential chunks of size `chunkSize` (default `65536` bytes), indexed `chunkIndex = 0, 1, 2, ...` (maximum $2^{32} - 1$ chunks $\approx$ 256 TiB).

For each chunk:
- **Final Flag (`isFinal`):** `0x01` if this is the final chunk of the file, `0x00` otherwise.
- **12-Byte Nonce:**
  ```text
  Nonce = noncePrefix (7 bytes) || chunkIndex (4 bytes, uint32 BE) || isFinal (1 byte)
  ```
- **Additional Authenticated Data (`AAD`):**
  ```text
  AAD = headerHash (32 bytes) || chunkIndex (4 bytes, uint32 BE) || isFinal (1 byte)
  ```

Each chunk is encrypted with `AES-256-GCM(DEK, Nonce, chunkPlaintext, AAD)` and written as `ciphertext || authTag (16 bytes)`.

**Security Guarantees:**
- Modifying any byte in the header invalidates `headerHash`, causing chunk 0 authentication to fail immediately.
- Reordering or dropping intermediate chunks causes a `chunkIndex` mismatch and authentication failure.
- Truncating the file before the true end causes the `isFinal == 0x01` check to fail.

### 5.3 Strict Parser & Parameter Bounds
Implementations MUST reject archives or key files that violate these bounds before allocating payload buffers:
- `HdrLen`: `1 <= HdrLen <= 1,048,576` bytes (1 MiB).
- `chunkSize`: integer in `[1,024 .. 16,777,216]` bytes (1 KiB to 16 MiB).
- `noncePrefix`: exact 7 bytes (`96-bit GCM nonce = 7B prefix || 4B index || 1B isFinal`).
- `scrypt` KDF: `N` must be a power of 2 in `[16,384 .. 131,072]`, `r` in `[1 .. 16]`, `p` in `[1 .. 4]`, satisfying RFC 7914 (`N < 2^(16*r)`) and runtime memory bound `128 * r * (N + p + 2) <= 256 MiB`.

---

## 6. M-of-N Threshold Secret Sharing

When `threshold.n > 1` and `2 <= threshold.m <= threshold.n <= 255`:
1. The 32-byte `DEK` is split byte-by-byte using Shamir's Secret Sharing over $GF(2^8)$ (polynomial `0x11b`), implemented with branchless, table-free multiplication and inversion (`a^254`).
2. Each share `i` (`1 <= i <= n`) is formatted as 33 bytes: `uint8(i) || shareBytes (32 bytes)`.
3. Each share is wrapped independently using recipient `i`'s hybrid public key (Section 4).
4. During recovery, any `M` recipients unwrap their respective shares and combine them via Lagrange interpolation in $GF(2^8)$ to recover the `DEK`, then decrypt and authenticate the stream.
5. **No VSS:** If fewer than `M` valid shares are provided, or if any share is corrupted, the reconstructed `DEK` fails `AES-256-GCM` authentication on chunk 0 without identifying which specific custodian's share was faulty.

### 6.1 Detached Unwrapped Share Envelope (`.pqshare`)
To support cross-device separation of duties (`unwrap-share` -> `combine`) without moving long-term custodian private keys:
1. A custodian unwraps their recipient entry into a JSON envelope (`0o600`, `wx`):
   `{ "version": "pq-seal-v3", "type": "pq-seal-share", "format": "<pqsl-v3|pq-seal-env-v3>", "headerSha256": "<hex>", "custodianId": "<id>", "threshold": { "m", "n" }, "share": "<base64>" }`.
2. `share` MUST be 32 bytes when `n = 1` or 33 bytes (`x || shareBytes`) when `n > 1`.
3. `combine` MUST verify that every share's `headerSha256` and `format` match the target sealed file, and MUST reject duplicate `custodianId` values or duplicate/zero Shamir `x` coordinates before reconstructing the `DEK`.
4. **Optional Passphrase Protection (`pq-seal-share-encrypted`):** When protected with a passphrase (`>= 8` characters), the raw 32- or 33-byte share is encrypted with `scrypt (N=32768, r=8, p=1, 32-byte salt)` + `AES-256-GCM` (12-byte IV) with AAD:
   `AAD = "pq-seal-v3:share:scrypt-aes256gcm:" || format || ":" || headerSha256 || ":" || custodianId || ":" || m || ":" || n`
   producing `{ version, type: "pq-seal-share-encrypted", format, headerSha256, custodianId, threshold, kdf, salt, iv, authTag, ciphertext }`. `combine` accepts both encrypted and unencrypted envelopes (decrypting protected ones before validation and DEK reconstruction).

---

## 7. Detached Hybrid Digital Signatures (`.pqsig`)

`pq-seal` enforces strict **Key Separation** between encryption keys (`ML-KEM-768 + X25519`) and signing keys (`ML-DSA-65 + Ed25519`).

### 7.1 Signing Key Protection at Rest (`*.sign.priv.json`)
Encrypted with `scrypt (N=32768, r=8, p=1)` + `AES-256-GCM` using versioned AAD:
```text
AAD = "<version>:signing-key:scrypt-aes256gcm"
```

### 7.2 Streaming Signing & Hybrid AND Verification
1. Compute `fileDigest = SHA-256(fileStream)` in constant memory.
2. Construct the domain-separated `pq-seal-v3` signing input (authenticating `signedAt`):
   ```text
   message = "pq-seal-v3:sig:ML-DSA-65+Ed25519:sha256:" || fileDigest (32 B) || ":" || signerId || ":" || signedAt
   ```
   *(Legacy `pq-seal-v2` signatures omit `signedAt` and remain verifiable.)*
3. Sign `message` independently with both `Ed25519` and `ML-DSA-65` (NIST FIPS 204).
4. Verification MUST validate non-empty matching `signerId` (between signature envelope and public key), `fileDigest` (using constant-time comparison), **and BOTH** `Ed25519` and `ML-DSA-65`. If either signature fails, verification MUST reject the file.
5. **Optional Timestamp Policy (`--max-age` / `--min-signed-at`):** When enabled, verifiers MUST reject legacy `pq-seal-v2` signatures (where `signedAt` is not signed), reject timestamps more than 60 seconds in the future, and reject signatures older than `--max-age` or earlier than `--min-signed-at`.
---

## 8. Value-Only `.env` Format (`pq-seal-env-v3`) & Key Rotation

### 8.1 Fail-Closed `.env` Value Sealing
- Line 1 contains `# pq-seal-env-v3: <base64(HeaderJSON)>` with `headerHash = SHA-256(headerB64)` and `keyCount` recorded in the authenticated header.
- Blank lines, `#` comments, and variable names remain plaintext for clean `git diff`.
- **Fail-Closed Parsing:** Both sealing and unsealing MUST reject multiline/unclosed-quote values (e.g., raw PEM blocks), duplicate variable names, and any non-blank, non-comment line that is not a valid `KEY=VALUE` assignment. For multiline secrets, encode newlines as `\n` or use binary `pq-seal encrypt`.
- Each variable value is encrypted independently with `AES-256-GCM(DEK, random12ByteIV, value, AAD = headerHash || ":env:" || keyName)` and encoded as:
  `ENC[PQSL-v3,iv:<b64>,tag:<b64>,ct:<b64>]`
- Binding `keyName` in the AAD prevents key-swapping attacks, and verifying `decryptedCount === header.keyCount` detects silent variable deletion.

### 8.2 Zero-Plaintext Key Rotation & Custodian Revocation
- `rotate` / `rotate-env` authenticates and unwraps the old `DEK` using `M` old custodians, generates a fresh 256-bit `DEK` (and fresh `noncePrefix` for binary streams), re-encrypts chunks/values directly in memory without writing plaintext to disk, and wraps the new `DEK` in `pq-seal-v3` format for the updated recipient set.
- Atomic temporary-file writes (`wx` + `0o600` + `fsync` before `rename`) protect against partial writes and power loss.
- **Revocation Scope:** Rotation prevents revoked custodians from decrypting the new file, but cannot prevent them from decrypting older copies in `git history` or backups. Existing `.pqsig` files are invalidated by rotation and must be re-signed.

---

## 9. Threat Model Summary

### In Scope (Protected Against)
- **Harvest Now, Decrypt Later (HNDL):** Adversaries capturing `.pqseal` files today and attempting decryption with future quantum computers.
- **Algorithm Failure:** Compromise of either `X25519` or `ML-KEM-768` individually (both must be broken to recover the `DEK`).
- **Ciphertext & `.env` Tampering:** Bit-flipping, header modification, chunk reordering, file truncation, `.env` key-swapping, variable deletion, and line injection.
- **Offline Private Key Theft:** Brute-forcing stolen `*.priv.json` files is slowed by `scrypt` memory-hard KDF.
- **Single-Point Insider Threat:** No single custodian can decrypt an M-of-N sealed archive alone.

### Out of Scope (Non-Goals)
- **Compromised Endpoint:** Keyloggers, malware, or memory-dumping attacks on the machine performing encryption or M-of-N reconstruction.
- **Metadata Hiding:** File size (approximate), chunk count, recipient count, recipient `id` labels, and `.env` variable names/comments are visible.
- **Side-Channel Resistance in JS:** JavaScript/V8 runtimes do not provide strict constant-time execution guarantees at the hardware level.
- **Independent Audit Scope:** The core cryptographic implementation (`src/keys.js`, `src/shares.js`, `src/shamir.js`, `src/signatures.js`) at `v3.13.0` (`c426ba8`) has undergone an independent manual whitebox audit (see [`SECURITY.md`](SECURITY.md)); full-protocol formal verification remains open for future reviews.

## Known-Answer Test Vectors (KATs — `pq-seal-v3`)

All vectors below are deterministically verified on every CI run by `tests/kat.test.js` against `tests/fixtures/kats-v3.json` (generated by `scripts/generate-kats.mjs`).

### 1. Public Key Fingerprints (`SHA-256`)
* **KEM Public Key** (`x25519 = 0x11 * 44`, `ml_kem768 = 0x22 * 1184`, domain `pq-seal:fp:kem:ML-KEM-768+X25519:`):
  * Full: `sha256:a12f35fa0e76a2154a26025ae0c14242ef5c9fccbfc80ab27da6342455d1db6b`
  * Short: `a12f:35fa:0e76:a215`
* **Signing Public Key** (`ed25519 = 0x33 * 44`, `ml_dsa65 = 0x44 * 1952`, domain `pq-seal:fp:sig:ML-DSA-65+Ed25519:`):
  * Full: `sha256:bd9bdba566bb445ae62aacf284140d1f1a934655ebde371c29f8a61febf19749`
  * Short: `bd9b:dba5:66bb:445a`

### 2. X-Wing Hybrid KEM Combiner (`HKDF-SHA256`)
* **Inputs:** `ephX = 0x01 * 44`, `recX = 0x02 * 44`, `pqCt = 0x03 * 1088`, `pqPub = 0x04 * 1184`, `ssClassical = 0xaa * 32`, `ssPq = 0xbb * 32`, `salt = 0x55 * 32`, `recipientId = "alice"`
* **Transcript Hash (`SHA-256`):** `ab017658500870dbc3aa3262d8e83f919e1d6e1c2c3da1f1055af7fd7f5c0647`
* **Derived 32-byte Wrapping Key:** `7e6f399f477de08f3f9ac9e1f7a91825f7556e6df4a31e23be9a42f1edf81d5a`

### 3. Binary Stream (`PQSL v3`, Final Chunk 0)
* **Inputs:** `DEK = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`, `noncePrefix = 01020304050607`, `chunkSize = 65536`, `threshold = 1-of-1`, `plaintext = "pq-seal v3 KAT payload"`
* **`headerHash` (`SHA-256`):** `6ad9edfe35de48ffa85eef86ce86a97587121c15313165a50367131a1cd60630`
* **Ciphertext (hex):** `2295b003ce5e676b7ec6554bbaa05b90da5d6fb0d5a6`
* **Auth Tag (hex):** `b5828036a937f234a1dcf6dd19545f4f`

### 4. `.env` Value Encryption (`pq-seal-env-v3`)
* **Inputs:** same `DEK`, `iv = a1a2a3a4a5a6a7a8a9aaabac`, `keyName = "API_KEY"`, `value = "sk_live_kat_v3"`
* **`headerHash` (`SHA-256`):** `933c819f8864ca5333fc50daef727f480fa5555d083893e527c4f37c418dac5f`
* **Encoded Token:** `ENC[PQSL-v3,iv:oaKjpKWmp6ipqqus,tag:ywJe5rh8kGQqEGTzxKSCsw==,ct:ZJj4cuCSsxmtmV52Lg4=]`