# Migration Guide (`.env`, `age`, and `SOPS` to `pq-seal`)

`pq-seal` does not include built-in parsers for YAML, INI, `age`, or `SOPS` files. Instead, it supports standard `stdin`/`stdout` streaming via `-`, allowing you to migrate existing secrets directly through OS pipes without writing intermediate plaintext files to disk.

> **Before migrating:** Generate your `pq-seal` recipient key(s) and confirm their SHA-256 fingerprints out-of-band so you can pin them with `--expect-fp`:
> ```bash
> pq-seal keygen alice
> pq-seal fingerprint alice.pub.json
> ```

---

## 1. Migrating from a Plaintext `.env` File

Stream the existing `.env` file into `pq-seal seal-env` over `stdin` (`-`), inspect the result, and verify round-trip unsealing to `stdout` (`-`) before deleting anything:

```bash
set -o pipefail   # bash/zsh: fail the pipeline if the producer fails

# Seal plaintext .env from stdin into .env.pqseal
cat .env | pq-seal seal-env - alice.pub.json .env.pqseal --expect-fp <ALICE_FP>

# BEFORE deleting anything: "Sealed Keys" must equal the number of variables in the original
pq-seal inspect .env.pqseal

# Verify round-trip decryption to stdout without writing plaintext to disk
pq-seal unseal-env .env.pqseal alice.priv.json -
```

For multi-party custody (`M-of-N`), pass multiple public keys with `-k` and `--threshold`:

```bash
set -o pipefail
cat .env | pq-seal seal-env - \
  -k alice.pub.json -k bob.pub.json -k carol.pub.json \
  .env.pqseal \
  --threshold 2 \
  --expect-fp <ALICE_FP> --expect-fp <BOB_FP> --expect-fp <CAROL_FP>

pq-seal inspect .env.pqseal
```

> **Pipeline failure warning:** `pq-seal` now refuses empty `stdin` (`encrypt -`) and 0-variable `.env` inputs (`seal-env`) by default (unless `--allow-empty` is passed) without writing an output file. Still keep `set -o pipefail` enabled and always verify `inspect` and `unseal-env` before deleting the original file.

> **PowerShell note:** Windows PowerShell 5.1 may re-encode piped text (non-ASCII characters can become `?`). On Windows, avoid pipes: seal the file directly, then delete it:
> `pq-seal seal-env .env alice.pub.json .env.pqseal --expect-fp <ALICE_FP>`
>
> *(Secondary option if you must pipe on Windows: `cmd /c "type .env | pq-seal seal-env - alice.pub.json .env.pqseal --expect-fp <ALICE_FP>"`.)*

> **Cleanup & Shell History Warning:**
> 1. Delete the original plaintext `.env` file only after `inspect` and `unseal-env` confirm all variables match (`rm -f .env` on Unix; `Remove-Item .env` on Windows). If `.env` was ever committed to Git, purge it from Git history and rotate all secrets inside it.
> 2. The commands above do not contain secrets. If you passed a passphrase or secret on the command line (e.g., `--passphrase`), remove it from your shell history.

---

## 2. Migrating from `age`

*(Last verified with `age v1.4.0`, December 2026.)*

### 2a. Migrating an `age`-encrypted `.env` file
Decrypt with `age -d` to `stdout` and pipe directly into `pq-seal seal-env -`:

```bash
set -o pipefail   # bash/zsh: make the pipeline fail if age fails
age -d -i age-identity.txt secrets.env.age | \
  pq-seal seal-env - alice.pub.json .env.pqseal --expect-fp <ALICE_FP>

# BEFORE deleting anything: "Sealed Keys" must equal the number of variables in the original
pq-seal inspect .env.pqseal

# Verify the resulting .env.pqseal
pq-seal unseal-env .env.pqseal alice.priv.json -
```

### 2b. Migrating an `age`-encrypted binary or general file
Decrypt with `age -d` to `stdout` and pipe directly into `pq-seal encrypt -`:

```bash
set -o pipefail   # bash/zsh: make the pipeline fail if age fails
age -d -i age-identity.txt archive.tar.gz.age | \
  pq-seal encrypt - alice.pub.json archive.tar.gz.pqseal --expect-fp <ALICE_FP>

# BEFORE deleting anything: verify archive header and round-trip byte count
pq-seal inspect archive.tar.gz.pqseal
pq-seal decrypt archive.tar.gz.pqseal alice.priv.json - | wc -c
```

> **Pipeline failure warning:** `pq-seal` now refuses empty `stdin` (`encrypt -`) and 0-variable `.env` inputs (`seal-env`) by default (unless `--allow-empty` is passed) without writing an output file. Still keep `set -o pipefail` enabled and always verify `inspect` and round-trip decryption before deleting the original `.age` file.

> **Cleanup & Shell History Warning:**
> 1. Once you confirm the migrated `.pqseal` / `.env.pqseal` file matches the original, delete the legacy `.age` file and securely retire the old `age` private identity file (`age-identity.txt`) if it is no longer needed.
> 2. The commands above do not contain secrets. If you passed a passphrase or secret on the command line (e.g., `--passphrase`), remove it from your shell history.

---

## 3. Migrating from `SOPS`

*(Last verified with `sops 3.13.3`, December 2026.)*

### 3a. Migrating a `SOPS`-encrypted `.env` (`dotenv`) file
Decrypt in `dotenv` format to `stdout` and pipe directly into `pq-seal seal-env -`:

```bash
set -o pipefail   # bash/zsh: make the pipeline fail if sops fails
sops decrypt --input-type dotenv --output-type dotenv secrets.sops.env | \
  pq-seal seal-env - alice.pub.json .env.pqseal --expect-fp <ALICE_FP>

# BEFORE deleting anything: "Sealed Keys" must equal the number of variables in the original
pq-seal inspect .env.pqseal

# Verify the resulting .env.pqseal
pq-seal unseal-env .env.pqseal alice.priv.json -
```

### 3b. Migrating a `SOPS`-encrypted YAML, JSON, or binary file
*(Not verified end-to-end on a live YAML file; see the generic binary pipe test in `tests/migration.test.js`.)*

If you want to keep a structured YAML/JSON file encrypted as an opaque archive (since `pq-seal` does not parse YAML/JSON), decrypt with `sops decrypt` and pipe into `pq-seal encrypt -`:

```bash
set -o pipefail   # bash/zsh: make the pipeline fail if sops fails
sops decrypt secrets.sops.yaml | \
  pq-seal encrypt - alice.pub.json secrets.yaml.pqseal --expect-fp <ALICE_FP>

# BEFORE deleting anything: verify archive header and round-trip byte count
pq-seal inspect secrets.yaml.pqseal
pq-seal decrypt secrets.yaml.pqseal alice.priv.json - | wc -c
```

> **Pipeline failure warning:** `pq-seal` now refuses empty `stdin` (`encrypt -`) and 0-variable `.env` inputs (`seal-env`) by default (unless `--allow-empty` is passed) without writing an output file. Still keep `set -o pipefail` enabled and always verify `inspect` and round-trip decryption before deleting the original `SOPS` file.

> **Cleanup & Shell History Warning:**
> 1. After verifying the migrated `.env.pqseal` or `.pqseal` file matches the original, remove the legacy `SOPS` ciphertext file and revoke or delete any retired local `SOPS` decryption keys (such as `SOPS_AGE_KEY_FILE` or PGP keys) that are no longer required.
> 2. The commands above do not contain secrets. If you passed a passphrase or secret on the command line (e.g., `--passphrase`), remove it from your shell history.

---

## 4. Post-Migration Verification

Confirm header metadata and test runtime injection without creating a plaintext `.env` file on disk:

```bash
pq-seal inspect .env.pqseal
pq-seal run .env.pqseal -k alice.priv.json -- node -e "console.log('Secrets loaded:', Object.keys(process.env).length)"
```
