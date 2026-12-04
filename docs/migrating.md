# Migrating

```bash
rewrap plan <location> [flags]       # dry run
rewrap migrate <location> [flags]    # asks for confirmation unless --yes
```

| Flag | Meaning |
| --- | --- |
| `--policy P` | Target policy (default `pq-hybrid`) |
| `--keyring file` | Keys able to open the old files and the key for the new policy |
| `--pgp-key file` | OpenPGP private key for importing `.gpg`/`.pgp` messages (passphrase in `$REWRAP_PGP_PASSPHRASE`) |
| `--journal file` | Record progress; a rerun skips what is done |
| `--replace-original` | Delete imported originals after a verified write |
| `--json` | Machine-readable report |

## What happens to each object

| Object | Action |
| --- | --- |
| RWP below the target policy | **Header-only rewrap**: unwrap the data key with the old key, wrap it with the new one, copy the payload byte for byte |
| RWP already compliant | Skipped |
| OpenPGP message, key supplied | Decrypted and re-encrypted as RWP next to the original (`<name>.rwp`) |
| Everything else | Reported with advice (rotate keys, reissue certificates, re-encrypt manually) |

## Safety

- Every new object is **decrypted completely with the new header** before it
  replaces anything; for imports the plaintext hash must match too.
- On any error the original is left untouched and the item is reported as
  failed. Corrupted inputs are caught by this verification.
- Writes are atomic (temporary file + rename locally; single PUT on S3). With
  S3 versioning enabled, the previous version is kept.
- Imports keep the original unless `--replace-original` is given.
