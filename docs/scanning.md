# Scanning

```bash
rewrap scan <path | s3://bucket/prefix> [flags]
```

| Flag | Meaning |
| --- | --- |
| `-o file` | Write a report; the format follows the extension (`.html`, `.json`, `.sarif`, `.csv`) |
| `--format` | `html`, `json`, `sarif` or `csv` (default: a terminal summary) |
| `--secrecy-years N` | How long the data must stay confidential (default 5). Quantum-vulnerable protection for 10+ years is scored critical |
| `--min-risk R` | List only findings at or above `none`, `low`, `medium`, `high` or `critical` (all are counted) |
| `--fail-on R` | Exit with code 3 when a finding reaches this risk (for CI) |
| `--target P` | Flag RWP files that do not meet policy `P` |
| `--max-objects N`, `--workers N` | Limits and concurrency |

## How detection works

Each object's first 256 KiB are read and matched against format parsers:
RWP, age, OpenPGP, PEM (certificates, private and public keys, OpenSSH keys),
CMS/S-MIME, `openssl enc`, ZIP, Java keystores, DER certificates, PKCS#12 and
JWE. Detection is by content, so misnamed files are found too. Directories
named `.git`, `node_modules`, `vendor`, `.venv` and similar are skipped.

For S3, Rewrap reads with ranged GETs and also reports each object's
server-side encryption setting.

## Scoring

Every algorithm is classified (`pkg/algo`): quantum-vulnerable asymmetric
crypto is **high**, raised to **critical** with a secrecy horizon of 10+
years; broken ciphers (3DES, RC4, ZipCrypto, RSA below 2048) are
**critical**; unauthenticated modes are **medium**; AES-128 is **low**;
AES-256-GCM, ML-KEM and ML-DSA are **none**. Unencrypted private keys are at
least **high**.

The exposure score is `100 − risk-weighted share of findings`: 100 means
nothing found is at risk, 0 means everything found is critical.
