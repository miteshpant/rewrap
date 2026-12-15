# Scanning

```bash
rewrap scan <path | s3://bucket/prefix> [flags]
```

| Flag | Meaning |
| --- | --- |
| `-o file` | Write a report; the format follows the extension (`.html`, `.json`, `.sarif`, `.csv`) |
| `--format` | `html`, `json`, `sarif` or `csv` (default: a terminal summary) |
| `--secrecy-years N` | How long the data must stay confidential (default 10, the same everywhere). Quantum-vulnerable protection for 10+ years is scored critical |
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

## How deep a scan looks

Every object's first 256 KiB identify its format. Beyond that, a scan also:

- opens ZIP (including JAR and Office files), tar, tar.gz and gzip files,
  recognised by content whatever their name, three archive levels deep
  (`outer.zip!mid.zip!inner.zip!key.pem`; members up to 64 MiB, archives up to
  256 MiB) and reports members as `archive.tgz!path/in/archive`;
- finds encrypted entries anywhere in a ZIP, not only the first;
- reads text files in full (up to 256 MiB) for private keys further in, keys
  embedded in JSON with escaped newlines (cloud service-account files), and
  base64-encoded keys (Kubernetes Secrets, environment files).

Binary files are judged by their head only. `--shallow` turns the deep pass
off for speed.

The exposure score runs from 100 (nothing at risk) down to 0. The worst
finding sets a ceiling: any critical finding keeps it below 40, any high below
70, any medium below 90. Below that ceiling it falls smoothly with the
weighted count of findings at risk (critical 25, high 10, medium 3, low 1):

```text
score = floor(ceiling × e^(−points / 400))
```

so 1 critical finding scores 36, 4 score 30, 10 score 20 and 40 score 3. The
score keeps telling a small problem from a large one and rises with every
finding fixed. It counts only findings at risk, never safe ones, so a pile of
harmless files cannot make real problems look small. Every report prints the
reason next to the score, for example "Held below 40 by 10 critical
findings".

Every result also says how complete its evidence is (`assessment`):

| Assessment | Meaning |
| --- | --- |
| `complete` | Everything was read. |
| `partial` | Some objects or directories could not be read, or the scan stopped at `--max-objects`. The score covers only what was read. |
| `none` | Nothing could be read (for example every request was denied). The score is 0 and reports say "not assessed": missing evidence is never a clean result. |

Compliance controls never pass on missing evidence: with no readable sources
they are "not assessed", and with partial sources a clean result becomes a
warning that names the incomplete sources.

## Database connections

PostgreSQL and MySQL (and MariaDB) start TLS inside their own protocol,
before authentication, so a `tls://` scan cannot reach them. Rewrap speaks
the opening of each protocol, then runs the same TLS checks as for any
endpoint: protocol versions, cipher suites (including RSA key transport
and CBC suites the server still accepts), post-quantum key exchange and
the certificate. No credentials are needed.

```bash
rewrap scan tls+postgres://db.internal:5432 tls+mysql://db2.internal
rewrap scan "postgres://scanner@db.internal/app"   # columns, and the connection's TLS next to them
```

A server that does not offer TLS at all is reported as high risk: queries,
results and credentials cross the network in the clear. A database column
scan (`postgres://`, `mysql://`, from the CLI or an agent) adds the TLS
finding for the server it connects to. Whether clients are *required* to
use TLS (PostgreSQL's `pg_hba.conf` `hostssl`, MySQL's
`require_secure_transport`) is not visible before authentication and is
not checked.

## How accurate is it?

See the [detection benchmark](benchmark.md): precision and recall per
category, measured in CI on a labelled corpus.
