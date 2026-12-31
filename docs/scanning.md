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
| `--all-dirs` | Also scan the directories skipped by default (`.git`, `node_modules`, `vendor`, `.venv`, `__pycache__`, `.hg`, `.svn`) |

## How detection works

Each object's first 256 KiB are read and matched against format parsers:
RWP, age (files and identities), OpenPGP (messages, keys, detached and
`gpg -s` signatures), PEM (certificates, certificate requests, CRLs, private
and public keys, OpenSSH keys; UTF-8 or UTF-16), OpenSSH public keys,
`authorized_keys` and SSH certificates, PuTTY `.ppk` keys, CMS/S-MIME (including
detached `multipart/signed` signatures), `openssl enc`, ZIP, 7z with AES,
Java keystores, DER certificates, public and private keys (post-quantum
ones included), PKCS#12, JWE, and JSON Web Keys and key sets (JWK, JWKS:
a private key is reported as an unencrypted private key). Finite-field Diffie-Hellman keys and `DH PARAMETERS`
files are named by their prime's size (`DH-2048`); below 2048 bits they are
critical, as they can be broken today. Detection is by content, so misnamed files
are found too. Directories named `.git`, `node_modules`, `vendor`, `.venv`,
`__pycache__`, `.hg` and `.svn` are skipped; the summary says how many
were skipped, the JSON report lists them (`excluded_dirs`), and
`--all-dirs` scans them too.

### Server configurations and dependency files

Rewrap also reads the settings that decide what a server or program
negotiates, so a classical-only setup is found in a repository or on a
server's disk before it is deployed, with the file and line:

| Format | What is reported |
| --- | --- |
| TLS server configuration | nginx `ssl_ecdh_curve` and `ssl_conf_command Groups` (also over several lines), OpenSSL's `openssl.cnf` `Groups =`, ingress-nginx `ssl-ecdh-curve`, Apache `SSLOpenSSLConfCmd Groups`/`Curves`, HAProxy `ssl-default-bind-curves` and `bind ... curves`, Envoy `ecdh_curves`, Caddy `curves`: a list with no post-quantum group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). A list whose only post-quantum group is the pre-standard Kyber draft (X25519Kyber768Draft00) is reported at medium risk, to move to ML-KEM |
| SSH server configuration | OpenSSH `KexAlgorithms` with no post-quantum method (mlkem768x25519-sha256, sntrup761x25519-sha512), or `-` removing them |
| Dependency manifest | `go.mod` below Go 1.24 (crypto/tls without X25519MLKEM768 by default; 1.23 has the pre-standard Kyber draft), or whose `godebug default=` names a release below 1.24 or sets `tlsmlkem=0`, Bouncy Castle below 1.79 (`-jdk18on`, `-jdk15on` and `-jdk15to18` artifacts) in `pom.xml`, `build.gradle(.kts)` and `libs.versions.toml`; Python `cryptography` pinned below 47.0.0 (no ML-KEM or ML-DSA) in `requirements*.txt`, `constraints*.txt`, `pyproject.toml` and `Pipfile`; a Node.js version whose lowest allowed release bundles an OpenSSL without ML-KEM (before 22.20.0 on the 22 line, any 23, before 24.5.0) in `package.json` `engines.node`, `.nvmrc` and `.node-version`. These are medium at most: they say what a build can use, not what data is exposed |

Only what the file decides is reported. A server that does not list its
groups uses its TLS library's default, which on OpenSSL 3.5 and later
already includes X25519MLKEM768, so no list is not a finding. OpenSSH
`KexAlgorithms +…` and `^…` keep the defaults, which include the
post-quantum methods. Examples in documentation (`.md`, `.txt`, `.html`)
are not configurations and are not reported, nor is source code that
writes a configuration (a Python string holding `KexAlgorithms`). The
minimum versions (Go 1.24, Bouncy Castle 1.79, Python `cryptography`
47.0.0, Node.js 22.20.0 on the 22 line and 24.5.0) come from the capability
matrix (`rewrap libs --matrix`).

### Hybrid key exchange in code

A source file that uses ML-KEM together with classical key agreement
(X25519, X448, ECDH) is building a hybrid, as post-quantum guidance
recommends: its classical half is reported as "X25519 (hybrid with
ML-KEM)", risk none, not as a quantum exposure. RSA and signature
algorithms in the same file are judged as before. This is decided per
file: a file that uses ML-KEM for one thing and bare X25519 for something
unrelated is under-reported. Comments never count: in every language a comment that
names ML-KEM, or a commented-out call, is not code, and in C, C#, PHP, Ruby,
Swift and Rust (read with patterns) text inside a string is not a call
either. Go, Python, Java and JavaScript are read with their syntax.

Not detected: `openssl enc -nosalt` output (it has no header, so it cannot be
told from random data), and 7z archives whose compressed header hides the
AES coder (large archives made without `-mhe=on`).

For S3, Rewrap reads with ranged GETs and also reports each object's
server-side encryption setting.

## Scoring

Every algorithm is classified (`pkg/algo`): quantum-vulnerable asymmetric
crypto is **high**, raised to **critical** with a secrecy horizon of 10+
years; broken ciphers (3DES, RC4, ZipCrypto, RSA below 2048) are
**critical**; unauthenticated modes are **medium**; AES-128 is **low**;
AES-256-GCM, ML-KEM and ML-DSA are **none**. Unencrypted private keys are at
least **high**. The secrecy horizon (`--secrecy-years`, 0 or more) only moves
quantum-vulnerable key exchange and encryption from high to critical, at 10
years or more; signatures are not raised (forging later does not expose
recorded data), and AES-128 stays low at any horizon.

## How deep a scan looks

Every object's first 256 KiB identify its format. Beyond that, a scan also:

- opens ZIP (including JAR and Office files), tar, tar.gz and gzip files,
  recognised by content whatever their name, three archive levels deep
  (`outer.zip!mid.zip!inner.zip!key.pem`) and reports members as
  `archive.tgz!path/in/archive`. Members up to 64 MiB are read whole; larger
  ones have their first 256 KiB identified and are searched for keys up to
  256 MiB. A ZIP is read up to 256 MiB (tar and gzip files are streamed, so
  they have no size limit of their own). One file's archives unpack to at
  most 1 GiB in all, so a compression bomb costs bounded time and memory;
- finds encrypted entries anywhere in a ZIP, not only the first;
- reads text files in full (up to 256 MiB) for private keys further in, keys
  embedded in JSON with escaped newlines (cloud service-account files), and
  base64-encoded keys (Kubernetes Secrets, environment files);
- analyses source code, server configurations and dependency files in
  full, up to 16 MiB (larger ones in their first 256 KiB, and listed as read
  in part);
- searches binary files (databases, executables) up to 64 MiB for PEM
  private keys; larger binary files are searched in their first 256 KiB.

Whatever a limit leaves unread is never passed over silently: the result
lists it under `skipped` (an archive nested more than three levels deep, a
ZIP larger than 256 MiB, the end of a file past 256 MiB, an archive that
unpacks to more than 1 GiB), and the assessment becomes `partial`.
`--shallow` turns the deep pass off for speed.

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

**Which line a code finding names.** A source file with several calls is
one finding; its line is the riskiest call (a quantum-vulnerable one
first), and every call is listed in the detail. A file that only names an
algorithm (a constant such as `EVP_PKEY_RSA`, or a type) with no call using
it is labelled `operation: none` and says so: weaker evidence, still
reported.

**Test code is listed, not scored.** A source code finding in a test file
(a `test` or `tests` folder, `*_test.go`, `*Test.java` and the like) is
labelled `test_code` and reported, but it does not lower the score. Only
the path below the scanned folder counts: code checked out under
`/srv/ab-testing/` or a CI folder named `payments-e2e` is not test code.
`--fail-on` still counts findings in test code: it gates on findings, not
on the score, and a CI gate should fail on a quantum-vulnerable key in a
test too. Scans stored before this change have no test-code counts, so a
source's score can rise once, on its first rescan after the upgrade. Keys,
certificates and encrypted files still count wherever they are: test keys
leak and get copied, and a folder named `test` may hold production data. JSON summaries count them in
`test_code_by_risk`. The control plane honours the label only on a path
that is a test path, so an uploaded scan cannot exempt a real finding by
labelling it.

Every result also says how complete its evidence is (`assessment`):

| Assessment | Meaning |
| --- | --- |
| `complete` | Everything was read. |
| `partial` | Some objects or directories could not be read, some were read only in part (size or depth limits, listed under `skipped`), or the scan stopped at `--max-objects`. The score covers only what was read. |
| `none` | Nothing could be read (for example every request was denied). The score is 0 and reports say "not assessed": missing evidence is never a clean result. |

Compliance controls never pass on missing evidence: with no readable sources
they are "not assessed", and with partial sources a clean result becomes a
warning that names the incomplete sources.

## Network endpoints

`rewrap scan tls://host[:port] ssh://host` (or `--targets file`, one
endpoint per line; `#` starts a comment, also at the end of a line) makes
several connections to each endpoint: one as a current browser would, then
follow-up checks for post-quantum support, old TLS versions and weak cipher
suites.

- A host name is connected to once (trying each of its addresses, as any
  client does), and every later check goes to the address that answered,
  so a name with several addresses gives one consistent answer. The address
  is in the `address` label.
- `--sni name` (or `tls://192.0.2.7?sni=www.example.com` for one target)
  sends a different server name than the host, to check a virtual host by
  its IP address. The certificate is checked against that name.
- `--timeout` sets the per-connection timeout (default 8s). An endpoint
  that refuses connections or does not answer at all is reported as an
  error, not a finding.
- A follow-up check that times out says nothing about the server, so its
  label is `unknown`, never `no`: `pq_key_exchange` and `legacy_versions`
  can be `unknown`, and `not_assessed` lists the checks that did not finish
  (`post_quantum_support`, `legacy_versions`, `weak_suites`). Scan again.
- `tls13: no` marks a server that does not offer TLS 1.3. Post-quantum key
  exchange needs TLS 1.3, so the advice is to enable TLS 1.3 first.
- SSH host certificates (`…-cert-v01@openssh.com`) are rated by the key
  they certify; a host key type Rewrap does not know is rated medium for
  review, never ignored. Text the server sends (banners, algorithm names)
  is cleaned of control characters before it goes into a report.
- Certificates the server sends after its own (intermediate CAs) are
  inventoried too: their keys are listed in `chain_keys` and rated like the
  server's own.
- Mail and directory servers that start TLS inside their protocol are
  reached with `tls+smtp://host` (port 25 by default; use `:587` for
  submission), `tls+imap://host` (143), `tls+pop3://host` (110) and
  `tls+ldap://host` (389). A server that does not offer STARTTLS is
  reported as high risk, like a database without TLS. No credentials are
  sent.
- Passwords in a target (`tls+postgres://user:password@host`) are replaced
  with `REDACTED` in reports and error messages. No database target needs
  credentials.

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
