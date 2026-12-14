# Benchmark comparison with other tools

The [detection benchmark](benchmark.md) measures Rewrap on a labelled
corpus. This page runs other open-source tools on the same corpus, plus
samples made by the tools people use (openssl, ssh-keygen, keytool, gpg,
age, zip), and shows what each finds. Anyone can reproduce it.

## How it is measured

- **The corpus.** Rewrap's benchmark corpus, exported with
  `go test ./internal/scanbench -corpus DIR`, and a second set made by
  real tools with `scripts/bench/tool-corpus.sh DIR` (keys from
  `openssl genpkey`, `genrsa -traditional` and `ecparam`, encrypted
  PKCS#8, OpenSSH keys, a JKS and PKCS#12 keystores from `keytool`, a gpg
  secret key and message, `openssl enc` and `openssl cms` output, an age
  file, a ZipCrypto archive, and look-alikes: random bytes, instructions
  quoting PEM markers, a checksum file named after a key). Every label is
  decided when the file is written, never by running a scanner.
- **Scope.** Each tool is scored only on the categories it says it covers.
  A sample counts as found if the tool reports anything for that file;
  reporting anything for a negative sample in scope is a false positive.
  This is more lenient than the main benchmark, which also checks Rewrap's
  format and verdict.
- **Different goals.** gitleaks looks for secrets, so it does not report
  public keys (two of its misses) by design. The semgrep rules flag *weak
  or misused* cryptography, not every use of public-key cryptography, so a
  low recall here means they answer a different question, not that they
  are wrong. cbomkit-theia does not scan source code (it says so) and is
  not scored on it.
- **Bias.** The main corpus was written by Rewrap's authors, who knew what
  Rewrap reads; the tool-made samples were added to reduce that, but this
  is still not an independent evaluation. Contributions of samples Rewrap
  gets wrong are welcome.

## Results

Run on 2026-12-13, on a machine without ssh-keygen (its two samples are in the weekly run).

<!-- comparison:start -->
| Tool | Version | Covers | Cases in scope | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rewrap | 0.5.1 (6ab40fc) | cryptography inventory: keys, certificates, keystores, encrypted files, archives, source code | 104 | 80 of 80 | 0 | 100% | 100% |
| gitleaks | v8.28.0 | secrets in files: private keys (and PKCS#12 by name) | 38 | 18 of 25 | 0 | 100% | 72% |
| cbomkit-theia | v1.3.0 | certificates, keys and secrets in a directory or image (no source code) | 41 | 24 of 27 | 0 | 100% | 89% |
| semgrep (crypto rules) | 1.95.0, semgrep-rules 42b26ef | the 63 cryptography rules of semgrep-rules for Go, Java, Python, JavaScript, C# and Swift: weak or misused crypto | 34 | 8 of 24 | 1 | 89% | 33% |

### Rewrap

| Category | Cases | Expected | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| archives | 3 | 3 | 3 | 0 | 100% | 100% |
| certificates | 5 | 5 | 5 | 0 | 100% | 100% |
| certificates (tool-made) | 4 | 3 | 3 | 0 | 100% | 100% |
| encrypted (tool-made) | 5 | 5 | 5 | 0 | 100% | 100% |
| encrypted files | 15 | 15 | 15 | 0 | 100% | 100% |
| keys | 12 | 12 | 12 | 0 | 100% | 100% |
| keys (tool-made) | 7 | 7 | 7 | 0 | 100% | 100% |
| keystores | 3 | 3 | 3 | 0 | 100% | 100% |
| keystores (tool-made) | 3 | 3 | 3 | 0 | 100% | 100% |
| look-alikes | 10 | 0 | 0 | 0 | n/a | n/a |
| look-alikes (tool-made) | 3 | 0 | 0 | 0 | n/a | n/a |
| source code | 34 | 24 | 24 | 0 | 100% | 100% |

### gitleaks

| Category | Cases | Expected | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| keys | 12 | 12 | 9 | 0 | 100% | 75% |
| keys (tool-made) | 7 | 7 | 6 | 0 | 100% | 86% |
| keystores | 3 | 3 | 1 | 0 | 100% | 33% |
| keystores (tool-made) | 3 | 3 | 2 | 0 | 100% | 67% |
| look-alikes | 10 | 0 | 0 | 0 | n/a | n/a |
| look-alikes (tool-made) | 3 | 0 | 0 | 0 | n/a | n/a |

### cbomkit-theia

| Category | Cases | Expected | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| certificates | 5 | 5 | 5 | 0 | 100% | 100% |
| certificates (tool-made) | 4 | 3 | 3 | 0 | 100% | 100% |
| keys | 12 | 12 | 10 | 0 | 100% | 83% |
| keys (tool-made) | 7 | 7 | 6 | 0 | 100% | 86% |
| look-alikes | 10 | 0 | 0 | 0 | n/a | n/a |
| look-alikes (tool-made) | 3 | 0 | 0 | 0 | n/a | n/a |

### semgrep (crypto rules)

| Category | Cases | Expected | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| source code | 34 | 24 | 8 | 1 | 89% | 33% |
<!-- comparison:end -->

What the other tools miss, in brief:

- **gitleaks:** DER-encoded private keys, Java keystores (it flags
  PKCS#12 files by name only), and public keys (out of its scope).
- **cbomkit-theia:** DER-encoded private keys, and an OpenPGP public key.
- **semgrep (crypto rules):** most key generation and use that is not
  weak by the rules' definition (RSA-2048, ECDSA, WebCrypto), and languages
  the rule set does not cover here (Kotlin, PHP, Ruby, Rust, C); one false
  positive on a local package named `rsa` that is not `crypto/rsa`.

## Reproduce it

```bash
go install github.com/zricethezav/gitleaks/v8@v8.28.0
go install github.com/cbomkit/cbomkit-theia@v1.3.0
python3 -m venv sg && sg/bin/pip install semgrep==1.95.0 "setuptools<81" && export PATH=$PWD/sg/bin:$PATH
git clone --depth 1 https://github.com/semgrep/semgrep-rules && export SEMGREP_RULES=$PWD/semgrep-rules
scripts/bench/compare.sh            # prints the tables; --update rewrites this page
```

The `benchmark-compare` workflow runs the same thing on GitHub every week
and on demand, and keeps the tables as an artifact. The main benchmark
still gates every change in CI: a drop in Rewrap's precision or recall
fails the build.
