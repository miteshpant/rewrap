# Detection benchmark

How well does `rewrap scan` find quantum-vulnerable cryptography, and how
often does it cry wolf? This page answers with measured numbers from a
labelled corpus, regenerated in CI on every pull request.

Read the 100% figures as "on this corpus", not as a general rate. The corpus
is Rewrap's own, and it grows with each miss found: an independent review of
v0.7.1, on its own 268-file corpus of formats and encodings this one did not
cover (post-quantum keys in DER, composite certificates, curves Go does not
support, PuTTY and age identity files, archives named .jar or .docx, and
more), found 74% of the formats it tested correctly detected and rated, 12%
missed and 4 of 9 negatives reported. Every miss it listed was fixed after
v0.7.1 with a regression test (see the changelog), but no corpus covers
every format, so measure on samples of your own estate too.

## Results

<!-- benchmark:start -->
| Category | Cases | Expected | Found | False positives | Precision | Recall | Verdict correct |
| --- | --- | --- | --- | --- | --- | --- | --- |
| keys | 12 | 12 | 12 | 0 | 100% | 100% | 12 of 12 |
| certificates | 5 | 5 | 5 | 0 | 100% | 100% | 5 of 5 |
| keystores | 3 | 3 | 3 | 0 | 100% | 100% | 3 of 3 |
| encrypted files | 15 | 15 | 15 | 0 | 100% | 100% | 15 of 15 |
| archives | 3 | 3 | 3 | 0 | 100% | 100% | 3 of 3 |
| source code | 34 | 24 | 24 | 0 | 100% | 100% | 24 of 24 |
| look-alikes | 10 | 0 | 0 | 0 | 100% | 100% | n/a |
| TLS endpoints | 20 | 4 | 4 | 0 | 100% | 100% | n/a |
| SSH endpoints | 8 | 3 | 3 | 0 | 100% | 100% | n/a |
| Kubernetes | 17 | 11 | 11 | 0 | 100% | 100% | 11 of 11 |
| Windows | 14 | 10 | 10 | 0 | 100% | 100% | 10 of 10 |
| **All** | 141 | 90 | 90 | 0 | 100% | 100% | 83 of 83 |

Corpus: 82 files and 9 live endpoints (4 TLS questions, 2 SSH questions per server).
<!-- benchmark:end -->

**How to read it.** For files, a case is *found* when Rewrap reports it in
the right format (a private key as a private key, not just "something").
*Verdict correct* counts found cases whose quantum-vulnerable verdict
matches the label. A false positive is a negative sample reported at all.
For endpoints, every server is asked each question in the list below, and a
false positive is a "yes" that is not true.

## The corpus

`internal/scanbench` writes the corpus fresh for each run, with real files
produced the way they are in practice. Each sample's label is decided when
the sample is written, never by running the scanner.

| Category | What is in it |
| --- | --- |
| Keys | RSA, EC P-256/P-384 and Ed25519 private keys as PKCS#1, PKCS#8 and SEC 1, in PEM and DER; OpenSSH keys; an SPKI public key; an OpenPGP public key; a key indented in a YAML config; a key with escaped newlines in a `.env` file |
| Certificates | RSA and ECDSA certificates in PEM and DER, an expired certificate, a bundle |
| Keystores | PKCS#12 written by `openssl pkcs12 -export` (with and without the `.p12` extension), a Java keystore |
| Encrypted files | OpenPGP to RSA (binary and armored) and passphrase-only; age to X25519, to a passphrase, and to an ML-KEM-768 hybrid; CMS and S/MIME from `openssl cms`; `openssl enc`; JWE with RSA-OAEP and with a shared key; ZipCrypto and WinZip AES archives; RWP to classical and hybrid keys |
| Archives | a key inside a ZIP, inside a `.tar.gz`, and two ZIP levels deep (the scanner opens up to three) |
| Source code | one key-generation call per language (Go, Python, Java, Kotlin, JavaScript, TypeScript, C#, Rust, C, PHP, Ruby, Swift), post-quantum ML-KEM code that must be inventoried as not vulnerable, and code that only mentions crypto words. Harder cases for Go, Python, Java and JavaScript: key sizes, curves and modes that must be read from arguments and constants (RSA-1024, ECDSA-P224, AES-ECB through a constant) through aliased and destructured imports, and crypto calls that appear only in comments, docstrings, Javadoc, text blocks and template literals, which must not be reported. On these cases the earlier pattern matcher scored 80% precision, 83% recall and 14 of 20 correct verdicts |
| Look-alikes | random bytes, docs quoting a PEM header, an empty PEM block, a placeholder `server.key`, plain ZIP and gzip, a dotted token that is not a JWE, text mentioning `Salted__`, JSON with a `private_key: null` field, a PNG |
| TLS endpoints | local servers: hybrid key exchange only; classical and hybrid groups; classical only; TLS 1.0-1.2; RSA key-transport suites |
| SSH endpoints | local servers: `mlkem768x25519-sha256`; classical only; default MACs including `hmac-sha1`; `diffie-hellman-group14-sha1` with an RSA host key |
| Kubernetes | a cluster API served in-process: TLS and opaque Secrets with certificates and keys, Ingresses with and without TLS, cert-manager Certificates, Istio mutual TLS policies, and Secrets Rewrap must skip (service-account tokens, Helm releases, registry credentials) |
| Windows | certificate store entries (software, TPM and legacy CryptoAPI keys, a trusted root, blobs that are not certificates) and AD CS templates from an ldifde export, with enrollment services and other configuration objects that are not templates |

Questions asked of each TLS server: post-quantum key exchange chosen;
supported but not chosen; TLS 1.0/1.1 accepted; insecure cipher suites
accepted. And of each SSH server: post-quantum key exchange offered; weak
algorithms offered.

## Other tools on the same corpus

[Compared with other tools](benchmark-comparison.md) runs gitleaks,
cbomkit-theia and semgrep's cryptography rules on this corpus plus samples
made by openssl, ssh-keygen, keytool, gpg, age and zip, with the commands
to reproduce it.

## Limits

- The corpus was written by the people who wrote the scanner. It shows the
  scanner does what it claims on realistic samples. It does not predict
  results on your data, and reaching 100% here means the corpus needs
  harder cases, not that the scanner is perfect. Contributions of samples
  it gets wrong are welcome.
- "Supported but not chosen" TLS has no positive case: Go 1.24 and later
  always prefer the hybrid group, so a Go test server cannot play that
  role. `pkg/netscan`'s unit tests cover it.
- Keystores: the key type inside a password-protected PKCS#12 file is
  hidden. Rewrap rates such keys quantum-vulnerable, as RSA and EC keys are
  in practice, and says so in the finding.
- Cloud accounts, databases and binaries are not in this corpus yet.

The first run of this benchmark found six gaps, all fixed in the same
change:
- a PKCS#8 private key in DER form was missed;
- a key indented in YAML was missed;
- `EVP_RSA_gen` and the other OpenSSL 3 key-generation calls were missed;
- an empty PEM block was reported as a key;
- PKCS#12 and JKS keystores holding RSA keys were rated not
  quantum-vulnerable.

## Run it yourself, or run another scanner on it

```bash
go test ./internal/scanbench -run TestDetectionBenchmark -v      # needs OpenSSL 3
go test ./internal/scanbench -run TestDetectionBenchmark -corpus /tmp/corpus
```

The second command keeps the corpus in `/tmp/corpus` with `labels.json`
(path, category, expected format, expected verdict, or "negative" for each
file), so any other scanner can be scored on the same files. We have not
yet published a comparison with other scanners. Results from other tools
are welcome as pull requests to this page, with the exact command used.

## In CI

The benchmark runs with the Go tests on Linux. It fails the build if any
category falls below 90% precision or recall. It also fails when the table
above no longer matches the measured numbers, so any change in detection,
better or worse, shows up in review. To regenerate the table:

```bash
go test ./internal/scanbench -run TestDetectionBenchmark -update
```
