# Crypto misuse detection

Capable AI will find implementation mistakes (reused nonces, predictable
randomness, weak key derivation) long before anyone breaks the mathematics.
`rewrap misuse` finds them in Go, Python and Java (and Kotlin) code.

![rewrap misuse output](assets/cli-misuse.png)

```bash
rewrap misuse .                          # summary
rewrap misuse . -o misuse.sarif          # for GitHub code scanning
rewrap misuse . --fail-on high           # CI gate (exit 3)
rewrap misuse . --fix                    # apply the safe mechanical fixes
rewrap misuse --rules                    # list the rules
```

It reads the Go syntax tree and follows values within each function: where a
nonce, IV or key comes from, and whether anything fills it in before use. A
nonce made with `make` and then passed to `rand.Read`, `io.ReadFull`, `copy`
or a counter (`binary.BigEndian.PutUint64`) is not reported; one that nothing
writes is.

## Rules

| Rule | Risk | Finds | Autofix |
| --- | --- | --- | --- |
| `go-static-nonce` | critical | `aead.Seal` with a literal, zero or package-level nonce that nothing fills | no |
| `go-static-iv` | high | `cipher.NewCBCEncrypter`, `NewCTR`, `NewOFB`, `NewCFBEncrypter` with a fixed IV | no |
| `go-math-rand-secret` | critical | keys, tokens, nonces, salts, codes or session IDs made with `math/rand` or `math/rand/v2` | `math/rand.Read` → `crypto/rand.Read` |
| `go-tls-insecure` | high | `InsecureSkipVerify: true` | no |
| `go-tls-old-version` | high | `MinVersion` of TLS 1.0, TLS 1.1 or SSL 3.0 | → `tls.VersionTLS12` |
| `go-hardcoded-key` | high | literal, decoded-constant or all-zero keys passed to AES, DES, RC4, HMAC or ChaCha20-Poly1305 | no |
| `go-weak-kdf` | medium | PBKDF2 below 600,000 iterations (SHA-512: 210,000; SHA-1: 1,300,000), scrypt N < 2^15, Argon2 memory < 19 MiB, a single SHA/MD5 hash of a password | no |
| `go-static-salt` | medium | a literal salt in PBKDF2, scrypt or Argon2 | no |
| `go-ecb-mode` | high | a raw block cipher applied block by block in a loop | no |

### Python and Java

Python and Java are read with Rewrap's syntax-aware source analysis
(`pkg/srcan`): comments and strings are never mistaken for code, imports
and aliases are resolved, and constants and simple assignments are followed
(`KEY_BITS = 1024` … `key_size=KEY_BITS` is RSA-1024; a buffer filled by
`SecureRandom.nextBytes` or `os.urandom` is not a fixed IV). It does not
type-check or follow values across functions.

| Rule | Risk | Finds |
| --- | --- | --- |
| `py-ecb-mode` | high | `modes.ECB()`, `AES.new(…, MODE_ECB)` |
| `py-static-iv` | high (critical for a GCM, CCM, EAX, OCB or SIV nonce, as `go-static-nonce`) | `modes.CBC/CTR/GCM(…)` or `AES.new(…, iv=/nonce=)` with literal or constant bytes |
| `py-hardcoded-key` | high | `AESGCM`, `Fernet`, `algorithms.AES`, `AES.new` with a key written in the source |
| `py-weak-rsa` | high | RSA or DSA keys below 2048 bits (cryptography, PyCryptodome, python-rsa) |
| `py-tls-insecure` | high | `verify=False`, `ssl._create_unverified_context()`, `check_hostname = False`, `CERT_NONE` |
| `py-weak-kdf` | medium | `hashlib.pbkdf2_hmac`, `PBKDF2HMAC`, PyCryptodome `PBKDF2` (default 1,000) below the thresholds above |
| `py-insecure-random` | critical | keys, tokens, passwords, nonces and salts made with the `random` module |
| `java-ecb-mode` | high | `Cipher.getInstance("AES")` (ECB by default) or any `…/ECB/…` block cipher; RSA is not affected |
| `java-static-iv` | high (critical for a `GCMParameterSpec` nonce, as `go-static-nonce`) | `IvParameterSpec`/`GCMParameterSpec` with `new byte[n]`, a byte literal or `"…".getBytes()` that nothing fills |
| `java-hardcoded-key` | high | `SecretKeySpec` with a key written in the source |
| `java-weak-rsa` | high | `KeyPairGenerator` for RSA, DSA or DH initialized below 2048 bits |
| `java-insecure-random` | critical | `java.util.Random.nextBytes`, and secrets made with `Math.random` or `ThreadLocalRandom` |
| `java-tls-trust-all` | high | an empty `checkServerTrusted`, a `HostnameVerifier` returning `true`, `NoopHostnameVerifier`, `TrustAllStrategy` |
| `java-weak-kdf` | medium | `PBEKeySpec` below the PBKDF2 threshold for the `SecretKeyFactory` algorithm in the file |

Test files (`test_*.py`, `*_test.py`, `*Test.java`, `src/test/`) and
virtual environments are skipped unless `--include-tests` is given.

Thresholds follow the OWASP Password Storage Cheat Sheet. Autofixes keep the
same function signatures, so the fixed code compiles wherever the original
did; the tests compile every fix. The rest need a decision (where does the
key come from?) and come with advice instead.

`--fix` edits only the files the check reads: Go files under the directory
you name, not in `vendor`, hidden directories (such as `.git`) or build
directories, not test files unless `--include-tests` is given, and not
generated files (`// Code generated ... DO NOT EDIT.`). It never follows a
symbolic link, so no file outside the directory is changed, and each file is
replaced in one step, keeping its permissions.

## Suppressing a finding

Some patterns are safe by design: an all-zero AEAD nonce is fine when every
key encrypts exactly one message, and an inventory tool may disable
certificate verification on purpose. Mark the line, or the line above, with
the rule and a reason:

```go
//rewrap:ignore go-static-nonce the key is a fresh KEM shared secret used once
wrapped := aead.Seal(nil, make([]byte, 12), dek, aad)
```

In Python write `# rewrap:ignore <rule> <reason>`, and in Java and Kotlin
`// rewrap:ignore <rule> <reason>`, the same way.

A suppression applies only to the rule it names. Rewrap's own code carries
two, and CI runs `rewrap misuse . --fail-on medium` on every change.

By default `_test.go` files and test helper packages (`testdata`,
`internal/*test`, `*testing`, `testutil`, `testkit`, `mocks`, `fakes`) are
skipped, since they are often insecure on purpose; `--include-tests` checks
them too.

## Benchmark

The labeled corpus in `pkg/misuse/testdata/corpus` has positive and negative
cases for every rule, including the tricky negatives: counter nonces, IVs read
from the ciphertext, nonces copied from elsewhere, `math/rand` used for jitter
and shuffling, AES key wrap and CTR-DRBG building blocks, and suppressed
lines. A test computes these numbers and fails if any rule drops below 90%
precision or recall, or if this table is out of date:

<!-- benchmark:start -->
| Rule | Expected | Found | False positives | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| `go-ecb-mode` | 2 | 2 | 0 | 100% | 100% |
| `go-hardcoded-key` | 4 | 4 | 0 | 100% | 100% |
| `go-math-rand-secret` | 5 | 5 | 0 | 100% | 100% |
| `go-static-iv` | 3 | 3 | 0 | 100% | 100% |
| `go-static-nonce` | 6 | 6 | 0 | 100% | 100% |
| `go-static-salt` | 1 | 1 | 0 | 100% | 100% |
| `go-tls-insecure` | 2 | 2 | 0 | 100% | 100% |
| `go-tls-old-version` | 1 | 1 | 0 | 100% | 100% |
| `go-weak-kdf` | 6 | 6 | 0 | 100% | 100% |
| `java-ecb-mode` | 2 | 2 | 0 | 100% | 100% |
| `java-hardcoded-key` | 2 | 2 | 0 | 100% | 100% |
| `java-insecure-random` | 2 | 2 | 0 | 100% | 100% |
| `java-static-iv` | 3 | 3 | 0 | 100% | 100% |
| `java-tls-trust-all` | 3 | 3 | 0 | 100% | 100% |
| `java-weak-kdf` | 1 | 1 | 0 | 100% | 100% |
| `java-weak-rsa` | 1 | 1 | 0 | 100% | 100% |
| `py-ecb-mode` | 2 | 2 | 0 | 100% | 100% |
| `py-hardcoded-key` | 2 | 2 | 0 | 100% | 100% |
| `py-insecure-random` | 1 | 1 | 0 | 100% | 100% |
| `py-static-iv` | 2 | 2 | 0 | 100% | 100% |
| `py-tls-insecure` | 3 | 3 | 0 | 100% | 100% |
| `py-weak-kdf` | 3 | 3 | 0 | 100% | 100% |
| `py-weak-rsa` | 3 | 3 | 0 | 100% | 100% |
| **All** | 60 | 60 | 0 | 100% | 100% |

Corpus: 9 files, 109 labeled cases, 797 lines.
<!-- benchmark:end -->

The corpus was written alongside the rules, so these numbers show the rules
do what they claim; they do not predict precision on your code. For that, we
ran the detector on code nobody tuned it for.

### On real code

About 22,700 Go files: the Go 1.26 standard library and toolchain, and every
module in Rewrap's module cache (including `golang.org/x/crypto`, the AWS SDK
for Go, ProtonMail's OpenPGP library, age, pgx, the MySQL driver and pprof).
After removing duplicate module versions, the current rules report 22
findings, all reviewed by hand:

| Category | Findings | Verdict |
| --- | --- | --- |
| `InsecureSkipVerify` behind an explicit user option (MySQL `skip-verify`, pgx `sslmode`, pprof `https+insecure`, `GOINSECURE`) | 11 | Correct detection of a deliberate, documented choice. Worth a reviewer's look; suppress with a reason. |
| A published fixed key (the Go linker's FIPS 140 integrity check) | 1 | Correct detection, deliberate by design. |
| Zero nonce or IV in protocol implementations whose keys are used once, or whose specification mandates it (age, OTR, OpenPGP CFB, EAX's CMAC step) | 8 | The pattern is present but not exploitable. These are cryptographic libraries; in application code the same pattern usually is a bug. |
| PBKDF2 with one iteration as a step inside scrypt | 2 | False positive: a building block, not password hashing. |
| *Removed by refinements:* AES key wrap and CTR-DRBG loops flagged as ECB (4), `math/rand` filling a 10 MB test payload (1), and test helpers outside `_test.go` files (`internal/cryptotest`, `internal/acmetest`, `internal/testkit`: 4) | 9 | Fixed: the ECB rule now requires both buffers to advance with the loop, `math/rand` reads must fill a secret-looking variable, and test helper packages are skipped by default. The building-block cases are now in the corpus. |

No exploitable misuse was found in these mature libraries, which is the
expected result. The honest summary: on application code, expect findings to
be real or deliberate; on cryptographic library internals, expect some
by-design patterns that need a suppression.

## Limits

- Go only so far. Python, Java and TypeScript are planned.
- Data flow stays within one function and one file. A nonce passed in as a
  parameter, or a key from another package, is not followed: that avoids
  false positives at the cost of missing some cases.
- Variable names help decide what is a secret for `math/rand` (`key`,
  `token`, `nonce`, `salt`, `otp`, `session`…), so a secret in a variable
  called `buf` is missed.
