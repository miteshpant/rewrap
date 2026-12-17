# Post-quantum readiness of 100 popular open-source projects (December 2026)

The 25 most-starred software projects on GitHub in each of Go, Python, Java and
JavaScript, scanned at a recorded commit with Rewrap v0.7.7, and checked by a
blind manual review and an independent text search.

## Results

| Language (25 projects each) | Quantum-vulnerable crypto in production code | Only in tests | Post-quantum algorithms in code |
| --- | --- | --- | --- |
| Go | 15 | 4 | 1 in production, 1 in tests only |
| Java | 9 (10 with one miss found by the cross-check) | 6 | 2, tests only |
| Python | 4 | 7 | 0 |
| JavaScript | 4 (5 with one miss found by the cross-check) | 4 | 1, tests only |
| **All 100** | **32 (34)** | **21** | **5 (1 in production)** |

- "Quantum-vulnerable" means RSA, elliptic-curve (ECDSA, ECDH, X25519, Ed25519),
  DSA or Diffie-Hellman. Weak hashes and ciphers (MD5, SHA-1, 623 findings) are
  not counted: they are not a quantum risk and are often non-security checksums.
- "Production code" excludes paths named for tests, specs, fixtures, examples,
  mocks, benchmarks, samples or demos, and vendored third-party folders.
- 2,908 quantum-vulnerable findings in all; 96% are in tests, fixtures or
  vendored code.
- Post-quantum in production code: Go's standard library (ML-KEM). In tests
  only: Kubernetes, Keycloak, Netty, Node.js (ML-KEM or ML-DSA).
- Results are reported by language. Per-project findings are not published.

## How the results were checked

| Check | Result |
| --- | --- |
| 100 findings drawn at random (25 per language), judged by a separate reviewer from the source at the recorded commit without seeing the scanner's verdict (`data/blind-review.json`) | 98 real, 0 wrong, 2 unclear |
| Algorithm family, reviewer versus scanner | 100 of 100 agree |
| Test versus production, reviewer versus the path rules | 99 of 100 agree |
| Independent text search for about 35 well-known public-key calls (`scripts/baseline.sh`), compared with the scanner (`scripts/crosscheck.py`) | 1,519 of 1,882 call sites found (81%) |

A hand check of 22 cross-check misses found 3 errors in the text search itself
(an AES key, strings in a test snapshot and an error list) and 19 real misses.
Gaps found in Rewrap:

- Java's Hutool library (`SecureUtil.generateKeyPair`, `Sign` with `SignAlgorithm`).
- Node.js `crypto.publicEncrypt`, `privateDecrypt` and `createSign`.
- Keys generated through a helper or a generator whose algorithm is set
  elsewhere (`kpg.generateKeyPair()`).
- Calls inside Go's own crypto implementation (internal packages).
- Line numbers that sometimes point next to the match rather than on it.

Two projects use quantum-vulnerable crypto in production code that only the
cross-check found; they are the numbers in parentheses above.

## Reproduce it

```bash
REWRAP=/path/to/rewrap scripts/run.sh work
python3 scripts/aggregate.py work
python3 scripts/crosscheck.py work
```

- `data/projects.tsv`: the 100 projects, the commit scanned and the file count.
- `data/excluded.tsv`: higher-ranked repositories left out because they are not
  software (lists, books, tutorials, interview preparation, algorithm and
  prompt or agent-skill collections).
- `scripts/run.sh` fetches each project at its commit, scans it, runs the
  cross-check and deletes the clone.
- Selection: GitHub search by stars, `language:<lang> stars:>5000 fork:false
  archived:false`, on December 17, 2026 (UTC).

## Limits

- Only what is in each repository: not dependencies fetched at build time, and
  not what a running deployment negotiates. A Go program built with a recent
  toolchain uses hybrid post-quantum TLS by default without any code, so "post-
  quantum in code" understates protection in practice.
- Test versus production is decided by path and can be wrong for unusual
  layouts (1 of 100 in the review).
- Private keys found outside test folders (6 projects) were checked privately:
  all were development, documentation or integration material.
