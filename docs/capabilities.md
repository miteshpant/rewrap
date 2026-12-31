# Post-quantum capability matrix

Most cryptography runs inside libraries and platforms you do not write.
`rewrap libs` finds them in executables, Java archives, container
filesystems and `docker save` images, and uses this table to say what each
version can do.

Only facts stated in each project's own release notes or enhancement proposals
are listed. Last verified: 2026-12-31. Corrections are welcome as issues with a
link to the source.

| Library or platform | Since | Post-quantum capability | Source |
| --- | --- | --- | --- |
| OpenSSL | 3.5.0 | ML-KEM, ML-DSA and SLH-DSA built in; X25519MLKEM768 in the default TLS 1.3 groups | OpenSSL 3.5 release notes |
| Go | 1.24 | crypto/mlkem; X25519MLKEM768 on by default in crypto/tls | Go 1.24 release notes |
| Go | 1.23 | X25519Kyber768Draft00 (pre-standard draft) on by default in crypto/tls | Go 1.23 release notes |
| Bouncy Castle (Java) | 1.79 | ML-KEM, ML-DSA and SLH-DSA per the final FIPS 203, 204 and 205 | Bouncy Castle 1.79 release notes |
| Java (JDK) | 24 | ML-KEM (JEP 496) and ML-DSA (JEP 497) APIs | JEP 496, JEP 497 |
| wolfSSL | 5.9.1 | ML-KEM (FIPS 203) on by default | wolfSSL ChangeLog, 5.9.1 |
| wolfSSL | 5.8.0 | Hybrid ML-KEM TLS key exchange with X25519, compatible with Chromium and Firefox (ML-KEM a build option until 5.9.1) | wolfSSL ChangeLog, 5.8.0 |
| Mbed TLS | none | No ML-KEM in any release through 4.3.0; TF-PSA-Crypto 1.3.0 exposes no post-quantum algorithm to applications | Mbed TLS and TF-PSA-Crypto release notes |

## Support status

Unsupported versions get no security fixes, which matters more than any
post-quantum feature. OpenSSL support follows the OpenSSL release strategy
(long-term releases five years, others two):

| OpenSSL | Support ends |
| --- | --- |
| 1.1.1 and older | Ended |
| 3.0 (LTS) | 2026-09-07 |
| 3.1 | 2025-03-14 |
| 3.2 | 2025-11-23 |
| 3.3 | 2026-04-09 |
| 3.4 | 2026-10-22 |
| 3.5 (LTS) | 2030-04-08 |
| 3.6, 4.0 and later | Not in this table yet: rated low ("support end date not in the capability matrix") until added. Check [the OpenSSL release strategy](https://openssl-library.org/policies/releasestrat/). |

Go supports each major release until two newer ones are out
([Go release policy](https://go.dev/doc/devel/release)). The newest release
Rewrap knows of is Go 1.27, so Go 1.26 and 1.27 are supported; a binary
built with an older Go is rated at least medium ("this Go release is no
longer supported"), because it lacks security fixes made since.

## How findings are rated

| Situation | Risk |
| --- | --- |
| Unsupported version bundled with an application | critical |
| Unsupported upstream version in a distribution's system directories (`/usr/lib`, `/lib`, …): the distribution may still backport fixes | high |
| Supported, no post-quantum algorithms | high |
| Pre-standard or partial support (Go 1.23 draft Kyber, JDK before 24, Bouncy Castle before 1.79) | medium |
| Post-quantum APIs present, use not assessed (JDK 24+, Bouncy Castle 1.79+) | low |
| Post-quantum TLS available, but the support end date is not in the table (OpenSSL 3.6, 4.x) | low |
| Unsupported Go release (older than the two newest) | at least medium |
| Post-quantum TLS on by default, supported release (OpenSSL 3.5, Go 1.26+) | none |

"Available" is not "in use": an application can still restrict TLS groups to
classical curves. Endpoint scans (`rewrap scan tls://…`) show what a service
actually negotiates.

## Evidence and confidence

Every finding states how the version was found:

| Evidence | Confidence |
| --- | --- |
| Go build information embedded in the binary | high |
| JDK `release` file, Maven `pom.properties`, `Bundle-Version` | high |
| OpenSSL version string in a binary | medium: distributions backport fixes without changing the version, and a binary can contain a version string it does not use |
| Bouncy Castle classes without a version | low |

## Found but not in the matrix

LibreSSL, BoringSSL, wolfSSL, GnuTLS and mbed TLS are found and reported as
medium risk with "post-quantum support unknown": their versions are not yet
in the matrix. Check the library's release notes. Distribution version
strings (`OpenSSL 3.0.9-fips`, `1.1.1k  FIPS`) are recognised. Go programs
are checked for a linked OpenSSL too (cgo), and nested jars (Spring Boot
`BOOT-INF/lib`, `WEB-INF/lib`) are opened.

## Not detected yet

AWS-LC, libgcrypt, NSS, .NET and Windows CNG. Contributions with test
fixtures are welcome.
