# Rewrap

**Find every quantum-vulnerable key, certificate, endpoint and encrypted file you own. Free, in five minutes.**

Data encrypted today with RSA or elliptic-curve keys can be copied now and
decrypted once a large quantum computer exists. Rewrap finds that
cryptography in files and buckets, on TLS and SSH endpoints, in source code,
databases and cloud accounts, and rates each finding by how long the data
must stay secret. Scanning is read-only: no keys needed, nothing decrypted,
nothing uploaded. When you are ready, it also upgrades what it found, plans
the work and gives a team one view of it.

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh
rewrap scan ~/Documents -o report.html
rewrap scan tls://example.com
```

[See a live sample report](demo-report.html){ .md-button .md-button--primary }
[Get started](getting-started.md){ .md-button }
[Run it for your team](team-guide.md){ .md-button }
[Everything Rewrap does](features.md){ .md-button }

!!! warning "Early and unaudited"
    Rewrap uses only Go standard-library primitives (ML-KEM-768, X25519,
    AES-256-GCM, SHA-3, HKDF), but has not been externally audited yet.

## Why now

Data encrypted today with RSA or elliptic-curve key exchange can be recorded
now and decrypted once a large quantum computer exists ("harvest now, decrypt
later"). NIST has published post-quantum standards (FIPS 203/204/205) and
on December 30, 2026 brought its schedule forward: elliptic curves smaller
than 384 bits (P-256, X25519, Ed25519) are disallowed after 2027, RSA and
larger curves are deprecated after 2028, and quantum-vulnerable public-key
algorithms are planned to be disallowed after 2032. Most organizations cannot yet
say where their vulnerable cryptography is. Rewrap starts there.

## What is actually at risk

| At risk | Mostly fine |
| --- | --- |
| Data whose key is wrapped or exchanged with RSA or elliptic curves (PGP, S/MIME, JWE, age, client-side encryption) | AES-256 at rest |
| Long-lived signatures (certificates, code signing) | SHA-256 / SHA-3 |
| Legacy symmetric crypto: 3DES, RC2/RC4, ZipCrypto, ECB | |
| Unencrypted private keys on disks and in buckets | |
