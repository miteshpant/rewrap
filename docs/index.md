# Rewrap

**Find the encryption that will break. Upgrade it with one command.**

Rewrap is an open-source toolkit for moving stored data off cryptography that
quantum computers, and plain old age, will break.

- **Scan** folders and S3 buckets for encrypted files, keys and certificates,
  and get a shareable *Quantum Exposure Report*. Only file headers are read:
  no keys, nothing decrypted, nothing uploaded.
- **Upgrade** them. Rewrap's format separates the payload from the key
  wrapping, so moving to post-quantum crypto rewrites a small header instead
  of re-encrypting the data.
- **Encrypt by policy, not by algorithm**, so the next change is a policy
  update instead of a code change.

[See a live sample report](demo-report.html){ .md-button .md-button--primary }
[Get started](getting-started.md){ .md-button }

!!! warning "Early and unaudited"
    Rewrap uses only Go standard-library primitives (ML-KEM-768, X25519,
    AES-256-GCM, SHA-3, HKDF), but has not been externally audited yet.

## Why now

Data encrypted today with RSA or elliptic-curve key exchange can be recorded
now and decrypted once a large quantum computer exists ("harvest now, decrypt
later"). NIST has published post-quantum standards (FIPS 203/204/205) and
plans to deprecate RSA and ECC in the 2030s. Most organizations cannot yet
say where their vulnerable cryptography is. Rewrap starts there.

## What is actually at risk

| At risk | Mostly fine |
| --- | --- |
| Data whose key is wrapped or exchanged with RSA or elliptic curves (PGP, S/MIME, JWE, age, client-side encryption) | AES-256 at rest |
| Long-lived signatures (certificates, code signing) | SHA-256 / SHA-3 |
| Legacy symmetric crypto: 3DES, RC2/RC4, ZipCrypto, ECB | |
| Unencrypted private keys on disks and in buckets | |
