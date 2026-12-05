# FIPS 140-3

Rewrap uses only Go standard-library cryptography for encryption, so it can
be built against the **Go Cryptographic Module v1.0.0**, Go's FIPS 140-3
module (check the NIST CMVP listing for its current validation status):

```bash
make fips                                   # GOFIPS140=v1.0.0 go build ...
GODEBUG=fips140=on ./bin/rewrap-fips version
# FIPS 140-3 mode: on (Go Cryptographic Module v1.0.0)
```

CI runs the test suite inside the module (`GOFIPS140=v1.0.0`,
`GODEBUG=fips140=on`).

## Algorithms

| Use | Algorithm | FIPS status |
| --- | --- | --- |
| Payload encryption | AES-256-GCM | Approved (FIPS 197, SP 800-38D) |
| Key derivation, header MAC | HKDF-SHA256, HMAC-SHA256 | Approved (SP 800-56C, FIPS 198-1) |
| KEM combiner | SHA3-256 | Approved (FIPS 202) |
| Post-quantum key establishment | ML-KEM-768 / ML-KEM-1024 | Approved (FIPS 203) |
| Classical half of the default hybrid | X25519 | **Not approved** |
| Classical half of `pq-fips` | ECDH P-256 | Approved (SP 800-56A) |
| Signatures | Ed25519 + ML-DSA-65 | ML-DSA comes from Cloudflare CIRCL, outside the Go module |

Policies for regulated environments:

- `pq-fips`: ECDH P-256 + ML-KEM-768 hybrid, built only from approved key
  establishment schemes.
- `cnsa2`: pure ML-KEM-1024, as NSA CNSA 2.0 requires for National Security
  Systems.

## Limits (stated plainly)

- **`fips140=only` is not supported yet.** In strict mode Go refuses AES-GCM
  with caller-chosen nonces. RWP v1 encrypts the payload with deterministic
  counter nonces (the STREAM construction, permitted by SP 800-38D §8.2.1),
  which Go's strict mode does not accept. Supporting it needs a format
  revision (random per-chunk nonces); it is on the roadmap.
- The default `pq-hybrid` policy uses X25519, which is not FIPS-approved.
  Use `pq-fips` where approved key establishment is required.
- Network endpoint scanning and the Quantum Readiness Index should run with the standard build: in FIPS mode
  Go's TLS and SSH clients refuse to negotiate the legacy algorithms the probe
  needs to detect (X25519-only servers, TLS 1.0/1.1, weak SSH key exchange).
- `P256MLKEM768` and `MLKEM1024` are implemented in the Go SDK and CLI; the
  Python and TypeScript SDKs read and write `X25519MLKEM768` and `X25519`.
