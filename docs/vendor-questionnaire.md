# Post-quantum vendor questionnaire

Send this to suppliers whose products protect your data or connections. The
answers fill the vendor register in the planning file. Ask for evidence, not
just yes or no.

**Product(s) and versions in use:** ______________________

### 1. Inventory

1. Do you publish a cryptographic bill of materials (CBOM, CycloneDX 1.6) for
   the product? If yes, please attach it.
2. Which algorithms does the product use for key exchange, encryption,
   signatures and certificates, and in which components (TLS, VPN, storage
   encryption, firmware signing, licensing)?
3. Which cryptographic libraries and versions does it ship (for example
   OpenSSL, BoringSSL, Bouncy Castle, Go, Java)?

### 2. Post-quantum support

4. Does the product support hybrid post-quantum key exchange (for example
   X25519MLKEM768 in TLS 1.3) today? In which version? Is it on by default?
5. Does it support ML-KEM (FIPS 203) and ML-DSA (FIPS 204) for its own data
   encryption and signatures? Where not, what is the committed date?
6. Which standards will you follow (NIST FIPS 203/204/205, CNSA 2.0, IETF
   drafts), and which security level (for example ML-KEM-768 or 1024)?

### 3. Data protected today

7. Does the product store or transmit our data protected only by RSA or
   elliptic-curve cryptography? For how long is that data retained?
8. When post-quantum support arrives, will existing stored data be
   re-encrypted, or only new data?

### 4. Rollout

9. Can post-quantum algorithms be enabled without downtime? Is there a
   fallback for clients that do not support them?
10. Have you tested interoperability with common clients, proxies and load
    balancers (larger handshakes can break older middleboxes)?
11. Is the cryptographic module validated (FIPS 140-3) or planned for
    validation?

### 5. Commitment

12. Contact for your post-quantum program: ______________________
13. Committed date for post-quantum support in the product(s) above:
    ______________________
14. Can we see a public roadmap or a signed statement? Please attach or link.

---

| Register field | From answers |
| --- | --- |
| `status` | 4–5: `deployed` (on here), `available`, `planned` (13 has a date), `no-plan`, or `unknown` (no answer) |
| `roadmap` | 4–6, 13 |
| `evidence` | 1, 14 (link, document or ticket reference) |
| `due_date` | 13 |
| `last_reviewed` | Date of the answer |
