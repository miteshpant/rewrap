# rewrap-sdk (Python)

Python SDK for [Rewrap](https://github.com/miteshpant/rewrap): encrypt by
policy with hybrid X25519 + ML-KEM-768, and upgrade ciphertexts later without
re-encrypting them. Reads and writes the same files and keyrings as the Go
CLI.

> **Not on PyPI yet.** No `rewrap-sdk` package has been published, and the
> name is not reserved: a package of that name on PyPI is not ours. Install
> from this repository:
>
> ```bash
> pip install "git+https://github.com/miteshpant/rewrap@<commit SHA>#subdirectory=sdk/python"
> ```

Needs `cryptography` >= 48 (the first release whose wheels support ML-KEM).

```python
from rewrap import Client, Keyring

kr = Keyring.open()                  # ~/.rewrap/keyring.json (or $REWRAP_KEYRING)
if not kr.keys:
    kr.generate("X25519MLKEM768"); kr.save()
c = Client(kr)

ct = c.encrypt(b"patient record", "pq-hybrid-25y")
assert c.decrypt(ct) == b"patient record"
ok, reason = c.compliant(ct, "pq-hybrid-25y")
```

Lower level: `rewrap.encrypt/decrypt/rewrap` on bytes and
`encrypt_stream/decrypt_stream/rewrap_stream` on files, with
`KEMRecipient`/`KEMIdentity` for explicit keys. Tests run the shared vectors
in `spec/vectors/` and, when the Go CLI is available, encrypt and decrypt
across both implementations.

License: Apache-2.0.
