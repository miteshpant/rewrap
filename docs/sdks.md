# SDKs

All SDKs implement [RWP v1](spec.md), read and write the same files and the
same keyring format (`~/.rewrap/keyring.json`), and are tested in CI against
the shared vectors in `spec/vectors/rwp-v1.json` and against the Go CLI in
both directions.

| Language | Package | Crypto backend |
| --- | --- | --- |
| Go | `github.com/miteshpant/rewrap` | Go standard library |
| Python | `rewrap-sdk` (`sdk/python`) | `cryptography` ≥ 48 (OpenSSL / AWS-LC ML-KEM) |
| TypeScript / JavaScript | `rewrap-sdk` (`sdk/typescript`) | `@noble/post-quantum`, `@noble/curves`, `@noble/ciphers`, `@noble/hashes` |
| Java 17+ | `io.github.miteshpant:rewrap-sdk` (`sdk/java`) | Bouncy Castle (ML-KEM, X25519) + JDK (AES-GCM, SHA3, HMAC) |

**Package registries.** The Python, TypeScript and Java SDKs are not
published to PyPI, npm or Maven Central yet, and the names in the table are
not reserved there: a package of that name is not ours. Install them from
this repository, pinned to a commit (each SDK's README shows how). They will
be published, signed, from the release workflow.

The Python, TypeScript and Java SDKs implement the `X25519MLKEM768` and
`X25519` recipient types; `P256MLKEM768` and `MLKEM1024` are Go-only for now.

## Python

```python
from rewrap import Client, Keyring

c = Client(Keyring.open())
ct = c.encrypt(b"patient record", "pq-hybrid-25y")
pt = c.decrypt(ct)
upgraded = c.rewrap(ct, "pq-hybrid")
```

## TypeScript

```ts
import { Client } from 'rewrap-sdk';
import { Keyring } from 'rewrap-sdk/keyring';

const c = new Client(Keyring.open());
const ct = c.encrypt(new TextEncoder().encode('patient record'), 'pq-hybrid-25y');
```

## Java

```java
Client c = new Client(Keyring.open());
byte[] ct = c.encrypt(record, "pq-hybrid-25y");
byte[] pt = c.decrypt(ct);
```

## Go

See [Go SDK](sdk.md).
