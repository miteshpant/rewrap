# SDKs

All SDKs implement [RWP v1](spec.md), read and write the same files and the
same keyring format (`~/.rewrap/keyring.json`), and are tested in CI against
the shared vectors in `spec/vectors/rwp-v1.json` and against the Go CLI in
both directions.

| Language | Package | Crypto backend |
| --- | --- | --- |
| Go | `github.com/miteshpant/rewrap` | Go standard library |
| Python | `rewrap-sdk` (`sdk/python`) | `cryptography` ≥ 46 (OpenSSL / AWS-LC ML-KEM) |
| TypeScript / JavaScript | `rewrap-sdk` (`sdk/typescript`) | `@noble/post-quantum`, `@noble/curves`, `@noble/ciphers`, `@noble/hashes` |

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

## Go

See [Go SDK](sdk.md).
