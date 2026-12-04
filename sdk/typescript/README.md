# rewrap-sdk (TypeScript / JavaScript)

TypeScript SDK for [Rewrap](https://github.com/miteshpant/rewrap): encrypt by
policy with hybrid X25519 + ML-KEM-768, and upgrade ciphertexts later without
re-encrypting them. Interoperates with the Go CLI and the Python SDK (same
files, same keyring format). Built on the audited `@noble` libraries.

```bash
npm install rewrap-sdk
```

```ts
import { Client } from 'rewrap-sdk';
import { Keyring } from 'rewrap-sdk/keyring'; // Node only

const kr = Keyring.open(); // ~/.rewrap/keyring.json (or $REWRAP_KEYRING)
if (!kr.keys.length) { kr.generate('X25519MLKEM768'); kr.save(); }
const c = new Client(kr);

const ct = c.encrypt(new TextEncoder().encode('patient record'), 'pq-hybrid-25y');
const pt = c.decrypt(ct);
const [ok, reason] = c.compliant(ct, 'pq-hybrid-25y');
```

The core (`encrypt`, `decrypt`, `rewrap`, `readHeader`, `KEMRecipient`,
`KEMIdentity`) has no Node dependencies and also runs in browsers and edge
runtimes; bring your own key source by implementing `KeySource`.

License: Apache-2.0.
