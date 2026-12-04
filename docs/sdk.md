# Go SDK

```go
import (
    "github.com/miteshpant/rewrap"
    "github.com/miteshpant/rewrap/pkg/keyring"
    "github.com/miteshpant/rewrap/pkg/policy"
)

kr, err := keyring.Open(keyring.DefaultPath())
c := rewrap.New(kr, policy.Builtin())

ct, err := c.Encrypt(data, "pq-hybrid-25y")
pt, err := c.Decrypt(ct)
upgraded, err := c.Rewrap(ct, "pq-hybrid")
ok, reason, err := c.Compliant(ct, "pq-hybrid")
hdr, err := rewrap.Inspect(ct) // unauthenticated header, for inventory
```

Streaming: `EncryptStream(dst, src, policy, meta)`, `DecryptStream(dst, src)`,
`RewrapStream(dst, src, policy)`.

## Policies

| Policy | Recipient type | Notes |
| --- | --- | --- |
| `pq-hybrid` (default) | `X25519MLKEM768` | 10-year secrecy |
| `pq-hybrid-25y` | `X25519MLKEM768` | Health, legal, long-lived records |
| `legacy-x25519` | `X25519` | Deprecated; exists to represent old data |

Add your own in a JSON file and load it with `policy.Load` (CLI: `--policies`):

```json
{
  "default": "patients",
  "policies": [
    {"name": "patients", "kem": "X25519MLKEM768", "secrecy_years": 30,
     "description": "Protected health information"}
  ]
}
```

## Plugging in a KMS

Any type implementing `Wrap(dek) (rwp.Recipient, error)` and
`Unwrap(rwp.Recipient) ([]byte, error)` can be registered for a recipient
type, and a policy can require it:

```go
c.Register("kms:aws", myAWSProvider)
```
