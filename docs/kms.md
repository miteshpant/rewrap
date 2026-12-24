# Key management services

Policies can require a KMS instead of a local key. The KMS only ever sees the
32-byte data key, never file contents. Configure providers in a JSON file and
pass it with `--kms-config` (CLI) or `kms_config` (agent):

```json
{
  "vault": {"addr": "https://vault.example.com:8200", "mount": "transit", "key": "rewrap"},
  "aws":   {"key_id": "arn:aws:kms:eu-west-1:111122223333:key/…"},
  "gcp":   {"key_name": "projects/P/locations/global/keyRings/R/cryptoKeys/rewrap"},
  "azure": {"vault_url": "https://NAME.managedhsm.azure.net", "key_name": "rewrap"}
}
```

Then define a policy that uses it:

```json
{"policies": [{"name": "records-kms", "kem": "kms:aws", "secrecy_years": 25}]}
```

| Provider | Recipient type | Credentials (never in the file) |
| --- | --- | --- |
| HashiCorp Vault / OpenBao Transit | `kms:vault` | `VAULT_TOKEN` (`VAULT_ADDR`, `VAULT_NAMESPACE` also read) |
| AWS KMS | `kms:aws` | Standard AWS credential chain |
| Google Cloud KMS | `kms:gcp` | `GOOGLE_OAUTH_ACCESS_TOKEN` or the metadata server |
| Azure Key Vault / Managed HSM (`A256KW`) | `kms:azure` | `AZURE_ACCESS_TOKEN` or managed identity |
| Azure Key Vault with RSA keys (`RSA-OAEP-256`) | `kms:azure-rsa` | as above |

The Vault address must use `https://`. Plain `http://` is accepted only to
this machine (`localhost`, `127.0.0.1`, `::1`), because the token and every
data key would otherwise cross the network unencrypted; set
`"allow_http": true` in the `vault` section to accept it on a network you
trust. Rewrap never follows a redirect from a KMS, so the token and data
keys are sent only to the address you configured.

Symmetric KMS keys (AES-256) are considered quantum-resistant. Azure RSA
wrapping is **not**, so it gets its own recipient type and the scanner
reports it as quantum-vulnerable.

The scanner rates a KMS recipient by what it knows about the key, not by the
`kms:` prefix:

- `kms:aws`, `kms:gcp`, `kms:azure` and `kms:pkcs11` can only wrap with a
  symmetric key, so they are rated quantum-safe.
- Vault Transit can also encrypt with RSA keys. Rewrap refuses to wrap with
  an RSA transit key (use `aes256-gcm96`). A `kms:vault` recipient written by
  another tool, or by an older Rewrap, whose wrapped key has the size of an
  RSA ciphertext is reported as `kms:vault-rsa`, quantum-vulnerable, and is
  not compliant with a `kms:vault` policy.
- Any other `kms:` type (for example one registered through the SDK) is
  reported as unknown, medium risk, until you confirm its key is symmetric.

Wrapped keys are bound to Rewrap: AWS uses the encryption context
`{"rewrap": "v1"}` and Google Cloud KMS uses additional authenticated data
`rewrap/v1`.
