# Enterprise edition

The enterprise features live in `ee/` under the
[Rewrap Enterprise License](https://github.com/miteshpant/rewrap/blob/main/ee/LICENSE):
free for evaluation, development and testing; production use needs a
subscription. Everything else in Rewrap stays open source.

| Feature | What it does |
| --- | --- |
| Single sign-on (OIDC) | Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0… Authorization code flow with PKCE; IdP groups map to roles |
| Users and roles | viewer / operator / admin; admins can override and lock a role, or disable an account |
| Personal API tokens | For scripts and CI, never more privileged than their owner, 90-day default and one-year maximum lifetime |
| Compliance packs | NIST PQC transition (IR 8547), NSA CNSA 2.0, PCI DSS v4.0, EU DORA: evidence reports in HTML and JSON |
| Migration planning | Systems, owners, target dates and documented exceptions; prioritized plan, progress trend, board report and CSV work list ([details](planning.md)) |
| Organization-wide CBOM | CycloneDX 1.6 across every source |
| Audit export and SIEM forwarding | JSON lines or CEF, on demand or pushed continuously to a collector |
| PKCS#11 HSM provider | Wrap data keys with an AES-256 key that never leaves the HSM (Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, YubiHSM 2) |
| Air-gapped bundle | Offline installer with binaries, docs, image and checksums |

## Build and run

```bash
go build -tags ee -o rewrap-server-ee ./cmd/rewrap-server
REWRAP_ADMIN_TOKEN=... REWRAP_EE_CONFIG=/etc/rewrap/ee.json ./rewrap-server-ee
```

Release archives include a prebuilt `rewrap-server-ee` for Linux.

## Configuration (`ee.json`)

```json
{
  "sso": {
    "issuer": "https://login.microsoftonline.com/<tenant>/v2.0",
    "client_id": "…",
    "redirect_url": "https://rewrap.example.com/auth/oidc/callback",
    "role_claim": "groups",
    "role_map": {"rewrap-admins": "admin", "rewrap-operators": "operator"},
    "default_role": "viewer",
    "admins": ["security-lead@example.com"],
    "allowed_domains": ["example.com"]
  },
  "session_ttl": "12h",
  "audit_forward": {"url": "https://siem.example.com/ingest", "format": "cef", "interval": "30s", "token_env": "SIEM_TOKEN"},
  "license_file": "/etc/rewrap/license.key"
}
```

- The OIDC client secret comes from `REWRAP_OIDC_CLIENT_SECRET` (keep it out
  of the file). Register the redirect URL with your IdP.
- Leave `default_role` empty to refuse sign-in to users without a mapped group.
- Sign-in requires a verified email address: the claim named by
  `email_verified_claim` (default `email_verified`) must be true.
  **Microsoft Entra ID** sends no `email_verified`, and its `email` claim can
  be set to an address the user does not own. Add the optional claim
  `xms_edov` (email domain owner verified) to the ID token in the app
  registration and set `"email_verified_claim": "xms_edov"`. Never point this
  setting at a claim that is always true.
- Browser sessions use a Secure, HttpOnly, SameSite=Lax cookie;
  state-changing requests also require the `X-Rewrap-CSRF` header, which the
  UI sends. Serve the control plane over HTTPS; for a local plain-HTTP trial
  only, set `"secure_cookie": false`.
- Each sign-in is bound to the browser that started it (a short-lived state
  cookie), so a stolen callback URL cannot sign someone else in.
- When the identity provider stops granting a user a role, their next
  sign-in attempt disables the account and deletes its sessions and API
  tokens.
- Personal API tokens expire after 90 days by default and after one year at
  most.

## Compliance packs

`GET /api/v1/ee/compliance/{pack}` with `pack` one of `nist-pqc`, `cnsa-2.0`,
`pci-dss-4`, `dora`; add `?format=html` for a printable report. The packs map
scan evidence to requirements to help assessors; they are not an attestation.

Note: CNSA 2.0 requires **ML-KEM-1024**. Rewrap's default hybrid
(X25519 + ML-KEM-768) is post-quantum but is reported as not meeting CNSA 2.0.

## HSM (PKCS#11)

The HSM provider is **not in the prebuilt binaries**: PKCS#11 needs cgo, and
release binaries are built without it (so they run anywhere and build
reproducibly). Build the CLI and agent yourself with `-tags ee` and cgo
enabled, then add a section to the KMS config:

```json
{"pkcs11": {"module": "/opt/luna/libs/64/libCryptoki2.so", "token_label": "rewrap", "key_label": "rewrap-kek"}}
```

The user PIN is read from `REWRAP_HSM_PIN`. Data keys are wrapped with
`CKM_AES_GCM` and additional data `rewrap/v1`; recipient type `kms:pkcs11`.

## License keys

Licenses are JSON documents signed with the vendor's Ed25519 key
(`ee/cmd/rewrap-license`). Servers built without a vendor public key, or
running without a license file, show an evaluation banner and keep working.

## Air-gapped installation

```bash
scripts/airgap-bundle.sh v1.0.0 dist
```

produces `dist/rewrap-airgap-v1.0.0.tar.gz` with Linux binaries (amd64 and
arm64), the documentation site, licenses, the container image (when Docker is
available) and `SHA256SUMS`.
