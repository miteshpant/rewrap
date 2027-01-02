# Team features

Everything in Rewrap is free to use, including the features teams
need to run it across an organization. They are part of every
`rewrap-server` build and live in `ee/`, under the same license as the rest of
Rewrap ([LICENSING.md](https://github.com/miteshpant/rewrap/blob/main/LICENSING.md)).

| Feature | What it does |
| --- | --- |
| Single sign-on (OIDC) | Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0… Authorization code flow with PKCE; IdP groups map to roles |
| Users and roles | viewer / operator / admin; admins can override and lock a role, or disable an account |
| Access limited to some applications | A person or group sees and acts on only some systems or business units ([below](#access-limited-to-some-applications)) |
| SCIM provisioning | Okta, Microsoft Entra ID and others create, update and remove accounts; groups decide access ([below](#provisioning-with-scim)) |
| Tenants for service providers | One server, several organizations, each with its own database ([MSP guide](msp.md)) |
| Personal API tokens | For scripts and CI, never more privileged than their owner, 90-day default and one-year maximum lifetime |
| Compliance packs | NIST PQC transition (NIST's schedule of December 30, 2026, with a check for curves under 384 bits), NSA CNSA 2.0, PCI DSS v4.0, EU DORA: evidence reports in HTML and JSON |
| Migration planning | Systems, owners, target dates and documented exceptions; prioritized plan, progress trend, board report and CSV work list ([details](planning.md)) |
| Organization-wide CBOM | CycloneDX 1.6 across every source |
| Audit export and SIEM forwarding | JSON lines or CEF, on demand or pushed continuously to a collector |
| PKCS#11 HSM provider | Wrap data keys with an AES-256 key that never leaves the HSM (Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, YubiHSM 2) |
| Air-gapped bundle | Offline installer with binaries, docs, image and checksums |

## Run

```bash
REWRAP_ADMIN_TOKEN=... REWRAP_EE_CONFIG=/etc/rewrap/ee.json rewrap-server
```

Without `REWRAP_EE_CONFIG` the compliance packs, planning, users and audit
export are still available; the file adds single sign-on, session settings
and SIEM forwarding.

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
  "audit_forward": {"url": "https://siem.example.com/ingest", "format": "cef", "interval": "30s", "token_env": "SIEM_TOKEN"}
}
```

- The OIDC client secret comes from `REWRAP_OIDC_CLIENT_SECRET` (keep it out
  of the file), or from the variable `client_secret_env` names. Register the redirect URL with your IdP.
- Leave `default_role` empty to refuse sign-in to users without a mapped group.
- The default role is organization-wide, and without `allowed_domains` it
  goes to **any account the identity provider signs in**: with a public or
  multi-tenant provider such as Google, that is anyone with an account.
  The server therefore refuses to start with a `default_role` of
  `operator` or `admin` and an empty `allowed_domains`. List your email
  domains, or, only if your identity provider admits your own people and
  no one else, set `"allow_any_domain": true`. A `viewer` default role is
  accepted without a domain list, but it still shows the whole inventory
  to everyone the provider signs in: set `allowed_domains` with it too.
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
- Without SCIM, nothing tells Rewrap that someone left: their account and
  API tokens stay until the tokens expire. Set `"token_sign_in_days": 30`
  (any number of days) to stop a person's API tokens working once they
  have not signed in for that long; signing in again brings them back.
  Accounts SCIM manages are not affected (SCIM ends their access at once).

## Access limited to some applications

A person can be limited to some applications (the systems of the
[migration plan](planning.md)) or to whole business units. Give systems a
`business_unit` in the plan, or a Business unit column in the CMDB import.

```json
{
  "sso": { "role_map": {"rewrap-admins": "admin", "security": "viewer"} },
  "access": [
    {"group": "payroll-engineers", "role": "operator", "systems": ["payroll", "ledger"]},
    {"group": "finance-it", "role": "viewer", "business_units": ["Finance"]}
  ]
}
```

What a limited person sees and can do:

| | |
| --- | --- |
| Overview, inventory, scans, reports | Only findings in their applications, counted on their own. A source appears when it holds at least one of them; other findings in it are never shown or counted |
| Migration plan, trends, compliance reports | Their applications only. Federal reports and the organization-wide CBOM cover the whole organization, so they are not offered |
| Agents and jobs | Agents with a source that reaches into their applications, and jobs on such places |
| Scan | A location that holds something of theirs (operators) |
| Plan or migrate | Only a location that belongs wholly to their applications: if another application claims anything under it, or shares it, the job is refused. A migration rewrites every file under its location |
| Everything else | Refused, including importing scans, tickets, users, policies and the audit log |

- **One account, one role, one scope.** A person in any organization-wide
  group (`role_map`, or an `access` grant without systems) gets the whole
  organization with the highest such role. Otherwise their limited groups
  add up: all their systems and business units, with the highest of their
  roles.
- **Limited people are at most operators.** Administering the server covers
  the whole organization, so a limited grant cannot be `admin`.
- **Administrators can set it by hand**:
  `PATCH /api/v1/ee/users/{id}` with
  `{"scope": {"systems": ["payroll"]}}`, or `{"scope": null}` for the whole
  organization. Like a role set by hand, it is then kept over what single
  sign-on says.
- **Findings no application claims** are seen only by people with
  organization-wide access. Give every place an owner to bring it into
  someone's scope ([unowned places](planning.md)).
- **Fail-closed.** Every API route refuses a limited person unless it was
  written to filter by scope; a feature added later stays closed to them
  until it is. Tests cover each rule above.

## Provisioning with SCIM

Your identity provider can create Rewrap accounts, keep their names and
emails current, and remove access the moment someone leaves or changes team,
with SCIM 2.0. Group memberships decide each person's role and scope, with
the same `role_map` and `access` grants as single sign-on. People still sign
in with single sign-on; their first sign-in links to the account SCIM made
(by email). Someone who already has an account from single sign-on keeps
it: SCIM takes it over, so its deprovisioning reaches it.

Linking by email trusts the identity provider to verify emails: anyone it
lets sign in with a provisioned person's email gets that person's account.
Keep `email_verified_claim` on and limit sign-in to your domains
(`allowed_domains`). An account SCIM manages is never disabled or changed by
a sign-in; SCIM alone decides its access.

```json
{
  "sso": { "...": "as above" },
  "scim": { "token_env": "REWRAP_SCIM_TOKEN" },
  "access": [ {"group": "payroll-engineers", "role": "operator", "systems": ["payroll"]} ]
}
```

```bash
export REWRAP_SCIM_TOKEN=$(openssl rand -hex 32)   # give the same value to the identity provider
```

**Okta:** create a SAML or OIDC app integration, then under *General* enable
SCIM provisioning. On the *Provisioning* tab: SCIM connector base URL
`https://rewrap.example.com/scim/v2`, unique identifier field `userName`,
supported actions *Push New Users*, *Push Profile Updates*, *Push Groups*,
authentication mode *HTTP Header* with the token. Enable *Create Users*,
*Update User Attributes* and *Deactivate Users*, then push the groups named
in your grants.

**Microsoft Entra ID:** in the enterprise application, *Provisioning* →
*Automatic*. Tenant URL `https://rewrap.example.com/scim/v2`, secret token
the token. Keep the default attribute mappings (`userPrincipalName` →
`userName`, `mail` → `emails[type eq "work"].value`, `Switch([IsSoftDeleted]…)`
→ `active`), assign the groups named in your grants, and start provisioning.

What Rewrap does with each change:

| From the identity provider | In Rewrap |
| --- | --- |
| A user is created | An account, disabled until a group grants access |
| Added to or removed from a group | Role and scope recomputed |
| Deactivated (`active: false`), or in no granted group | Disabled; sessions and API tokens deleted at once |
| Deleted | Disabled and removed from SCIM; the account stays so the audit log keeps naming it |
| A group renamed or deleted | Every member recomputed |

Accounts SCIM manages take their access from the identity provider only:
an administrator cannot change their role or scope in Rewrap. Every change is
recorded in the audit log with the actor `SCIM`. Supported: Users and Groups,
`eq` filters on `userName`, `externalId` and `displayName`, PATCH as Okta and
Entra send it, paging. Not supported: bulk operations, sorting, ETags.
**Tested** with the request shapes Okta and Entra send; not yet run against a
live Okta or Entra tenant.

## Compliance packs

`GET /api/v1/ee/compliance/{pack}` with `pack` one of `nist-pqc`, `cnsa-2.0`,
`pci-dss-4`, `dora`; add `?format=html` for a printable report. The packs map
scan evidence to requirements to help assessors; they are not an attestation.

Note: CNSA 2.0 requires **ML-KEM-1024**. Rewrap's default hybrid
(X25519 + ML-KEM-768) is post-quantum but is reported as not meeting CNSA 2.0.
CNSA 2.0 also requires SHA-384 or SHA-512, and every RWP v1 file, `cnsa2`
included, uses SHA-256 and SHA3-256 internally, so CNSA-4 fails while RWP
files are in scope (see [FIPS 140-3](fips.md#cnsa-20)).

## HSM (PKCS#11)

The HSM provider is **not in the prebuilt binaries**: PKCS#11 needs cgo, and
release binaries are built without it (so they run anywhere and build
reproducibly). Build the CLI and agent yourself with `-tags hsm` and cgo
enabled, then add a section to the KMS config:

```json
{"pkcs11": {"module": "/opt/luna/libs/64/libCryptoki2.so", "token_label": "rewrap", "key_label": "rewrap-kek"}}
```

The user PIN is read from `REWRAP_HSM_PIN`. Data keys are wrapped with
`CKM_AES_GCM` and additional data `rewrap/v1`; recipient type `kms:pkcs11`.

## Air-gapped installation

```bash
scripts/airgap-bundle.sh v1.0.0 dist
```

produces `dist/rewrap-airgap-v1.0.0.tar.gz` with Linux binaries (amd64 and
arm64), the documentation site, licenses, the container image (when Docker is
available) and `SHA256SUMS`.
