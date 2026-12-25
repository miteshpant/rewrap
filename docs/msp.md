# Tenants for service providers

A managed-service provider can run one `rewrap-server` for several customer
organizations. Each tenant is a complete Rewrap server of its own: its own
database, audit key, admin token, single sign-on, SCIM, tickets and agents,
at its own hostname. The provider gets one view across them, with the
numbers only.

```mermaid
flowchart LR
  A1[Acme's people and agents<br/>acme.rewrap.example] --> R
  G1[Globex's people and agents<br/>globex.rewrap.example] --> R
  M[MSP<br/>msp.rewrap.example] --> R
  R[rewrap-server --tenants] --> DA[(Acme's database)]
  R --> DG[(Globex's database)]
```

## Configure

```json
{
  "tenants": [
    {"id": "acme", "name": "Acme Corp", "hosts": ["acme.rewrap.example"],
     "db": "postgres://rewrap@db.internal:5432/acme?sslmode=verify-full",
     "audit_key": "/etc/rewrap/tenants/acme.key",
     "admin_token_env": "ACME_ADMIN_TOKEN",
     "ee_config": "/etc/rewrap/tenants/acme-ee.json"},
    {"id": "globex", "name": "Globex", "hosts": ["globex.rewrap.example", "rewrap.globex.com"],
     "db": "postgres://rewrap@db.internal:5432/globex?sslmode=verify-full",
     "audit_key": "/etc/rewrap/tenants/globex.key",
     "admin_token_env": "GLOBEX_ADMIN_TOKEN"}
  ],
  "msp": {"host": "msp.rewrap.example", "token_env": "REWRAP_MSP_TOKEN"}
}
```

```bash
export ACME_ADMIN_TOKEN=$(openssl rand -hex 32) GLOBEX_ADMIN_TOKEN=$(openssl rand -hex 32)
export REWRAP_MSP_TOKEN=$(openssl rand -hex 32)
for t in acme globex; do openssl rand -hex 32 > /etc/rewrap/tenants/$t.key; done
rewrap-server --tenants /etc/rewrap/tenants.json --addr :8080
```

Point each tenant's hostnames at the server, with a TLS certificate that
covers them (a load balancer in front, or `--tls-cert` with a certificate
listing every hostname). The server checks that no two tenants share a
hostname, a database or an audit key, and refuses to start otherwise.

## How tenants are kept apart

- **The Host header alone picks the tenant.** Headers a client can set,
  such as `X-Forwarded-Host`, are ignored. A hostname no tenant claims gets
  a 404 that names no tenant.
- **Nothing is shared.** Each tenant has its own database (or PostgreSQL
  database), audit key, admin token, users, sessions, API tokens and agents.
  A token or agent of one tenant is unknown to every other. Each tenant's
  audit log is its own hash chain.
- **Each tenant's team features are its own**: `ee_config` is that tenant's
  single sign-on, SCIM, access grants and ticket tracker, as
  `REWRAP_EE_CONFIG` is for a single server. Give each tenant its own
  secrets too: set `scim.token_env` and `sso.client_secret_env` in each
  tenant's file to variables of its own. Left out, they fall back to
  `REWRAP_SCIM_TOKEN` and `REWRAP_OIDC_CLIENT_SECRET`, which every tenant
  would share, so the server refuses to start when two tenants end up with
  the same SCIM token or sign-in client secret.
- **Tenants cannot reach your network.** A ticket tracker or alert webhook
  a tenant's administrator sets in the browser is reached only at public
  internet addresses, never at private, loopback or link-local ones, so it
  cannot be used to probe the provider's internal network. Trackers set in
  a tenant's `ee_config` (which you write) are not limited. To let a tenant
  use a tracker on your private network from the browser, set
  `"private_outbound": true` for it in the tenants file.
- **Backups are per tenant:** `rewrap-server backup --db <tenant's db>
  --audit-key <tenant's key>`; keep the tenant's audit key with it.

CI checks that a tenant's admin token, agent token and findings are
invisible from another tenant's hostname, that unknown hostnames reveal
nothing, and that configurations sharing a host, database, key, team
configuration or token (however its path is written) are
refused.

## The MSP view

On the MSP hostname, with the MSP token:

```bash
curl -H "Authorization: Bearer $REWRAP_MSP_TOKEN" https://msp.rewrap.example/msp/v1/tenants
```

```json
[
  {"id": "acme", "name": "Acme Corp", "hosts": ["acme.rewrap.example"], "score": 41, "assessment": "complete",
   "sources": 38, "objects": 1204331, "findings": 5210, "quantum_vulnerable": 3920,
   "by_risk": {"critical": 212, "high": 1450, "medium": 2100, "none": 1448},
   "agents_online": 12, "agents_total": 12, "jobs_active": 0, "last_scan": "2026-12-14T09:12:00Z"}
]
```

It gives each tenant's score and counts, and never a tenant's findings,
locations, users or settings. To work inside a tenant, sign in at that
tenant's hostname with an account the customer gave you, so their audit
log records what you do.

## Limits

- All tenants run in one process and share its memory and CPU; size the
  server for the sum ([Scale and performance](scale.md)). Heavy views are
  limited per tenant.
- Adding or removing a tenant means editing the file and restarting the
  server.
- Several `rewrap-server --tenants` processes can share the same file and
  databases behind a load balancer, as for one organization
  ([High availability and backups](high-availability.md)).
