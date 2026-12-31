# Control plane

![Control plane](assets/control-plane.png)

The control plane gives a team one place to see every source's exposure,
run scans and migrations, manage policies centrally and keep an audit trail.

```mermaid
flowchart LR
  subgraph Rewrap server
    UI[Web UI] --- API[JSON API]
    API --- DB[(SQLite or PostgreSQL: inventory,<br/>jobs, policies, audit log)]
  end
  subgraph Your environment
    A1[rewrap-agent<br/>+ local keys / KMS] --- D1[(folders, S3 buckets)]
  end
  A1 -- heartbeat, claim job,<br/>report metadata --> API
```

**The server never sees keys or file contents.** Agents run next to the data,
keep their own keyring or KMS access, and send back only scan findings and
migration outcomes.

## Quick start: one command

With Docker installed:

```bash
rewrap up                      # server, PostgreSQL and an agent, then a first scan of demo data
rewrap up --scan ~/Documents   # point the agent at a folder of yours (read-only)
```

`rewrap up` writes an installation to `~/.rewrap/stack` (`--dir` to choose
another place): a `compose.yml`, a `.env` with a generated admin token and
database password, the audit key and the agent's configuration. It starts the
containers, registers the agent, runs a first scan through the server and
prints the result. Then open `http://127.0.0.1:8080` and sign in with
`REWRAP_ADMIN_TOKEN` from `.env`.

When an administrator signs in to a new installation, a **setup guide**
opens. It walks through four steps: name the organization, choose what to
scan (folders, S3 buckets, websites, databases), connect an agent (with the
install and enroll commands for your platform, filled in), and run the first
scan. It ends on the score and the findings to fix first. "Skip setup"
closes it; it stays under **Get started** until it is finished. If an agent
is already connected (as with `rewrap up`), the guide offers to scan with it.

Running it again is safe: secrets are kept, and a changed `--scan` or `--port`
is applied. Team settings (tickets, single sign-on, audit forwarding) go in
`config/server.json`, read as `REWRAP_EE_CONFIG`; restart the server after
editing it. Jira, ServiceNow and single sign-on credentials go in `.env`
(`REWRAP_JIRA_EMAIL`, `REWRAP_JIRA_TOKEN`, `REWRAP_SERVICENOW_TOKEN` or
`REWRAP_SERVICENOW_USER` and `REWRAP_SERVICENOW_PASSWORD`,
`REWRAP_OIDC_CLIENT_SECRET`); run `rewrap up` again to apply them.
[Run Rewrap for your team](team-guide.md) walks through all of it. Stop with `docker compose --project-directory ~/.rewrap/stack down`
(add `-v` to delete the database too).

The web UI listens on 127.0.0.1 only. PostgreSQL is not published, and the
agent reaches the server over Compose's private network. Before serving other
machines, put a TLS proxy in front of the server and read the rest of this
page. CI runs `rewrap up` on every change.

## Run the server

```bash
export REWRAP_ADMIN_TOKEN=$(openssl rand -hex 32)
rewrap-server --addr :8080 --db /var/lib/rewrap/rewrap.db
# or
docker run -p 8080:8080 -v rewrap:/data -e REWRAP_ADMIN_TOKEN \
  --entrypoint rewrap-server ghcr.io/miteshpant/rewrap --db /data/rewrap.db
```

Open `http://localhost:8080` and sign in with the admin token. If
`REWRAP_ADMIN_TOKEN` is not set on the first start, a token is generated and
printed once. An admin token shorter than 32 characters still works but is
reported as a warning when the server starts: use a random one. Once 50
different tokens have been refused from one address within 10 minutes,
every request with a token from that address is refused (HTTP 429) until
the 10 minutes are up. Serve HTTPS with `--tls-cert` and `--tls-key`, or
put the server behind a TLS-terminating proxy.

### PostgreSQL and several servers

SQLite suits one server. For high availability, or a database managed like
your others, point `--db` at PostgreSQL (12 or later); several servers can
then share it behind a load balancer:

```bash
export PGPASSWORD=...   # or ~/.pgpass; keep the password out of the URL
rewrap-server --db 'postgres://rewrap@db.internal:5432/rewrap?sslmode=verify-full' \
  --audit-key /etc/rewrap/audit-key
```

The schema is created on first start. `--audit-key` is required with
PostgreSQL: the key that seals the audit log's head must live outside the
database (give every server the same file, from your secret store). Job
claims and audit appends are safe across servers (a job is claimed once;
audit entries form one chain). The same tests run on both databases in CI.
[High availability and backups](high-availability.md) covers running
several servers, backing up and restoring; [Scale and
performance](scale.md) has the load test and sizing.

## Install an agent as a service

Register the agent on the server's **Agents** page and copy its token. Then,
on the host that holds the data:

=== "Debian, Ubuntu"

    ```bash
    sudo apt install ./rewrap_<version>_amd64.deb          # from the release page
    sudo rewrap-agent enroll --server https://rewrap.example.com --source /srv/data
    sudo systemctl enable --now rewrap-agent
    ```

=== "RHEL, Rocky, Fedora"

    ```bash
    sudo dnf install ./rewrap-<version>-1.x86_64.rpm      # from the release page
    sudo rewrap-agent enroll --server https://rewrap.example.com --source /srv/data
    sudo systemctl enable --now rewrap-agent
    ```

=== "macOS"

    ```bash
    brew install miteshpant/tap/rewrap
    rewrap-agent enroll --config "$(brew --prefix)/etc/rewrap/agent.json" \
      --server https://rewrap.example.com --source ~/Documents
    brew services start rewrap
    ```

=== "Windows"

    Run the `.msi` from the release page, then in an administrator PowerShell:

    ```powershell
    & 'C:\Program Files\Rewrap\rewrap-agent.exe' enroll --server https://rewrap.example.com --source D:\Data
    Set-Service RewrapAgent -StartupType Automatic; Start-Service RewrapAgent
    ```

`enroll` asks for the token (or reads `REWRAP_AGENT_TOKEN`), so it never
appears in your shell history. It writes the server and sources into the
agent's config and the token into a separate file. On Linux both are readable
only by root and the `rewrap` group. Add `--allow-migrate` to let the server
ask this agent to rewrite data. Run `enroll` again to change the server or
sources.

On Linux the package creates a `rewrap` system user, and the service runs as
that user with systemd hardening. The rest of the system is read-only to it,
and it gets no extra privileges. Give the user read access to each source, for
example with `setfacl -R -m u:rewrap:rX /srv/data`, and write access too if
migrations are allowed. The service doesn't start until the agent is enrolled.
Upgrades keep your config and restart the agent. Logs:
`journalctl -u rewrap-agent`.

On Windows the `RewrapAgent` service runs as LocalSystem, so it can read the
folders you list. The installer sets it to start manually until the agent is
enrolled. `enroll` writes `C:\ProgramData\Rewrap\agent.json` and the token
file, readable only by SYSTEM and Administrators. Logs go to
`C:\ProgramData\Rewrap\agent.log`. Uninstalling stops and removes the
service.

## Register and run an agent by hand

Register the agent on the **Agents** page (or `POST /api/v1/agents`), copy the
token, and write `agent.json` on the host that holds the data:

```json
{
  "server": "https://rewrap.example.com",
  "sources": ["/data/backups", "s3://legacy-archive/prod"],
  "allow_migrate": false,
  "keyring": "/etc/rewrap/keyring.json",
  "kms_config": "/etc/rewrap/kms.json",
  "pgp_key": "/etc/rewrap/archive-key.asc",
  "secrecy_years": 10,
  "poll_interval": "15s"
}
```

```bash
REWRAP_AGENT_TOKEN=rwa_... rewrap-agent --config agent.json
```

Sources can also come from source lists installed on the host
(`"source_lists": ["east.json"]`, paths relative to `agent.json`), for
example the per-agent lists `rewrap-finder assign` writes
([docs/binaries.md](binaries.md#who-scans-what)). Their path, repo, S3,
PostgreSQL, MySQL, TLS and SSH sources are added to `sources` when the
agent starts; a database password named by a credential reference
(`env:NAME` or `file:/path`) is read on the host. A list with another type
is refused.

The agent refuses a plain `http://` server URL (its token would travel in
cleartext) except on loopback addresses; set `"insecure_http": true` only for
testing.

### The agent is the security boundary

- It only touches locations listed in its own `sources` (and the source
  lists installed with it), even if the server asks for something else. Paths are compared after resolving symlinks (a
  link inside a source cannot reach outside it), and database sources must
  match exactly (query parameters cannot redirect the connection).
- Credentials in database sources are never sent to the server or logged:
  the agent reports `postgres://scanner@db/app`, not the password.
- It only migrates when `allow_migrate` is `true` in its local config.
- It refuses migrations to policies that are not post-quantum (deprecated,
  classical such as `legacy-x25519`, or a KMS type that wraps keys with RSA
  such as `kms:azure-rsa`) unless `allow_classical_targets` is `true` in its
  local config, so a compromised server cannot push a downgrade. Built-in
  policy names cannot be redefined.
- Keys never leave the agent host. Policies come from the server, so a policy
  change in the UI applies to the next migration everywhere.
- With `"path_check": true` in its local config, an agent scanning a
  `tls://` source also runs the post-quantum path test (`rewrap pqcheck`)
  from its own network. The verdict goes on the finding (`path_check`,
  `path_check_from`); a broken path makes it at least high and writes a
  `traffic.path_broken` audit entry. Off by default, and only for the
  `tls://` sources listed in the agent's config. Put an agent in a network
  the Traffic page flags to confirm what the logs suggest.

## Jobs

| Kind | What the agent does |
| --- | --- |
| `scan` | Scans the location and uploads findings |
| `plan` | Dry-run migration to a policy; reports what would change |
| `migrate` | Verified migration to a policy, then a rescan so the inventory updates |

A claimed job is leased to its agent, which renews the lease with
heartbeats while it works (so a long migration also keeps the agent shown
as online). If the agent stops (crash, restart, lost network), the lease
expires after 5 minutes and the job is queued again; after 3 lost leases it
fails with a clear reason. Migrations keep a journal on the agent host
(`state_dir`), so a re-run skips what was already migrated and unchanged.

Queued and running jobs can be cancelled: a running job stops at the
agent's next heartbeat and ends as `cancelled`. Completions are retried, so
stopping an agent does not leave its job hanging.

Very large scans upload at most 100,000 findings (highest risk first) with
the full counts; the server marks such evidence `partial`.

## Roles

| Role | Can |
| --- | --- |
| viewer | See overview, inventory, scans, jobs, agents, policies |
| operator | Also queue and cancel jobs |
| admin | Also register agents, edit policies, read the audit log |

The admin token has the admin role. Single sign-on (OIDC) with role mapping
is one of the [team features](team-features.md).

## Audit log

Every change (agents, jobs, policies, sign-ins) is appended to a hash-chained
log: each entry's hash covers the previous one and every field is
length-prefixed. The newest entry is sealed with a key kept outside the
database (`<db>.audit-key`, mode 0600), so editing, deleting or truncating
entries is detected by `GET /api/v1/audit/verify`. Someone holding both the
database and the key can still rewrite history: forward the log to a SIEM
(see [Team features](team-features.md)) to keep an independent copy.
`GET /api/v1/audit` lists entries newest first, at most 1,000 at a time;
`?limit=N` sets a smaller page and `?before=SEQ` returns the entries older
than entry SEQ, which is how the web UI's Audit log pages back 100 at a
time.
Deleting the whole log together with its sealed head cannot be told from a
database that never logged anything; when the server starts and finds the
log and its head missing in a database that already holds data, it logs a
warning, seals the log again with a first entry `audit.resealed`, and
`GET /api/v1/audit/verify` returns `"resealed": true` with `resealed_at`
and a `note`: entries before that time may have been erased. The same
happens when the head is missing but the log still holds entries written
while it was sealed (the newest entries and the head were deleted while the
server was stopped). Entries name the actor by display
name and immutable ID (`alice <usr_…>`). If audit writes fail, `/healthz`
reports `503 degraded`. Repeated reads of reports and exports are recorded
once per minute per person.

The bootstrap admin token can be removed once SSO administrators exist:
start the server with `REWRAP_DISABLE_ADMIN_TOKEN=1`.

## API

All endpoints take `Authorization: Bearer <token>`.

| Method and path | Role |
| --- | --- |
| `GET /api/v1/overview`, `/inventory?risk=&q=&quantum_vulnerable=&limit=` (highest risk first; at most 5,000, the default), `/scans`, `/scans/{id}`, `/scans/{id}/report?format=html\|json\|sarif\|csv`, `/jobs`, `/agents`, `/policies` | viewer |
| `POST /api/v1/jobs`, `POST /api/v1/jobs/{id}/cancel`, `POST /api/v1/scans/import` (scans made outside an agent, such as `rewrap libs` in CI) | operator |
| `POST /api/v1/agents`, `DELETE /api/v1/agents/{id}`, `PUT /api/v1/policies`, `GET /api/v1/audit`, `GET /api/v1/audit/verify` | admin |
| `POST /api/v1/agent/heartbeat`, `POST /api/v1/agent/jobs/claim`, `POST /api/v1/agent/jobs/{id}/complete`, `GET /api/v1/agent/policies` | agent token |

**An import cannot make an agent's finding look fixed.** An imported
finding that rates a file as less at risk than an agent's newest scan of
that file is left out, and the import says so under `skipped`. An import
can still add findings and raise a file's risk; only the agent's own
rescan shows its finding fixed.

Two consequences, kept on purpose. The comparison is with the highest risk
any agent's newest scan of any source gives the file: a scan of `/srv`
that still lists it holds the file at risk even after a scan of `/srv/a`
no longer does, until `/srv` is rescanned. And an import cannot add a
second, lower-risk finding to a file an agent reports (say SHA-1 at medium
in a file an agent rates high for RSA): run that check in the agent's own
scan. Letting lower copies through would let an import mark the file as
nearly fixed. An import can still report files no agent reports, so the
progress figure counts what operators send as well as what agents see.
