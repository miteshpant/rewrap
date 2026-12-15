# High availability and backups

One `rewrap-server` with SQLite suits a team trying Rewrap or a few
hundred thousand objects. For anything people depend on, run several
servers on PostgreSQL behind a load balancer, and back the database up.
This page covers both. [Scale and performance](scale.md) has the load test
behind the sizing advice.

```mermaid
flowchart LR
  A1[Agents] --> LB[Load balancer<br/>health check: /healthz]
  U[People, CI] --> LB
  LB --> S1[rewrap-server]
  LB --> S2[rewrap-server]
  S1 --> P[(PostgreSQL primary)]
  S2 --> P
  P -. replication .-> R[(Standby)]
  K[Audit key<br/>secret store] -.-> S1
  K -.-> S2
```

## What you need

- **PostgreSQL 12 or later**, ideally with automatic failover: a managed
  service (Amazon RDS or Aurora Multi-AZ, Google Cloud SQL with high
  availability, Azure Database for PostgreSQL with zone-redundant high
  availability) or a self-run cluster such as Patroni. Point `--db` at the
  endpoint that always names the primary. Rewrap reads and writes the
  primary only; standbys are for failover and backups.
- **Two or more `rewrap-server` processes**, on different hosts or zones,
  all the same version, with the same:
    - `--audit-key` file. It seals the audit log and encrypts the secrets
      stored in the database, so every server needs the same key. Create it
      once with `openssl rand -hex 32`, keep it in your secret store, and
      mount it on each server. A server whose key file is missing refuses
      to start rather than create a new one that could not verify the log.
    - `REWRAP_ADMIN_TOKEN` (or none, with single sign-on) and
      `REWRAP_EE_CONFIG`.
- **A load balancer** in front of them, with:
    - a health check on `GET /healthz` (200 when the server and its
      database are fine; 503 otherwise);
    - an idle timeout of at least 5 minutes and a request body limit of at
      least 128 MB, for large scan uploads;
    - TLS, unless the servers serve it themselves (`--tls-cert`).

  No sticky sessions are needed: browser sessions, jobs and everything else
  live in the database.

```bash
# On each server host
export PGPASSWORD=...                    # or ~/.pgpass
export REWRAP_ADMIN_TOKEN=...            # the same on every server
rewrap-server --addr :8080 \
  --db 'postgres://rewrap@db.internal:5432/rewrap?sslmode=verify-full' \
  --audit-key /etc/rewrap/audit-key
```

On Kubernetes, the Helm chart does this with `server.replicas`,
`server.database.url` and `server.auditKey` (see
[Integrations](integrations.md#kubernetes-helm)).

## What the servers share, and what happens when one stops

- **Jobs** are claimed once, whichever server an agent reaches. A job whose
  agent stops reporting returns to the queue after 5 minutes.
- **The audit log** is one hash chain, whichever server writes each entry.
- **Work that must happen once**, such as ticket sync and audit
  forwarding, takes a lock in PostgreSQL, so only one server does it at a
  time. If that server dies, its lock is released with its connection.
- **Agents** keep a scan's result until the server confirms it. When a
  server stops mid-upload, the agent retries and the load balancer sends it
  to another server. When servers are busy storing other uploads, they ask
  the agent to wait its turn, and it does.
- **Each server caches** the migration plan and compliance reports for its
  own requests, so the first request to a newly started server may take
  longer (see [Scale and performance](scale.md)).

CI checks this on every change (`scripts/test-ha.sh`): two servers share
PostgreSQL behind a load balancer, with a real agent connected. Each server
is stopped in turn while scans run. Scans keep completing, every job runs
exactly once, and the audit log both servers wrote verifies.

### Upgrades

Upgrade one server at a time (a rolling upgrade): take it out of the load
balancer, replace the binary or image, start it, and put it back before
the next. The first new server to start updates the database schema, which
only ever adds tables, columns and indexes, so servers of the previous
release keep working beside it.

This is tested in CI on every change for the latest release and the
current build (`scripts/test-rolling-upgrade.sh`): both run on one
PostgreSQL database and take writes in turn, agents enrolled on one poll
the other, jobs made on one are handed out by the other, both serve the
same data and the audit log both write to stays valid. Rolling upgrades are
supported from the previous release only; to skip releases, stop every
server, upgrade them, then start them.

## Backups

`rewrap-server backup` writes a consistent copy of the database while the
servers keep running. It reads one snapshot, so a backup never mixes data
from before and after a write. On SQLite it does not block the server.

```bash
rewrap-server backup --db "$REWRAP_DB" --audit-key /etc/rewrap/audit.key -o rewrap-$(date +%F).rwb
```

The file is compressed, readable only by its owner, and ends with a
checksum and an HMAC under the audit key: a backup changed after it was
made, or made with another key, is refused at restore, as is one whose
audit log does not verify. Each restore is recorded in the audit log. It holds everything in the database (inventory, scan history,
jobs, agents, policies, applications, users and the audit log) except the
findings index, which a restore rebuilds.

**It does not hold the audit key.** Without that key a restored audit log
cannot be verified, and secrets stored in the database (tracker tokens
entered in the browser) cannot be read. Back the key up separately, in your
secret store, once: it does not change.

Run backups on a schedule and keep several: a nightly backup with 30 days
of history is a reasonable start. For example, with systemd:

```ini
# /etc/systemd/system/rewrap-backup.service
[Service]
Type=oneshot
User=rewrap
EnvironmentFile=/etc/rewrap/backup.env
ExecStart=/bin/sh -c 'rewrap-server backup --db "$REWRAP_DB" --audit-key /etc/rewrap/audit.key -o /var/backups/rewrap/rewrap-$(date +%%F).rwb && find /var/backups/rewrap -name "*.rwb" -mtime +30 -delete'

# /etc/systemd/system/rewrap-backup.timer
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
```

On Kubernetes, run the same command as a CronJob with the database URL and
a volume or object storage upload for the file. With managed PostgreSQL,
keep its own point-in-time recovery on as well: `rewrap-server backup` gives
you a portable copy you can restore anywhere, including into SQLite for an
investigation, and point-in-time recovery covers the minutes between
backups.

## Restore

Restore into a new database: a new SQLite file, or an empty PostgreSQL
database. Use the audit key of the server that was backed up, and the same
`REWRAP_EE_CONFIG`.

```bash
rewrap-server restore --db 'postgres://rewrap@db.internal:5432/rewrap_restored' \
  --audit-key /etc/rewrap/audit-key -i rewrap-2026-12-14.rwb
```

The restore runs in one transaction. If the file is damaged, cut short or
tampered with, it fails and the database is left empty. When it succeeds,
it checks the audit log with the key you gave and tells you if the key is
wrong. Then start `rewrap-server` on the restored database. A backup of
SQLite restores into PostgreSQL and the other way round, which is also how
to move from a single SQLite server to PostgreSQL.

`--force` restores over a database that already holds data, replacing it.

### Practise it

A backup is only as good as its last restore. CI runs a restore drill on
every change and before every release (`scripts/test-backup-restore.sh`):

1. A running server is backed up, including while scans keep arriving.
2. The backup is restored into a new SQLite database and into PostgreSQL,
   and from PostgreSQL back into SQLite.
3. A server started on each restored copy must serve the same inventory,
   agents, jobs, scans, settings, applications and audit log, and the
   audit log must verify.
4. A tampered backup and a wrong audit key must be refused with a reason.

Run the same drill against your own backups after each upgrade, and at
least once a quarter: restore last night's backup into a scratch database,
start a server on it, and check that the overview matches.
