# Scale and performance

One `rewrap-server` on PostgreSQL held **10 million objects from 1,000
agents** with no errors and **149 MB of memory**. Agents' calls stayed
fast while every source was scanned twice, and the pages people use most
answered in well under a second. All of this ran on a single 4-CPU machine,
together with the database and the load generator.

Measured on December 14, 2026, at the commit that added this page. The raw
results are in [`docs/scale/`](https://github.com/miteshpant/rewrap/tree/main/docs/scale),
and CI runs a smaller version of the same test on every change.

## What was tested

[`scripts/loadtest`](https://github.com/miteshpant/rewrap/tree/main/scripts/loadtest)
drives a running server the way a large estate would:

- **1,000 agents** register and poll every 15 seconds, as `rewrap-agent`
  does by default: a heartbeat, then a request for work.
- **10,000,000 objects**, 10,000 per agent. A scan job is queued on every
  agent; each takes a while to run (spread evenly over 5 minutes) and then
  uploads its result. Every object is a finding, which is the worst case:
  real scans find cryptography in a small share of files.
- **Two full rounds**: the second scan of every source replaces the first,
  as a weekly rescan would.
- **10 people using the web UI at once** for 5 minutes, each opening a page
  every second: the overview, the inventory (first page, critical only, a
  search), scans, jobs, agents, the audit log, trends, the migration plan
  and a compliance report.
- The server's memory is sampled throughout, and the inventory is checked
  at the end: it must hold every uploaded object exactly once.

| Setup | |
| --- | --- |
| Machine | 4 vCPUs (Intel Xeon, 2.1 GHz), 16 GB RAM, one machine for everything |
| Database | PostgreSQL 16, `shared_buffers = 2GB`, `max_wal_size = 8GB`, otherwise defaults |
| Server | one `rewrap-server`, default settings, `--keep-scans 100` |
| Findings | 8 formats in equal shares: certificates, private keys, OpenPGP, RWP, JWE, SSH keys, age, ZIP; 75% quantum-vulnerable |

## Results

| | |
| --- | --- |
| Inventory at the end | 1,000 sources, 10,000,000 objects: matches what was uploaded |
| Errors | 0 |
| Server peak memory | 149 MB |
| A full round (scans finishing over 5 minutes) | stored in 316 s; the last upload was stored 1.4 s after its scan finished |
| Database size | 16 GB: about 1.6 KB per object, nearly all of it the searchable findings index |

Response times during the whole run, in milliseconds:

| Call | Count | Median | 95th percentile | 99th percentile |
| --- | --- | --- | --- | --- |
| Agent heartbeat | 63,814 | 10 | 76 | 378 |
| Agent asks for work | 43,864 | 4 | 34 | 70 |
| Agent uploads a 10,000-finding scan | 2,000 | 1,066 | 3,648 | 4,847 |
| Queue a scan job | 2,000 | 157 | 296 | 345 |
| Overview | 171 | 36 | 107 | 127 |
| Inventory, first page (5,000 findings) | 172 | 73 | 238 | 274 |
| Inventory, critical only | 173 | 70 | 150 | 227 |
| Inventory search | 174 | 787 | 1,913 | 2,826 |
| Scans | 175 | 5 | 18 | 52 |
| Jobs | 176 | 6 | 27 | 41 |
| Agents | 173 | 6 | 13 | 32 |
| Audit log | 171 | 5 | 17 | 26 |
| Migration plan | 170 | 76 | 216 | 338 |
| Compliance report | 170 | 12 | see below | |
| Trends | 172 | 7 | 41 | see below |

**Heavy views are computed once, then served from a cache.** The migration
plan, compliance reports and trends read every finding. Computing them over
10 million findings takes 25 to 70 seconds, during which the server's
memory stays bounded because scans are read a few at a time. The server then
keeps the result. When new scans arrive, it serves the cached view and
computes a fresh one in the background, so people do not wait again. In this
run the first person to open each view waited for that first computation:
that is the long tail of the compliance report (up to 66 s) and trends (up
to 41 s).

The server also computes these views in the background right after it
starts. Restarted on the same 10-million-object database, with 1,000 agents
polling and 10 people using the UI from the first second:

| After a restart | |
| --- | --- |
| Healthy and serving agents | 1.1 s |
| Migration plan fast (about 0.1 s) | 37 s after start |
| Compliance report fast (about 0.02 s) | 70 s after start |
| Trends fast (about 0.01 s) | 82 s after start |
| Agents during that time | 48 ms to ask for work, 55 ms per heartbeat (99th percentile), no errors |

**Uploads take their turn.** The server stores four uploads at a time, and
at most 256 MB of them at once (a larger upload is stored alone), so a
burst of large scans cannot take every database connection or all its
memory. Storing an upload takes several times its size in memory. An agent that waits more than 30 seconds is asked to retry, and
does. In a separate run where 1,000 agents finished 1,000,000 objects'
worth of scans within 30 seconds, uploads were stored at 22,000 objects a
second and agents asking for work still answered in 54 ms at the 99th
percentile.

**Search reads more.** A search matches text anywhere in a finding, so it
looks through far more rows than the other pages: 0.8 s typically at 10
million objects in this run. On PostgreSQL the server builds a trigram index
for it in the background (it needs the `pg_trgm` extension, which managed
PostgreSQL services offer).

Since then, search looks the index up with the most selective word of the
term (a word found in nearly every finding, like `host` or `file`, used to
cost index time in step with the inventory), returns stored findings
without decoding them, and the web UI asks for the 500 highest-risk
matches (the API's new `limit`). Measured on 3 million findings (300
agents, PostgreSQL 16, 5 people using the UI, agents polling):

| | Before | After |
| --- | --- | --- |
| Inventory search (`host-0042`), typical / 99th percentile | 198 / 297 ms | 67 / 89 ms |
| Inventory, first page, typical | 69 ms | 17 ms |
| A term matching one finding in eight (`rsa-2048`), one user | 2.4 s | 0.8 s |

The full 10-million-object run has not been repeated with these changes.
A term that matches a large share of the inventory still takes time in
step with the matches, since they are ranked by risk; narrow it with a
second word or the risk filter.

## Backup and restore at this size

| | |
| --- | --- |
| `rewrap-server backup` of the 10-million-object database, server running | 53 s, a 300 MB file |
| `rewrap-server restore` into a new PostgreSQL database, findings index rebuilt | 9 min 42 s; audit log verified |
| The restored server | the same 1,000 sources and 10,000,000 objects |

The generated findings repeat a few formats and compress well; a real
inventory's backup will be larger.

## Sizing

From this test, for one server on PostgreSQL:

- **Memory:** 256 MB for the server is plenty at 10 million objects. Give
  PostgreSQL most of the machine's memory.
- **CPU:** 2 to 4 cores. Heavy views use up to half of them while being
  computed.
- **Disk:** about 1.6 KB per object for the findings index, which holds each
  source's newest scan. Every scan kept per source adds its compressed
  result: here 414 MB for the 2,000 scans kept, though the generated
  findings compress far better than real ones will. Lower `--keep-scans`
  (default 100) if history matters less than disk; trends need at least one
  scan per source per day.
- **Agents:** about 1,000 polling every 15 seconds per 4-CPU machine running
  everything; at 5,000 that machine was saturated (see below).
- **More than this**, or for availability: several servers on the same
  PostgreSQL behind a load balancer
  ([High availability and backups](high-availability.md)).

SQLite has one writer, so it suits one server and smaller estates. Use
PostgreSQL beyond a few hundred thousand objects or a few dozen agents.

## 5,000 agents on the same machine (v0.8.0)

To find where one machine stops being enough, the same test ran with five
times the agents and the people: **5,000 agents** polling every 15 seconds
(about 670 requests a second before any scan), **10,000,000 objects**
(2,000 per agent) scanned twice, and **50 people** using the web UI. It
used the published v0.8.0 `rewrap-server` on the same kind of 4-vCPU
machine, again shared with PostgreSQL 16 (`max_wal_size = 2GB`, to fit the
disk) and the load generator, which now plays 5,000 agents itself.
Measured on December 19, 2026; the raw results are in
[`docs/scale/10m-5000-agents.json`](https://github.com/miteshpant/rewrap/tree/main/docs/scale/10m-5000-agents.json).

| | 1,000 agents (December 14) | 5,000 agents (December 19) |
| --- | --- | --- |
| Inventory at the end | 10,000,000 objects, matches | 10,000,000 objects from 5,000 sources, matches |
| Server peak memory | 149 MB | 434 MB |
| A full round (scans finishing over 5 minutes) | stored in 316 s | stored in 809 s, then 1,025 s |
| Agent asks for work, median / 99th percentile | 4 / 70 ms | 54 ms / 7.3 s |
| Agent heartbeat, median / 99th percentile | 10 / 378 ms | 62 ms / 7.4 s |
| Overview, median | 36 ms | 9.9 s |
| Inventory, first page, median | 73 ms | 1.5 s |
| Errors | 0 | 3 (below) |

Every object arrived and was counted once, and memory stayed small. But
this machine was saturated: its 4 CPUs ran the server, the database and
5,000 simulated agents at once, uploads queued for their turn (30,276
"come back later" answers, which agents handle by retrying), and every
response slowed to seconds. Response times above are for the whole run,
uploads included.

The 3 errors are one edge case: three uploads waited more than 5 minutes
for their turn, so their jobs' leases ran out and the server queued them
again before the late results arrived; it refused those results
(`409 job is queued`) and the jobs ran again. Nothing was lost or counted
twice. Extending a job's lease while its upload waits would avoid the
rerun.

**What this means for sizing:** one 4-CPU machine running everything
handles about 1,000 agents polling every 15 seconds comfortably. For 5,000,
give PostgreSQL its own machine, give the server more CPUs or run several
servers on the same PostgreSQL ([High availability and backups](high-availability.md)),
or poll less often (`poll_interval` in `agent.json`: at 60 seconds, 5,000
agents make the same number of requests as 1,250 at 15). This run did not
measure those setups.

## Ticket sync

Ticket sync to Jira or ServiceNow builds its tickets while the scans
stream: each ticket keeps the 25 findings it lists, its counts and a digest
of the rest, so memory grows with the number of tickets, not findings.
Measured with the load generator (`-tickets`, a fake Jira on the same
machine, one ticket per agent's host, PostgreSQL 16, 200 agents):

| Findings at risk | Tickets | Sync time | Server peak memory (whole run) |
| --- | --- | --- | --- |
| 200,000 | 200 | 0.6 s | 72 MB (v0.7.1: 473 MB, and 21 tickets for 200 hosts) |
| 1,000,000 | 200 | 1.9 s | 160 MB |

Most of the sync time is spent asking the tracker about each ticket, so a
real Jira or ServiceNow takes longer, in step with the number of tickets.
The CI load test (`scripts/test-load.sh`) includes a sync and fails if it
does.

## Not covered by this test

- The organization-wide CBOM is refused above 1,000,000 findings: it has
  one component per file. Export each source's CBOM instead.
- Real agents scanning real files: the load generator uploads generated
  scans. Scanning speed is measured separately
  ([How fast and how accurate](https://github.com/miteshpant/rewrap#how-fast-and-how-accurate)).

## Run it yourself

Start a server on PostgreSQL, then:

```bash
go run ./scripts/loadtest -server http://127.0.0.1:8080 -token "$REWRAP_ADMIN_TOKEN" \
  -server-pid "$(pgrep -f rewrap-server)" \
  -agents 1000 -objects 10000000 -rounds 2 -poll 15s -spread 5m -steady 5m -users 10 \
  -out results.json
```

It registers agents named `load-…` and fills the database: use a scratch
database. `scripts/test-load.sh` is the smaller run CI uses as a gate: 200
agents and 200,000 objects. It fails on any error, on a wrong inventory, if
the server uses more than 512 MB, or if agents wait more than a second.
