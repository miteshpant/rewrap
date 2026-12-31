# Passive discovery from network logs

Active scanning (`rewrap scan tls://host`) only finds the servers you already
know about, and it shows what the server offers, not what clients actually
use. `rewrap traffic` reads the logs your network sensors and firewalls
already keep, and reports every TLS and SSH endpoint seen in real traffic
and what each connection negotiated. Nothing is contacted.

```bash
rewrap traffic /opt/zeek/logs/2026-12-01/            # a folder of Zeek logs
rewrap traffic ssl.log ssh.log x509.log -o traffic.html
rewrap traffic decryption.csv --format json > traffic.json
rewrap traffic /var/log/nginx/access.json            # a proxy access log
```

The question it answers for each endpoint: **how much of its traffic is
already protected by a post-quantum key exchange, and which clients are not?**

**Try it in a minute**, with no logs of your own: `rewrap demo` writes three
days of sample Zeek logs next to its other demo files.

```bash
rewrap demo
rewrap traffic --coverage rewrap-demo/logs
```

56.7% of 321 connections used a post-quantum key exchange, a legacy service
never did, and a branch network (`10.20.4.0/24`) is listed as a path that
may drop the larger handshake. To see that path break for real, the test
corpus's `corpus serve` runs a middlebox that drops large ClientHellos
([testing every command](testing-every-command.md), steps 2.4 and 2.6).

## What it reads

| Log | Format | Where it comes from |
| --- | --- | --- |
| Zeek `ssl.log` | Zeek TSV or JSON lines, plain or `.gz` | Any Zeek sensor (also Corelight and Security Onion) |
| Zeek `ssh.log` | the same | the same |
| Zeek `x509.log` (optional) | the same | Adds the server certificate's key type and size, joined on `cert_chain_fps` |
| Firewall TLS / decryption log | CSV with a header row | For example PAN-OS **Monitor → Logs → Decryption**, exported to CSV, or the same fields from your SIEM |
| Proxy or load balancer access log | JSON lines or `key=value` lines, plain or `.gz` | nginx with the log format below, or any proxy that can log the negotiated key exchange group |

In a folder, files named `ssl*`, `ssh*` or `x509*` (`.log`, `.json`, `.gz`),
files whose name contains `access` (`.log`, `.json`), `*.jsonl` and `*.csv`
are read; others are ignored. Zeek's rotated archives can be
read directly.

CSV columns are matched by name, so exports from other firewalls or a SIEM
work if they have similar columns. Rewrap needs a destination address or
server name column, and at least one of TLS version, key exchange or
elliptic curve. It understands, for example, `Destination address` or
`dst`, `Destination Port` or `dport`, `Server Name Indication` or `sni`,
`TLS Version` or `tls_version`, `Elliptic Curve` or `ec_curve`, a key
exchange column (`TLS Key Exchange`, `tls_keyxchg`), an encryption column,
and `Error`.

## Proxy access logs

Most proxies do not write the key exchange group to their access log by
default, so add it. nginx can log it today with `$ssl_curve`; a JSON log
format with the fields Rewrap reads by name:

```nginx
log_format rewrap escape=json '{"time_iso8601":"$time_iso8601",'
  '"remote_addr":"$remote_addr","server_addr":"$server_addr",'
  '"server_port":"$server_port","ssl_server_name":"$ssl_server_name",'
  '"ssl_protocol":"$ssl_protocol","ssl_curve":"$ssl_curve",'
  '"ssl_cipher":"$ssl_cipher","ssl_session_reused":"$ssl_session_reused"}';
access_log /var/log/nginx/access.json rewrap;
```

```bash
rewrap traffic /var/log/nginx/access.json
```

An access log line is a request on an established connection, so access
logs show what clients negotiated but not handshakes that failed; Zeek and
firewall logs show both. A resumed session (`ssl_session_reused` is `r`)
reuses an earlier key exchange and is not counted again.

**Other proxies, or other field names.** Fields are matched by name, as CSV
columns are, so many JSON and `key=value` logs work as they are. When a log
calls a field something Rewrap does not know, name it in a field file:

```json
{"group": "tls_grp", "sni": ["vhost", "host"], "client": "peer", "version": "proto"}
```

```bash
rewrap traffic --fields fields.json /var/log/edge/access.log
```

The fields are `server`, `port`, `client`, `sni`, `version`, `group`, `kex`,
`cipher`, `enc`, `error`, `time` and `resumed`. Names in the file are tried
before the built-in ones, and also apply to CSV columns. A line needs a
server name or address, and a TLS version, cipher or group. Without a port,
443 is assumed.

### Requests and connections

An access log has a line per request, and a keep-alive connection carries
many requests over one handshake. When the log has the connection number
(nginx `$connection` or `$connection_requests`, a proxy's connection ID),
each connection is counted once. Without it each request counts as a
handshake: the report, the JSON (`per_request`) and the Traffic page say
how many were counted that way. Add the field to your log format to count
connections.

## How much traffic is post-quantum

![rewrap traffic --coverage output](assets/cli-traffic-coverage.png)

`--coverage` answers the question across all services at once: the share of
connections that used a post-quantum key exchange, the services with the
lowest share, the client networks that never used one, and the share per
day.

```bash
rewrap traffic --coverage /var/log/nginx/access.json
rewrap traffic --coverage --format json -o week1.json logs/week1/
rewrap traffic --coverage --since week1.json logs/week2/   # change in points
rewrap traffic --coverage -o coverage.csv logs/              # one row per service, network and day
```

```text
Post-quantum key exchange: 75% of connections (12 of 16 with a known key exchange)
Change since the previous report: +15 points (60% then)
2026-12-29 to 2026-12-30 · 16 connections · 0 resumed · 0 with an unknown key exchange · 0 failed handshakes

Services, lowest post-quantum share first:
SHARE  POST-QUANTUM  CLASSICAL  UNKNOWN  FAILED  SERVICE
60%    6             4          0        0       tls://api.example.com:443
100%   6             0          0        0       tls://shop.example.com:443

Client networks that never used a post-quantum key exchange (clients to update):
NETWORK      CLASSICAL  FAILED
10.9.9.0/24  4          0
```

**Paths that may drop the larger handshake.** A post-quantum ClientHello
is about 1.2 kB bigger, and some firewalls, proxies and ISPs drop it. Logs
cannot show which handshake a middlebox dropped, so Rewrap compares
networks: a client network is listed when its handshakes to a service fail,
none of its connections to that service is post-quantum, other networks do
reach the same service post-quantum (so the server supports it), and it
fails more often than they do. Confidence is **high** when classical
handshakes from that network succeed (only the larger one fails) and
**medium** when every handshake from it fails. Each path is a lead, not a
verdict: confirm it with the `rewrap pqcheck` command listed, run from a
machine in that network ([Safe rollout](rollout.md)). The endpoint's
finding carries the same paths in a `suspect_paths` label, and the JSON
report lists them under `suspect_paths` with the logs' error texts. A
service that fails for every network, or that no network reaches
post-quantum, is not blamed on one path.

**A gate for CI.** `--min-share 80` exits with code 3 when under 80% of
connections used a post-quantum key exchange, or when no connection says
which key exchange it used (missing evidence is not a pass), after
writing the report. It works with or without `--coverage`:

```bash
rewrap traffic --coverage --min-share 80 /var/log/zeek/
```

The share counts only connections whose key exchange is known: resumed
sessions, connections the log does not describe and failed handshakes are
shown beside it, not hidden in it. When no connection says which key
exchange it used, the report says the share is not known rather than 0%.
Text lists the 10 lowest services and networks (`--top 0` lists all); JSON
and CSV always have everything. `--since` takes an earlier report written
with `--format json`, with or without `--coverage`.

## In the web UI

The **Traffic** page of the control plane shows the same coverage across
every log source: the newest scan of each agent's `logs` source, and any
report from `rewrap traffic --format json` imported on the server. It shows
the post-quantum share, its trend by day, the paths that may drop the
larger handshake with the `pqcheck` command for each, services lowest share
first, and client networks that never used a post-quantum key exchange.
`GET /api/v1/traffic` returns the same as JSON.

With a migration plan, the page also lists the share **by application**:
each service is matched to the application that claims it, as findings
are (a `tls://portal.example.com` pattern, for example), lowest share
first, with its owner and the paths to check
(`GET /api/v1/ee/traffic/applications`). The plan's board report gets a
**Real traffic** section with the overall share, the paths that may drop
the handshake, and the same table. So does `rewrap board` when it is given
a saved traffic scan (`rewrap traffic logs/ --format json -o traffic.json`,
then `rewrap board --config plan.json scan.json traffic.json`): several
traffic scans are merged by the same rules as on the server. A person limited to some
applications sees only their services; client networks and days span
services, so they are left out for them.

**One report cannot raise another's figures.** A host that several log
sources report is counted once, from the most cautious source (the lowest
post-quantum share across that host's services): the same logs read twice
are not counted twice, and a second upload claiming more post-quantum
connections for a host, on any port, changes nothing. Services must be
written as the reader writes them (`tls://host:port`, lower case), so a
host cannot come back under another spelling. Client networks and days are
added up only from the sources whose figures are used for some host.

What this cannot stop: an upload can report a host no other source
reports, and it can lower a host's figures (being the most cautious).
Both show in the per-source list, and lowering a share keeps tickets open
rather than closing them. A share that is not known counts as the most
cautious, so a report whose logs do not record the key exchange hides
another source's measured share for that host; preferring a known share
instead would let a forged report raise a host whose real logs do not
record it. The per-source list shows which source each figure came from.

The server reads stored traffic coverage once per change to the
inventory. On a large inventory, where that read takes more than a couple
of seconds, the page may show the previous figures for those seconds
while the new ones are computed. The page lists each source's own figures, so a source
that claims an odd share stands out. The same report sent from two
sources (the same logs read by an agent and also imported) counts once,
and a source whose logs end more than 30 days before the newest source's
has stopped reporting and no longer counts; both are still listed, marked
as not counted. A report is stored without its
coverage, and says why, unless it is consistent with itself: counts that
are not negative or huge and add up, services and client networks that
add up to the total, dates in order, no repeated rows, and suspect paths
that name a client network and a service of the same report.

![Traffic page](assets/traffic.png)

**Events for your SIEM.** When a newer scan of a log source shows a change,
the server writes an audit entry, which the SIEM forwarding sends on
([Splunk and Microsoft Sentinel](integrations.md#siem-splunk-and-microsoft-sentinel)):

| Audit action | When |
| --- | --- |
| `traffic.share_dropped` | the post-quantum share fell by 5 points or more since the previous scan of the same source |
| `traffic.failures_rose` | failed handshakes rose by 2 points or more of all attempts, and in number |
| `traffic.suspect_path` | a network path newly looks like it drops the larger handshake (one entry per path, at most 20 a scan) |
| `traffic.path_broken` | an agent with `path_check` on newly found the path from its network to one of its own `tls://` sources broken ([Control plane](control-plane.md#the-agent-is-the-security-boundary)): once per change, attributed to the agent; labels in imported scans are not trusted |

**Targets.** In the plan, `"traffic_min_share": 80` sets the post-quantum
share every application should reach, and an application's own
`"min_pq_share"` overrides it. The By application table and the board
report show each target as met or not; an application whose share is
below it, or not known, gets a ticket even when it has no findings, and
the ticket closes once its traffic reaches the target.

**Tickets.** With Jira or ServiceNow connected on the Plan page, each
application's ticket also says what real traffic shows: its post-quantum
share and any paths to check. Traffic numbers do not count as a change to
the ticket on their own: the line is refreshed when the ticket is next
updated for its findings.

## What it reports

One finding per server endpoint: the name the client asked for (SNI), or
the server address when there is none, and the port. Locations are
`tls://host:port` and `ssh://host:port`, the same as active scans, so CMDB
owners and plans match them the same way.

| Label | Meaning |
| --- | --- |
| `pq_key_exchange` | `yes`: every connection used a post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384, sntrup761x25519); `partial`: some did; `no`: none did; `unknown`: the log did not say (rated at least low: missing evidence is not a clean result) |
| `pq_connections` | for example `12 of 40` |
| `classical_clients` | up to five client addresses that connected without it: the clients to update |
| `key_exchange`, `versions`, `ciphers` | what was negotiated, with counts |
| `observed_connections`, `observed_clients`, `first_seen`, `last_seen` | how much traffic this is based on |
| `failed_handshakes` | handshakes that did not complete, with the firewall's error |
| `unknown_groups` | key exchange groups Rewrap does not recognise, with counts. These connections are not counted as post-quantum or classical, and the endpoint is rated at least medium until you check them |

**Coverage.** The JSON report (`--format json`) also has a
`traffic_coverage` section: how many connections used a post-quantum key
exchange, overall, per service, per client network and per day. Each
count splits connections into `post_quantum`, `classical`, `unknown` (the
log did not say, or named a group Rewrap does not know), `resumed` (a
resumed session reuses an earlier key exchange) and `failed_handshakes`.
Clients are grouped by network (IPv4 /24, IPv6 /64), so no single
address is kept; a group with classical connections and no post-quantum
one is marked `never_post_quantum`. Services and client groups are listed
lowest share first.

Groups can be written by name (`X25519MLKEM768`, `x25519_mlkem768`), by
IANA code point (`0x11EC`, `4588`, `unknown-4588`) or both
(`X25519MLKEM768 (0x11EC)`).

Old protocol versions (TLS 1.0, 1.1), RSA key transport, weak ciphers and
weak SSH algorithms are reported as they are by active scans. An endpoint
that supports a post-quantum key exchange but has some classical
connections gets advice about its clients, not its configuration.

## Firewall logs: two things to know

- **Log successful handshakes.** Firewalls often log only failed TLS
  handshakes by default. On PAN-OS, enable logging of successful handshakes
  in the decryption rule's log settings, otherwise there is little to see.
- **Decrypted traffic shows the firewall's choice.** When a firewall
  decrypts a session, it negotiates with the server itself, so the log shows
  what the firewall negotiated, not what the client offered. On PAN-OS 11.1
  and later, sessions that are not decrypted (a no-decrypt rule) log the
  post-quantum group the client and server negotiated; read those for the
  real picture. A "Client only supports Post-Quantum algorithms" error is
  reported as a failed handshake.

Older Zeek versions write `unknown-4588` for X25519MLKEM768 (and
`unknown-4587`, `unknown-4589` for the other hybrids); Rewrap recognizes
these.

## On a schedule, from an agent

An agent on the sensor host can read its logs on a schedule. Add a source
`traffic:///opt/zeek/logs/current` (in the setup wizard: **Network logs**).
The logs are read in place, only that folder can be read (symbolic links
out of it are refused), and only scans are allowed.

## How it is tested

Fixture logs in `pkg/netscan/testdata/traffic` (Zeek TSV and JSON,
`x509.log`, a PAN-OS style decryption CSV and a SIEM-style CSV) must produce
exactly the expected findings: endpoints, post-quantum share, groups,
versions and certificates, and nothing else.
