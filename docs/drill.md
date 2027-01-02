# Crypto-agility drill

Everyone is told to be "crypto-agile". The drill measures it. It asks one
question of the inventory Rewrap already has:

> If this algorithm were broken or banned tomorrow, what would have to
> change, who owns it, in what order, and how long would it take?

It is a tabletop exercise, like a disaster-recovery drill for
cryptography. It reads saved scans and the [planning file](planning.md)
and changes nothing, so it runs in `rewrap-scanner`, the read-only binary,
as well as in `rewrap` and the web UI.

![The Agility drill page: score, time to switch, the trend of saved runs, the critical path, systems and the work by owner](assets/drill-page.png)

## Your first drill, in 15 minutes

Everything below runs on your own computer with sample data, in a folder
you delete at the end. It needs the all-in-one `rewrap`
(`brew install miteshpant/tap/rewrap`). CI runs these commands exactly as
written (`scripts/test-drill-docs.sh`).

<!-- quickstart -->

**1. Sample data and a scan** (a minute):

```bash
mkdir -p ~/drill-demo && cd ~/drill-demo
rewrap demo .
rewrap scan data --format json -o scan.json
```

**2. Who owns what.** A small planning file: three applications, their
owners and deadlines.

```bash
cat > plan.json <<EOF
{"organization": "Example Corp",
 "systems": [
  {"id": "backups", "name": "Finance backups", "owner": "finance@example.com", "classification": "restricted", "hva": "yes",
   "patterns": ["$PWD/data/backups/", "$PWD/data/archive/", "$PWD/data/exports/"], "target_date": "2027-06-30"},
  {"id": "identity", "name": "Identity and tokens", "owner": "iam@example.com", "classification": "confidential",
   "patterns": ["$PWD/data/tokens/", "$PWD/data/keys/"]},
  {"id": "edge", "name": "Edge certificates", "owner": "netops@example.com", "patterns": ["$PWD/data/certs/"]}]}
EOF
```

**3. The drill:** what if a quantum computer broke RSA and elliptic curves?

```bash
rewrap drill --config plan.json scan.json
```

You should see the agility score, the time to switch, the critical path,
each application's work in order, and how to read it.

**4. The board report**, a page to share or print:

```bash
rewrap drill --config plan.json scan.json -o drill.html
```

Open `drill.html` in a browser ([a sample](drill-report.html)).

**5. Other scenarios:**

```bash
rewrap drill --list
rewrap drill --config plan.json --scenario federal-2030 scan.json
rewrap drill --config plan.json --scenario ca-compromise scan.json
```

The federal scenario covers only Finance backups, the application marked
high value.

**6. The drill for real, on copies:** the archives and backups are
migrated in a sandbox and verified; the originals are not touched.

```bash
rewrap rehearsal --staging data/ --keyring keys/keyring.json --pgp-key keys/pgp-private.asc scan.json
```

You should see `5 passed, 0 broke` and `Originals: unchanged`.

<!-- /quickstart -->

**7. Clean up:** `cd ~ && rm -rf ~/drill-demo`.

From here: point the same commands at your own scans and your planning file
([owners from your CMDB](planning.md)), or open **Agility drill** in the
web UI.

## Run one

```bash
rewrap-scanner scan /srv/data --format json -o scan.json
rewrap-scanner drill scan.json
```

With the planning file, the drill knows each finding's application, owner,
deadline and exception, and runs different owners' work in parallel:

```bash
rewrap drill --config plan.json --scenario quantum scan.json other-scan.json
```

| Flag | What it does |
| --- | --- |
| `--scenario ID` | A built-in scenario (`--list` shows them) or a scenario file. Default `quantum`. |
| `--param name=value` | A scenario's parameter, such as `--param issuer="Example Issuing CA"`. Repeatable. |
| `--config plan.json` | The planning file: systems, owners, target dates, exceptions, vendors. |
| `--settings drill.json` | Your organization's effort per path, overrides and score window ([below](#settings)). |
| `--format`, `-o` | `text` (default), `json`, `csv` (one row per work item), `html` (a page to share or print) or `cyclonedx` (a CBOM of the affected findings with their switch paths). |
| `--min-score N` | Exit with code 3 if the agility score is below N, to gate CI. |

In the web UI, open **Agility drill**, pick a scenario, and use **Board
report** for the printable page, **CSV** for the work items, and **Save this
run** to add the score to the trend.

## Scenarios

| ID | What if | Replace with |
| --- | --- | --- |
| `quantum` | A quantum computer breaks RSA and elliptic curves | Hybrid ML-KEM for key exchange and encryption; ML-DSA or SLH-DSA for signatures |
| `federal-2030` | US Executive Order 14412: post-quantum key establishment by Dec 31, 2030 and signatures by Dec 31, 2031, for high-value systems (`hva: "yes"` or `fips199: "high"`) | ML-KEM (FIPS 203); ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) |
| `nist-2027` | NIST's schedule of December 30, 2026: elliptic curves smaller than 384 bits (P-256, X25519, Ed25519) deprecated now and disallowed after Dec 31, 2027, except to verify old signatures and recompute keys for data already protected. Hybrids such as X25519MLKEM768 are not affected | Hybrid ML-KEM for key exchange; ML-DSA or SLH-DSA for signatures (P-384 only as a stopgap: deprecated after 2028) |
| `lattice` | Lattice cryptography (ML-KEM, ML-DSA) is weakened | Keep the classical half of hybrids; a non-lattice KEM and SLH-DSA |
| `ca-compromise` | A certificate authority is compromised (`--param issuer=...`, or every certificate) | Certificates under a new chain |
| `library-flaw` | A flaw in one library (`--param library=openssl`) | The fixed version |
| `legacy` | SHA-1, MD5, DES/3DES, RC4, RSA below 2048 bits, SSL and TLS before 1.2 are switched off | Current defaults |

### Your own scenario

A scenario is a JSON file. Rules match findings by algorithm name (without
case or punctuation, so `ML-KEM` matches `X25519MLKEM768`), algorithm kind,
quantum verdict, finding format, or text in the location, detail or labels:

```json
{
  "id": "drop-p256",
  "name": "P-256 is dropped",
  "summary": "Our regulator no longer accepts P-256 after 2028.",
  "replace": "P-384 now, ML-KEM and ML-DSA hybrids next",
  "retire": [{"algorithms": ["P-256", "prime256v1", "secp256r1"]}],
  "deadlines": {"asymmetric": "2028-01-01", "signature": "2028-01-01"}
}
```

`retire` rules take `algorithms`, `kinds` (`asymmetric`, `signature`,
`symmetric`, `hash`, `protocol`), `quantum_vulnerable`, `formats` and
`contains`. Declare `params` to use `{name}` in `contains`. The drill checks
the file before it runs and lists every problem.

## How it works

**1. What is affected.** Every finding the scenario's rules match, placed
in its system from the planning file. Findings under a documented exception
are still affected, and counted as such.

**2. The switch path.** Each affected finding gets the cheapest way to
change it:

| Path | Examples | Default days for one |
| --- | --- | --- |
| Config | TLS and SSH endpoints, load balancers, CDNs, API gateways, Istio policy, observed traffic | 0.5–2 |
| Library | OpenSSL, Go, Java, Bouncy Castle found in binaries and images | 3–10 |
| Reissue | Certificates, keys, keystores, signatures, cert-manager, cloud certificates and KMS keys, AD CS templates | 1–5 |
| Code | Source code and crypto misuse findings | 5–20 |
| Re-encrypt | OpenPGP, age, CMS, ZIP, 7z, OpenSSL enc, JWE, RWP | 1–5 |
| Vendor | A supplier's CBOM, or places matching a vendor in the planning file | from the vendor's status and date |
| Hardware | Set in the settings (HSMs, smart cards, appliances) | 60–180 |
| Unknown | Anything the scanners cannot place | no estimate |

Each doubling of the findings in one item adds the base time again: one
change usually covers many places. A vendor that has shipped support takes
the vendor days to apply; one that committed to a date takes until that
date; one with no plan or an unknown status has no estimate.

**3. The order.** Inside one system the work follows four stages: libraries;
certificate authorities (certificates that issued other affected
certificates); certificates, keys, settings and code; stored data, once the
new keys exist. Items in one stage run side by side. Waiting for a vendor or
new hardware runs on its own track and holds up only that item.

A team is a system's `team` in the planning file, or else its owner. One
team does its systems one after another, highest priority first, and all
unowned systems share one team. Different teams work in parallel. So
splitting a system into several with the same team never raises the
score: each part needs its own work, and the same people do it.

**4. The results.**

- **Agility score** (0 to 100): the share of affected findings, weighted by
  [priority](planning.md), whose slowest estimate ends within 30 days (the
  window is a setting). Work with no estimate never counts, and neither
  does work no system claims: nobody owns it yet. It measures how
  fast you could switch, not how exposed you are: the exposure score in
  `rewrap scan` says how much is at risk today. A high agility score with
  a low exposure score means a lot is at risk but it is quick to fix.
  The estimates are for people doing the work; the notes say how much of
  it `rewrap fix` can take on.
- **Time to switch:** the days by which half and 90% of the affected findings
  could switch, and the slowest system.
- **Critical path:** the slowest system's chain of work.
- **Late systems:** those whose slowest estimate ends after the scenario's
  deadline or their target date.
- **No estimate:** findings nobody can estimate yet, usually a supplier
  without a date. Each is a question to ask.

Read the score together with the number of affected findings. Fixing the
quick wins (stored data, settings) removes them from the drill, so what is
left is the slower work, and the score can dip while the affected count
falls. Both improving means the organization is getting more agile; the
affected count falling while the score dips means the easy work is done and
the hard work (suppliers, code, hardware) is next.

## With rewrap fix

The drill counts what [`rewrap fix`](migration-agent.md) takes on:

- configuration and dependency findings its rules fix;
- code findings its model can propose a change for;
- stored data and certificates it writes a runbook for.

The count appears in the notes, and per item as `fix` in the JSON.

```bash
rewrap drill --with-fix quantum scan.json
```

`--with-fix` shows the time with the rules doing their part. An item
whose every finding the rules fix (server settings, `go.mod`, Bouncy
Castle, Python `cryptography`, Node.js versions) is estimated at 0.5 to
2 days: the change is already made and checked, so what is left is
review, merge and deployment. Code is never assumed done: a model's
change is reviewed like any other. Comparing the two runs shows what the
rules save.

## Tickets and exports

**Tickets.** With Jira or ServiceNow connected on the Plan page, the drill
page's **Preview tickets** and **Open tickets** (administrators) open one
ticket per application with work: what it would have to change if the
scenario happened, in order, with the estimate and deadline. They are kept
apart from the migration plan's tickets (their keys start
`rewrap-drill:<scenario>:`), so a drill never changes those. Running it
again updates the tickets whose work changed and closes those with nothing
left. API: `POST /api/v1/ee/drill/tickets?scenario=ID[&apply=true]`.

**CBOM.** `rewrap drill --format cyclonedx` writes a CycloneDX 1.6 CBOM of
the affected findings, each file carrying `rewrap:drill:scenario`,
`rewrap:drill:switch_path`, `rewrap:drill:stage`, `rewrap:drill:system` and
`rewrap:drill:done_by_days` properties, for CBOMkit, Dependency-Track or a
platform that imports CBOMs. It is checked against the official schema in
CI. Plain scans' CBOMs are unchanged.

**SIEM.** Saved runs (`drill.run`, with the score, affected findings and
systems), settings changes and drill tickets are audit events, so they reach
Splunk or Microsoft Sentinel through the [audit forwarding](control-plane.md)
already configured.

## Settings

Replace the defaults with your organization's own numbers once you know
them, and move places to another path where the format does not show it:

```json
{
  "window_days": 30,
  "effort": {"library": [5, 15], "reissue": [0.5, 2]},
  "overrides": [
    {"pattern": "host:hsm*", "path": "hardware", "reason": "keys live in the Thales HSMs"},
    {"pattern": "/srv/legacy/", "path": "code", "reason": "the format is written by our own code"}
  ]
}
```

Patterns work as in the planning file: a location prefix, a glob,
`host:NAME` or `bucket:NAME`. In the web UI an administrator stores them
with `PUT /api/v1/ee/drill/settings`.

## API

| Route | Role | What it does |
| --- | --- | --- |
| `GET /api/v1/ee/drill/scenarios` | viewer | The built-in scenarios |
| `GET /api/v1/ee/drill?scenario=ID&param.NAME=value` | viewer | Run a drill on the latest scans: JSON, `&format=html` (board report) or `&format=csv` |
| `POST /api/v1/ee/drill/runs?scenario=ID` | operator | Run and save it for the trend (whole organization only) |
| `GET /api/v1/ee/drill/runs[?scenario=ID]` | viewer | Saved runs, oldest first |
| `GET`/`PUT /api/v1/ee/drill/settings` | viewer / admin | The organization's settings |
| `POST /api/v1/ee/drill/tickets?scenario=ID[&apply=true]` | operator (preview) / admin (apply) | One ticket per application with work, in the connected tracker |

People whose access is limited to some applications see a drill of those
applications only. Saved runs and setting changes are in the audit log.

## Rehearsal: the drill for real, in staging

The tabletop drill estimates. A rehearsal tries, on staging only, and
changes nothing in use:

```bash
rewrap-remediator rehearsal --staging /srv/staging/ --staging host:stg-web01 \
  --keyring keys/keyring.json --pgp-key keys/archive.asc scan.json
```

- **Network endpoints** in staging get a handshake offering only what the
  scenario leaves: post-quantum key exchange only for `quantum` and
  `federal-2030`, classical only for `lattice`, TLS 1.2 and later with
  secure suites for `legacy`. The answer is whether the endpoint would still
  work if the rest were switched off. Endpoints are not reconfigured.
- **Stored data** in staging is copied into a sandbox and migrated there
  with the real migration, which decrypts every new file again and compares
  it. The rehearsal records each file's result and the rate, hashes the
  originals before and after to prove they were not touched, and deletes the
  sandbox. Give the keys the migration needs (`--keyring`, `--pgp-key`,
  `--age-identity`, `--cms-key`, `--zip-password-file`, and `--policy`);
  without them stored data is listed, not tried.
- **Everything else** is reported as not rehearsed, with why: certificates
  need your CA (rehearse with `rewrap cert renew` against a test CA), keys
  must be made and deployed where they are used, libraries need a staging
  image, code needs a branch, suppliers need a build.

`--staging` is required and takes the planning file's patterns. Patterns
that cover everything (`/`, `*`) are refused, and affected findings outside
staging are counted, never touched. The report gives each result (`pass`,
`break`, `unreachable`, `skipped`, `not-rehearsed`, `outside-staging`) and a
live score: the share of what was rehearsed that worked the new way, beside
the tabletop agility score. `--format json` for scripts.

## What it does not do

- It estimates; it does not schedule people. Use the effort settings to make
  the numbers yours, and compare them with real changes.
- It sees what the scanners found. Cryptography nobody scanned is not in the
  drill: run the [finder](binaries.md) first.
- It changes nothing, and neither does a rehearsal: it tries handshakes and
  migrates copies. Switching a staging server's own settings, and rolling
  them back, is left to the team that runs it.
