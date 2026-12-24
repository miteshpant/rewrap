# Rewrap

**Find the encryption a quantum computer will break, and fix it. Free.**

[![CI](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml/badge.svg)](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/miteshpant/rewrap.svg)](https://pkg.go.dev/github.com/miteshpant/rewrap)
[![License](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](./LICENSING.md)
[![Open in GitHub Codespaces](https://img.shields.io/badge/demo-Open%20in%20Codespaces-black?logo=github)](https://codespaces.new/miteshpant/rewrap)

Rewrap finds the cryptography that a quantum computer will break (RSA and
elliptic-curve keys, old ciphers) in your files, buckets, websites, servers,
code and cloud accounts, tells you what to fix first, and upgrades what it
can. Scanning is read-only: no keys needed, nothing decrypted, nothing
uploaded.

## 1. Install

| Your machine | Install |
| --- | --- |
| macOS | `brew install miteshpant/tap/rewrap` |
| Linux | `brew install miteshpant/tap/rewrap`, or `curl -fsSL https://miteshpant.github.io/rewrap/install.sh \| sh` (no Homebrew), or the `.deb` / `.rpm` from a [release](https://github.com/miteshpant/rewrap/releases) |
| Windows | The `.msi` installer (x64), or `rewrap_<version>_windows_amd64.zip` / `arm64.zip` with `rewrap.exe` inside, from a [release](https://github.com/miteshpant/rewrap/releases) |
| Any, with Docker | `docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data` |
| Any, with Go | `go install github.com/miteshpant/rewrap/cmd/rewrap@latest` |
| GitHub Actions | `uses: miteshpant/rewrap@…`: see [In GitHub Actions](#in-github-actions) below |

The install script and the GitHub Action check that a release was built and
signed by this project before installing it, and the Homebrew formula pins
each archive's checksum; for a manual download, [verify it](docs/verify.md). More detail:
[Getting started](docs/getting-started.md).

Need parts a security team can approve one by one? Rewrap also comes as
three separate programs, a finder, a read-only scanner and a remediator,
each with its own Homebrew formula, download and container image: see
[Three binaries](#three-binaries-finder-scanner-remediator) below.

## 2. Scan

Pick what you want to check. Add `-o report.html` to any command for a report
you can open in a browser and share.

| To check | Run |
| --- | --- |
| A folder (files, keys, certificates, archives and source code inside it) | `rewrap scan ~/Documents -o report.html` |
| One file | `rewrap scan backup.tar.gpg` |
| An S3 bucket | `rewrap scan s3://my-bucket/prefix -o report.html` |
| A website | `rewrap scan tls://example.com` |
| An SSH server | `rewrap scan ssh://host.example.com` |
| Many websites and servers | `rewrap scan --targets targets.txt -o report.html` (one `tls://` or `ssh://` address per line) |
| A database | `rewrap scan postgres://user@host:5432/db` (password in `PGPASSWORD`) |
| A cloud account | `rewrap aws --region us-east-1` · `rewrap azure --subscription ID` · `rewrap gcp --project ID` |
| Apps and container images, for old crypto libraries | `rewrap libs /Applications` |

Nothing to scan yet? `rewrap demo` creates a folder of sample files with old
cryptography, and here is a [sample report](https://miteshpant.github.io/rewrap/demo-report.html).

![Quantum Exposure Report](docs/assets/report.png)

## 3. Read the result

Each finding gets a risk level:

- **critical**: broken today (3DES, RC4, ZipCrypto, RSA under 2048 bits), or
  breakable by a quantum computer when the data must stay secret for 10 years
  or more. Fix first.
- **high**: breakable by a quantum computer, with a shorter secrecy need; or a
  private key stored without protection.
- **medium** and **low**: weaker than it should be (for example a mode
  without integrity checks, or AES-128), not urgent.
- **none**: already safe (AES-256-GCM, ML-KEM, ML-DSA).

By default Rewrap assumes data must stay secret for 10 years. Change it with
`--secrecy-years`, for example `--secrecy-years 25` for health, legal or
national-security data. Each finding also says how to fix it: Rewrap upgrades
it in place, or the report says what to do by hand.

## 4. Fix

**First, see what would change.** Nothing is modified:

```bash
rewrap plan ~/archive
```

**Then upgrade.** Every new file is checked before it replaces the original.
Try it on a copy first.

| What was found | What to run |
| --- | --- |
| OpenPGP (`.gpg`, `.pgp`) files | `rewrap pgp keygen --name "Archive" -o pq.asc --public pq.pub.asc`, then `rewrap migrate ~/archive --policy openpgp-pq --pgp-key old.asc --pgp-key pq.asc --pgp-recipient pq.pub.asc --keep-original` |
| age files | `rewrap age keygen -o pq.txt`, then `rewrap migrate ~/backups --policy age-pq --age-identity old.txt --age-identity pq.txt --age-recipient age1pq1…` |
| `openssl enc` or encrypted ZIP files | Decrypt with the original tool, then `rewrap keygen` (once) and `rewrap encrypt -o file.rwp file` |
| Any file you want protected against quantum attacks | `rewrap keygen` (once), then `rewrap encrypt -o file.rwp file`; read it back with `rewrap decrypt file.rwp` |
| A website or server without post-quantum TLS | `rewrap pqcheck tls://example.com` to test the network path, then `rewrap remediate nginx` for the config (also Apache, HAProxy, Caddy, Envoy, Go, AWS, CDNs: run `rewrap remediate` for the list) |
| Unprotected private keys, old certificates | Reported with advice: move keys into a KMS or HSM, or protect them, then rotate; reissue certificates. Done by hand today |
| Crypto mistakes in Go code | `rewrap misuse ./src --fix` fixes the safe ones and lists the rest |

`--keep-original` writes the upgraded OpenPGP copy next to the original. Keep
it until everyone who reads those files has tools that support post-quantum
OpenPGP. Details: [Migrating](docs/migrating.md).

**Try the whole loop on sample data:**

```bash
rewrap demo demo                       # sample files and their keys
rewrap scan demo/data                  # score before
rewrap migrate demo/data --keyring demo/keys/keyring.json --pgp-key demo/keys/pgp-private.asc --yes
rewrap scan demo/data                  # score after
```

## 5. Check

Scan again. Fixed findings drop out and the score goes up. To keep it that
way, run the scanner in CI.

### In GitHub Actions

Add this file to any repository as `.github/workflows/rewrap.yml`. On every
push and pull request it scans the repository, shows the findings in the
**Security** tab and in a pull request comment, and fails the check if a
critical finding appears. It only reads: the action runs the read-only
`rewrap-scanner`, which holds no keys and has no command that changes
anything.

```yaml
name: Quantum crypto scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # findings in the Security tab
  pull-requests: write     # the summary comment
jobs:
  rewrap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: miteshpant/rewrap@dd27b91251fff4cde51d579bb88b9785cf08ff3b # v0.8.7
        with:
          version: v0.8.7      # the release that commit belongs to
          fail-on: critical    # or high, medium, low; leave out to never fail
          comment: true
```

The action downloads the release only after checking its GitHub build
attestation or Sigstore signature, and works on Linux and macOS runners.
Pin it by commit, as above, and set `version` to that commit's release.
Scanning something other than the repository (`path: s3://bucket`,
`tls://host`, a database URL), the job summary, outputs such as `score`,
and GitLab CI and pre-commit hooks: [CI integration](docs/ci.md).

## Three binaries: finder, scanner, remediator

`rewrap` does everything. For a company, the same commands also come as three
programs, so the parts that only read can be approved on their own and the
part that holds keys runs on fewer machines ([details](docs/binaries.md)):

| Program | What it does | What it can touch |
| --- | --- | --- |
| `rewrap-finder` | Lists what should be scanned, as a [source list](spec/SOURCES-v1.md) | Reads inventories and cloud APIs; connects to nothing it lists, except IP ranges you ask it to probe |
| `rewrap-scanner` | Finds and rates cryptography | Reads only; holds no keys; cannot change anything (checked in CI) |
| `rewrap-remediator` | Upgrades data, reissues certificates, prints server settings, signs | The keys you give it, and write access to what it upgrades |
| `rewrap-agentwatch` | Finds the AI agents on a machine (Claude Code, Cursor, Copilot, Codex and others), who has them, which run, and which MCP servers they start ([details](docs/agentwatch.md)) | Reads agent configs and the process list; keeps no arguments, secret values or prompts; changes nothing |

**Install** only the ones you need. With Homebrew (macOS, Linux), each is
its own formula; `brew install miteshpant/tap/rewrap` installs all of them
(install either `rewrap` or the separate ones, not both):

```bash
brew install miteshpant/tap/rewrap-finder
```

```bash
brew install miteshpant/tap/rewrap-scanner
```

```bash
brew install miteshpant/tap/rewrap-remediator
```

Without Homebrew, use the same signed install script, or download the
`rewrap-finder_…`, `rewrap-scanner_…` and `rewrap-remediator_…` archives from
a [release](https://github.com/miteshpant/rewrap/releases) (Windows too):

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-finder sh
```

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-scanner sh
```

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-remediator sh
```

Or as a container image with that one program inside, for example
`docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap-scanner scan /data`
(also `rewrap-finder` and `rewrap-remediator`).

From source: `make build` puts all five in `bin/`. `rewrap-agentwatch` is
new in v0.8.6 and installs like the others:
`brew install miteshpant/tap/rewrap-agentwatch`,
`REWRAP_BINARY=rewrap-agentwatch` with the install script, a release
archive, or the `ghcr.io/miteshpant/rewrap-agentwatch` image. With an older
release, build it from source
(`go build -tags rewrap_agentwatch -o rewrap-agentwatch ./cmd/rewrap`).

### Step by step: finder → scanner → remediator

The same sample data through all three, recorded with the v0.8.0 release
binaries on Linux after checking the release's Sigstore signature and
checksums. To run it yourself, follow the [demo guide](docs/demo-guide.md); to test everything on your own Mac (web UI, a test Jira, SCIM and a load test), see [local testing](docs/local-testing.md); to try every command, one by one, on a corpus written for it (files, TLS and SSH endpoints, a Kubernetes API, AI agent folders) and then in the web UI, see [testing every command](docs/testing-every-command.md).

**Step 1 · Find what to scan** (`rewrap-finder`). It writes a source list,
and compares what it found with the CMDB: here two of three CMDB hosts
were seen in traffic, one was not, and eleven servers in the logs are in
no inventory at all.

```bash
rewrap-finder discover --path data -o sources.json
rewrap-finder discover --traffic /var/log/zeek --cmdb cmdb.csv -o found.json
rewrap-finder reconcile --cmdb cmdb.csv found.json
```

![Step 1: rewrap-finder lists sources and reports CMDB coverage](docs/assets/step-1-finder.png)

**Step 2 · Find and rate what is at risk** (`rewrap-scanner`). It scans
every source on the list and holds no keys; the command that changes
data is not in it at all.

```bash
rewrap-scanner scan --sources sources.json -o report.html
```

![Step 2: rewrap-scanner scans the source list, and has no migrate command](docs/assets/step-2-scanner.png)

**Step 3 · Share the report.** The same scan as a page to open and send,
or as a CycloneDX CBOM (`--format cyclonedx`) for other tools.

![Step 3: the HTML report](docs/assets/step-3-report.png)

**Step 4 · Fix it** (`rewrap-remediator`). `plan` shows every change and
writes nothing; `migrate` makes them, decrypting each new file again and
comparing it before it counts as done.

```bash
rewrap-remediator plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap-remediator migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
```

![Step 4: rewrap-remediator previews, then upgrades](docs/assets/step-4-remediator.png)

**Code and configuration** (`rewrap-remediator fix`). The demo also made
`services`: an nginx and an SSH server configuration and three dependency
files. Its score goes from 33 to 100:

```bash
rewrap-scanner scan services             # 33/100: five findings
rewrap-remediator fix services           # each change, and the checks it passed
rewrap-remediator fix services --write   # writes them
rewrap-scanner scan services             # 100/100
```

`rewrap fix ./my-service`
fixes what the scan found in server configurations, dependency files and Go
code. Deterministic rules go first; a model you choose goes second, and it
can be one on your own machine. Secrets are withheld from the model. Every
change is re-scanned, built and tested before it is shown, and nothing is
written without `--write`. `--pr` opens the changes as pull requests for
each file's owners, and Rewrap never merges them. `--runbook` writes the
plan for stored data and certificates, which are never changed in place
([migration agent](docs/migration-agent.md),
[its safety](docs/agent-safety.md)).

**Step 5 · Check the result** (`rewrap-scanner` again). The score rose
from 19 to 23, and what is left is listed: certificates and keys to
reissue, tokens to change at their source. Imported OpenPGP archives get a
post-quantum copy next to the original; the originals stay until you
delete them, or pass `--replace-original`.

![Step 5: the scanner confirms the result](docs/assets/step-5-verify.png)

**Step 6 · Turn what is left into tickets** (web UI). Connect Jira or
ServiceNow on the **Migration plan** page: one ticket per application,
assigned to its owner from the CMDB, closed when a rescan shows the fix,
and never duplicated. Recorded against a local test Jira that follows Jira
Cloud's API rules (`internal/faketracker`), not a real Jira.

![Step 6: connecting Jira, opening one ticket per application, closing one after a fix](docs/assets/tickets-sync.gif)

### Each program's options

**rewrap-finder**

```bash
rewrap-finder discover --path /srv/share --kubernetes --traffic /var/log/zeek --cmdb cmdb.csv -o sources.json
rewrap-finder discover --aws-organization --dns --azure --gcp -o cloud.json
rewrap-finder reconcile --cmdb cmdb.csv sources.json
rewrap-finder assign --agents agents.json --dir lists sources.json
```

| Option | Adds |
| --- | --- |
| `--path DIR` | a local folder or share |
| `--kubernetes`, `--context` | every kubeconfig context |
| `--traffic LOGS` | every TLS and SSH server seen in Zeek or firewall logs (PAN-OS included) |
| `--cmdb FILE`, `--host-ports` | hosts, buckets and databases a CMDB export names, with owners |
| `--aws`, `--aws-organization`, `--aws-region`, `--dns` | AWS accounts and regions, S3, RDS, TLS endpoints, Route 53 names |
| `--azure`, `--gcp` (and `--azure-management-group`, `--gcp-parent`) | subscriptions and projects, their databases and web apps |
| `--ct-domain`, `--from-scan` | names in certificate transparency logs, and in certificates an earlier scan found |
| `--range CIDR` | TLS and SSH services in an IP range (opt-in, rate-limited) |

`reconcile` reports the CMDB's coverage, what discovery found that the CMDB
lacks, and what the CMDB names that nothing found. `assign` splits a list
into one list per agent by labels; each agent reads its own list
(`source_lists` in `agent.json`).

**rewrap-scanner**

```bash
rewrap-scanner scan --sources sources.json -o report.html
rewrap-scanner scan /srv/share                      # or any single location, as with rewrap
rewrap-scanner aws --region eu-west-1               # and azure, gcp, k8s, windows, traffic, libs, misuse
rewrap-scanner drill --config plan.json --scenario quantum scan.json -o drill.html
```

It has every scanning command of `rewrap` and none that changes data: there is
no `migrate`, and `misuse` cannot rewrite code. `drill` asks "what if this
algorithm broke tomorrow?" of saved scans: what would have to change, who owns
it, in what order and how long, with an agility score
([Crypto-agility drill](docs/drill.md)). It reads only.

**rewrap-remediator**

```bash
rewrap-remediator plan /srv/share --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap-remediator migrate /srv/share --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
rewrap-remediator cert renew --cert site.crt --key site.key
rewrap-remediator remediate nginx
rewrap-remediator rehearsal --staging /srv/staging/ --keyring keys/keyring.json --pgp-key keys/pgp-private.asc scan.json
```

Every upgrade is previewed by `plan`, decrypted again and compared before it
counts as done, and journaled. `rehearsal` tries a drill for real on staging
only: post-quantum-only handshakes to staging endpoints, and staging data
migrated as copies in a sandbox that is deleted afterwards; the originals are
hashed before and after to show they were not touched.

**rewrap-agentwatch**

```bash
rewrap-agentwatch agents
rewrap-agentwatch agents --format json -o agents.json
rewrap-agentwatch agents --with scan.json
rewrap-agentwatch agents --people people.csv --config plan.json
rewrap-agentwatch agents --policy policy.json --fail-on high
rewrap-agentwatch agents --logs --logs-since 30d
rewrap-agentwatch agents --home ana=/Users/ana --no-processes
rewrap-agentwatch agents --families
rewrap-agentwatch agents --families-file families.json
rewrap-agentwatch enforce --policy policy.json -o agent-settings
```

| Option | Does |
| --- | --- |
| (none) | your agents; every user's when run as an administrator |
| `--home USER=PATH` | read one home folder (repeatable) |
| `--with scan.json` | a Rewrap scan of this machine: the keys it found count as secrets agents may reach |
| `--policy FILE`, `--fail-on SEVERITY` | check agents against your policy (default: the built-in baseline) and exit 3 on violations at or above `low`, `medium`, `high` or `critical` ([details](docs/agentwatch.md#are-they-allowed)) |
| `--logs`, `--logs-since 30d` | opt-in: read Claude Code's and Codex's own session logs for keys and credential files they touched; keeps tool, path and time only ([details](docs/agentwatch.md#what-they-touched-from-their-own-logs-opt-in)) |
| `--people FILE`, `--config plan.json` | who owns each agent: OS accounts to people, and the planning file's systems and owners ([details](docs/agentwatch.md#who-owns-them)) |
| `--format json`, `-o FILE` | save the report |
| `--no-processes` | installed agents only, without the process list |
| `--families` | list the agents it recognizes |
| `--no-sweep` | skip looking through home folders for project MCP files (`.mcp.json`, a repository's `.cursor/mcp.json`) outside the agents' own folders ([details](docs/agentwatch.md#mcp-configurations-anywhere-in-the-home)) |
| `--families-file FILE` | add your own agents (in-house or new tools) by executable, command-line marker and config path ([details](docs/agentwatch.md#agents-it-does-not-know-yet-custom-families)) |

It lists each agent with its user, whether it runs, its version and the MCP
servers it starts (with the names of the environment variables they get,
never the values), and what it may do: whether it asks before acting or
runs in a bypass mode, whether it can run shell commands, its sandbox, and
the extra folders it is given ([details](docs/agentwatch.md#what-each-agent-may-do)).
It then shows which keys and credential files each agent can read (from a
scan given with `--with`, and well-known files such as `~/.ssh/id_*` and
`~/.aws/credentials`), and credentials written in plain text into agent and
MCP configs, by name only ([details](docs/agentwatch.md#which-secrets-they-can-reach)).
It also reports **possible AI agents it does not recognize** (an MCP server
no known agent started, a new agent tool, a program holding an AI provider's
API key) so they can be classified with a families file
([details](docs/agentwatch.md#possible-ai-agents-it-does-not-recognize)).
**Protected resources and alerts:** list what must never be touched
(`"protected_paths": ["/srv/keys/**"]` in the policy); an agent that can
reach one, or whose log shows it touched one, raises an alert within about
two minutes, to your SIEM, a webhook or Slack
([details](docs/agentwatch.md#protected-resources-and-alerts)).
**Prevention:** `rewrap-agentwatch enforce` turns the protected paths into
each agent's own deny settings (Claude Code managed settings, Cursor,
VS Code, Codex, Gemini CLI) to deploy with MDM, and says plainly what each
agent's controls can and cannot block ([details](docs/agentwatch.md#prevention-each-agents-own-deny-rules)).
Each agent gets an owner, or is reported as unowned. Finally, every agent
is checked against a policy: by default no bypass mode, no agent that can
read an unencrypted key, no plain-text credentials and an owner for each;
your own policy can limit agent families and versions, MCP servers, folders
and shell use on build servers. With `--logs` (opt-in), it also reads
Claude Code's and Codex's own session logs and reports each key or
credential file they actually touched, without keeping commands or content.
The same command is `rewrap agents`.

In the control plane, `rewrap-agent` reports every machine's agents
(`"agentwatch": {"enabled": true}` in `agent.json`) to an **AI agents**
page: agents by owner, one organization-wide policy, an audit event for
every new violation (so your SIEM sees it), one ticket per owner in Jira or
ServiceNow, and a JSON export ([details](docs/agentwatch.md#in-the-control-plane)).

![The AI agents page in the control plane](docs/assets/ai-agents.png)

### In the web UI

The control plane works the same whichever programs you use: it shows what
agents and uploads report. Scanning works with every agent. Planning and
migrating work only through an agent whose own `agent.json` sets
`allow_migrate`; for a scan-only agent the **Migrate** choice is greyed out,
and the server refuses it anyway.

![Agents: one allowed to migrate, one scan-only](docs/assets/ui-agents.png)

![New job: Migrate is greyed out for a scan-only agent](docs/assets/ui-scan-only-agent.png)

## How fast and how accurate

Measured on v0.4.0 (December 2026), 4-CPU Linux machine, with
[`scripts/baseline.py`](scripts/baseline.py). Run it yourself:
`python3 scripts/baseline.py`.

| Test | Result |
| --- | --- |
| Scan 100,000 files (289 MB) | about 6 seconds, 36 MB of memory |
| Files with cryptography planted among them | all 467 found |
| Ordinary files wrongly flagged | 0 of 99,500 |
| Download, sample data and first report | 3.5 seconds (scripted) |

At team scale, one server on PostgreSQL was load-tested with 1,000 agents
and 10 million objects, scanned twice, while 10 people used the web UI
([full results and how to rerun it](docs/scale.md)):

| Test | Result |
| --- | --- |
| Objects in the inventory | 10,000,000 from 1,000 agents, all accounted for, 0 errors |
| Server memory | 149 MB at peak |
| Agent asks for work (99th percentile) | 70 ms |
| Overview, inventory page, migration plan (median) | 36 ms, 73 ms, 76 ms |
| Backup of that database, server running | 53 seconds; restore with checks, under 10 minutes |

With five times the agents on the same 4-CPU machine (5,000 agents, 10
million objects, 50 people in the web UI; the v0.8.0 release), every object
was stored and counted once and the server peaked at 434 MB, but that
machine was saturated: agents' calls took up to 7 seconds at the 99th
percentile and pages took seconds. Above about 1,000 agents, give the
database its own machine, add servers or poll less often
([results and sizing](docs/scale.md#5000-agents-on-the-same-machine-v080)).

A smaller version runs in CI on every change, with a restore drill and a
failover test of two servers ([High availability and backups](docs/high-availability.md)).

There is also a [detection benchmark](docs/benchmark.md) across nine file and
protocol categories, checked on every change, and
[CryptoMigrateBench](docs/cryptomigratebench.md), 148 tasks that measure
whether a tool can *fix* a finding: Rewrap's rules solve all 50
configuration and 40 library tasks; the 48 code and 10 signature tasks
(Go, Python, Node.js, TypeScript, Java) are for the migration agent. These numbers are updated at
each [roadmap](docs/roadmap.md) milestone.

> **Status: early, unaudited.** Scanning is read-only and safe to run
> anywhere. Migration rewrites data: the cryptography uses only Go
> standard-library primitives and every file is verified before it is
> replaced, but no independent audit has happened yet
> ([what it would cover](docs/audit.md)). Try migrations on copies first.
> See [SECURITY.md](./SECURITY.md).

## For teams

`rewrap up` starts a team server (the server, PostgreSQL and an agent, with
Docker) and runs a first scan. [Run Rewrap for your team](docs/team-guide.md)
is one page from install to the first tickets. From there:

1. **Get started in the browser.** A setup guide names the organization,
   picks what to scan, and shows the exact commands to install and connect an
   agent on Linux, macOS or Windows (`.deb`, `.rpm`, Homebrew, `.msi`).
2. **Give every finding an owner.** Upload your CMDB or a spreadsheet
   (ServiceNow exports work as they come); each finding gets its application,
   owner and team, and the places no one owns are listed.
3. **Turn findings into tickets.** One Jira or ServiceNow ticket per
   application, updated when its findings change and closed when a rescan
   shows the fix. No duplicates.
4. **Show progress.** Trends by day for the whole organization and each
   application, with CSV for board slides.
5. **Measure crypto-agility.** A drill asks "if RSA, a CA or a library
   broke tomorrow, what would have to change, who owns it, in what order,
   and how long?", and answers from the inventory with an agility score and
   the critical path ([Crypto-agility drill](docs/drill.md)). It changes
   nothing, so it also runs in `rewrap-scanner drill`; `rewrap-remediator
   rehearsal` then tries it in staging, on copies.

<table>
<tr>
<td width="50%"><b>Setup guide</b><br><img src="docs/assets/setup-guide.png" alt="Setup guide: install and enroll commands for each platform, with the agent connected"></td>
<td width="50%"><b>Owners from the CMDB</b><br><img src="docs/assets/owners.png" alt="Plan page: 91% of findings at risk have an owner; places without an owner are listed"></td>
</tr>
<tr>
<td><b>Tickets in Jira or ServiceNow</b><br><img src="docs/assets/tickets.png" alt="Tickets panel: Sync now opened a ServiceNow ticket for the File Server application"></td>
<td><b>Trends</b><br><img src="docs/assets/trends.png" alt="Trends page: findings at risk falling from 603 to 244 over 90 days, progress rising to 59%"></td>
</tr>
<tr>
<td><b>Crypto-agility drill</b><br><img src="docs/assets/drill-page.png" alt="Agility drill page: score 94/100, time to switch, critical path through a supplier's committed date, work by owner"></td>
<td><b>Drill board report</b> (<a href="https://miteshpant.github.io/rewrap/drill-report.html">sample</a>)<br><img src="docs/assets/drill-report.png" alt="Drill board report: score, critical path, systems with a late one, work by owner"></td>
</tr>
</table>

The screenshots show a sample company with 156 servers and 25 applications.
Also for teams: planning with deadlines and a one-page board report
([Migration planning](docs/planning.md)), single sign-on, compliance evidence
(NIST, CNSA 2.0, PCI DSS, DORA) and a tamper-evident audit log
([Control plane](docs/control-plane.md)), and reports as HTML, JSON, SARIF,
CSV or a CycloneDX cryptographic bill of materials, with pre-commit hooks, a
Helm chart, Dependency-Track and CBOMkit ([Integrations](docs/integrations.md)).
Everything Rewrap does is listed in [features](docs/features.md).

### Single sign-on

People sign in with their company account through any OpenID Connect
identity provider (Microsoft Entra ID, Okta, Google, Auth0, Keycloak).
Rewrap keeps no passwords; accounts are created at first sign-in, and roles
(viewer, operator, admin) come from the provider's groups.

1. In the identity provider, register a web app with the redirect URL
   `https://<your rewrap address>/auth/oidc/callback`, and note its issuer
   URL, client ID and client secret.
2. Add an `sso` section to the server's settings file
   (`~/.rewrap/stack/config/server.json` with `rewrap up`):

    ```json
    {
      "sso": {
        "issuer": "https://login.microsoftonline.com/<tenant id>/v2.0",
        "client_id": "<client id>",
        "redirect_url": "https://rewrap.example.com/auth/oidc/callback",
        "role_map": { "<admins group>": "admin", "<operators group>": "operator" },
        "default_role": "viewer",
        "admins": ["you@example.com"],
        "allowed_domains": ["example.com"]
      }
    }
    ```

3. Put the secret in `~/.rewrap/stack/.env` as
   `REWRAP_OIDC_CLIENT_SECRET="..."`, run `rewrap up`, then
   `docker compose --project-directory ~/.rewrap/stack restart server`.
   The sign-in page gains **Sign in with SSO**.

| Provider | Issuer | Groups for `role_map` |
| --- | --- | --- |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` | Add a groups claim under Token configuration; the values are group object IDs. Entra sends no `email_verified`: add the optional claim `xms_edov` and set `"email_verified_claim": "xms_edov"`. |
| Okta | `https://<your org>.okta.com` | Add a groups claim to the app's ID token; the values are group names. |
| Google | `https://accounts.google.com` | None sent: use `admins` and `default_role`. |

`default_role` left empty refuses anyone without a mapped group;
`allowed_domains` keeps out accounts from other organizations (with Google
as the provider, anyone with a Google account could otherwise sign in). The
server refuses a `default_role` of `operator` or `admin` without
`allowed_domains`. People the
provider stops granting a role are disabled at their next sign-in. Serve
Rewrap over HTTPS for single sign-on (a quick local trial on
`http://localhost` works with most providers). Every option:
[Team features](docs/team-features.md#configuration-eejson).

### Accounts from Okta or Entra ID (SCIM)

With SCIM, your identity provider creates Rewrap accounts, keeps names and
teams current, and removes access the moment someone leaves: offboard them
in Okta or Entra ID and their Rewrap sessions and API tokens are gone within
seconds. People still sign in with single sign-on (above); groups decide
each person's role and which systems they see.

1. Create a random token of at least 32 characters, and put it in
   `~/.rewrap/stack/.env`:

    ```bash
    echo "REWRAP_SCIM_TOKEN=$(openssl rand -hex 32)" >> ~/.rewrap/stack/.env
    ```

2. Add `scim` and `access` to the server's settings file, next to `sso`:

    ```json
    {
      "sso": { "...": "as above" },
      "scim": { "token_env": "REWRAP_SCIM_TOKEN" },
      "access": [
        { "group": "security-team", "role": "admin" },
        { "group": "payroll-engineers", "role": "operator", "systems": ["payroll"] }
      ]
    }
    ```

3. Run `rewrap up` again, which starts the server with the token (a plain
   `docker compose restart` does not read new values from `.env`). Then
   point your identity provider at it, with the token from step 1:

| Provider | Where | Settings |
| --- | --- | --- |
| Okta | App integration → General → enable SCIM provisioning; then the Provisioning tab | Base URL `https://<your rewrap address>/scim/v2`, unique identifier `userName`, authentication *HTTP Header* with the token; enable *Create Users*, *Update User Attributes* and *Deactivate Users*; push the groups named in `access` |
| Microsoft Entra ID | Enterprise application → Provisioning → Automatic | Tenant URL `https://<your rewrap address>/scim/v2`, secret token the token; keep the default attribute mappings; assign the groups named in `access` and start provisioning |

What happens after that:

| In the identity provider | In Rewrap |
| --- | --- |
| A person is assigned | An account, disabled until a group in `access` grants a role |
| Added to or removed from a group | Role and visible systems recomputed |
| Deactivated or removed | Disabled at once; sessions and API tokens deleted; kept in the audit log |

Accounts SCIM manages take their access from the identity provider only: a
Rewrap administrator cannot change their role, and every change is in the
audit log with the actor `SCIM`. To check the connection before you set up
the provider, ask for the user list with the token from `.env`: an empty
list (`"totalResults":0`) means it works, `401` means the token does not
match:

```bash
curl -H "Authorization: Bearer <token>" https://<your rewrap address>/scim/v2/Users
```

Tested with the requests Okta and Entra ID send, not yet against a live
tenant. Every detail: [Provisioning with SCIM](docs/team-features.md#provisioning-with-scim).

## Why now

On December 2, 2026, ONCD, NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
calling on industry and government to "expeditiously upgrade our digital
infrastructure", building on Executive Order 14412's push toward post-quantum
readiness. NIST plans to deprecate RSA and elliptic-curve cryptography after
2030. Rewrap covers the practical steps: inventory, prioritization, migration
and evidence of progress ([how it maps](docs/guidance.md)). Rewrap is
independent and not affiliated with any government agency.

## Quantum Readiness Index

A weekly public scorecard of which well-known sites (top 1,000 plus banks,
government, healthcare, communications, energy, cloud and security vendors)
can negotiate post-quantum TLS key exchange:
**https://miteshpant.github.io/rewrap/readiness/**. Built with `rewrap index`;
lists and opt-out in [index/](index/).

## Documentation

[Getting started](docs/getting-started.md) ·
[Everything Rewrap does](docs/features.md) ·
[Scanning](docs/scanning.md) ·
[Migrating](docs/migrating.md) ·
[Threat model](docs/threat-model.md) ·
[Verify a release](docs/verify.md) ·
[Roadmap](docs/roadmap.md) ·
[Full docs site](https://miteshpant.github.io/rewrap/)

## Support the project

Rewrap is free for everyone, every feature included. If it helps your
organization, please consider
**[sponsoring its development on GitHub](https://github.com/sponsors/miteshpant)**.
Sponsorship pays for maintenance, new scanners and an
[independent cryptographic audit](docs/audit.md). Rewrap is looking for
co-maintainers too: see [GOVERNANCE.md](GOVERNANCE.md).

**Commercial support.** Support contracts, help rolling out Rewrap,
post-quantum migration assessments, custom integrations and training are
available. [Open a commercial support request](https://github.com/miteshpant/rewrap/issues/new?template=commercial-support.yml)
(no confidential details in the public request) and the maintainer will
follow up privately. Security vulnerabilities go through
[private reporting](SECURITY.md), not issues.

## Licensing

Rewrap is free to use, every feature included. From v0.4.0 the code is
source-available under the **Functional Source License (FSL-1.1-ALv2)**: use,
modify and self-host it for any purpose, including in production at any
scale, except offering a competing commercial product or service. Each
release becomes **Apache-2.0** open source two years after it is published.
The SDKs (`sdk/`) are Apache-2.0 and the format specification is CC-BY-4.0.
v0.3.0 and earlier keep their original Apache-2.0 / AGPL-3.0 terms. See
[LICENSING.md](./LICENSING.md). Contributions need the [CLA](./CLA.md).
