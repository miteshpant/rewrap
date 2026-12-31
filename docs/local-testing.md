# Test, demo and record Rewrap on your own Mac

Everything Rewrap does, run on one computer: the three command-line
programs, the control plane with an agent, a test Jira that receives
tickets, accounts from SCIM, and a load test. Nothing leaves the machine,
nothing needs a cloud account, and every part can be shown live or
recorded.

| Part | What you test | Time |
| --- | --- | --- |
| [0](#0-one-time-setup) | One-time setup | 10 min |
| [1](#1-the-command-line-finder-scanner-remediator) | The command line: finder, scanner, remediator | 25 min (2 min automated) |
| [2](#2-the-team-lab-server-agent-test-jira-scim) | The team lab: web UI, scans and fixes from the server, the crypto-agility drill, Jira tickets, SCIM | 25 min (3 min automated) |
| [3](#3-the-control-plane-as-customers-install-it) | The control plane as customers install it (Docker) | 10 min |
| [4](#4-load-test) | Load test: hundreds of agents, a million objects | 2 to 40 min |
| [5](#5-record-it) | Recording a demo | |

Each part checks itself, and CI runs the same checks on macOS and Linux
for every change, so a new feature cannot quietly break an old one
([what CI runs](#what-ci-checks-so-this-guide-stays-true)). The commands
below are written for macOS with Homebrew; on Linux the same commands work
with `xdg-open` instead of `open`.

## 0. One-time setup

**Homebrew** (skip if `brew --version` works): see [brew.sh](https://brew.sh).

**Rewrap and the tools the lab uses:**

```bash
brew install miteshpant/tap/rewrap go jq
```

`rewrap` brings every program: `rewrap-finder`, `rewrap-scanner`,
`rewrap-remediator`, the all-in-one `rewrap`, `rewrap-server` and
`rewrap-agent`. If you installed the separate programs earlier, remove
them first (`brew uninstall rewrap-finder rewrap-scanner rewrap-remediator`):
Homebrew does not allow both.

**Docker Desktop**, for Part 3 and the load test's database: install it
from [docker.com](https://www.docker.com/products/docker-desktop/), start
it, and check with `docker info`.

**The PostgreSQL client** (`psql`), for the load test:

```bash
brew install libpq && brew link --force libpq
```

**The Rewrap source**, for the test Jira, the lab script and the load test:

```bash
git clone https://github.com/miteshpant/rewrap ~/src/rewrap
```

```bash
cd ~/src/rewrap
```

Check the install:

```bash
rewrap version | head -1; rewrap-server -version; rewrap-agent -version
```

You should see the same version three times. Run every command below from
`~/src/rewrap`. To update later: `brew upgrade rewrap` and `git pull`.

## 1. The command line: finder, scanner, remediator

**Automated** (about 2 minutes): runs every offline step of the demo guide
in a temporary folder and checks each result.

```bash
scripts/test-demo-guide.sh "$(brew --prefix)/bin"
```

You should see `demo guide test passed (score 19 -> 23)`.

**By hand, to show or record:** follow [docs/demo-guide.md](demo-guide.md)
steps 1 to 16. It covers, in order:

- **Finder:** list what to scan, find what nobody listed (steps 3 and 4).
- **Scanner:** what is at risk, the HTML report and CBOM, the
  crypto-agility drill, source code,
  network logs, Active Directory templates, websites' key exchange, and that
  the scanner cannot change anything (steps 5 to 11).
- **Remediator:** preview then upgrade the data, a password-protected ZIP,
  S/MIME email, server settings for post-quantum key exchange, post-quantum
  signatures (steps 12 to 16).

Step 10 needs the internet; everything else works offline.

## 2. The team lab: server, agent, test Jira, SCIM

The lab is the control plane running directly on your Mac: `rewrap-server`
with its database in a file, one `rewrap-agent` allowed to scan and fix
sample data, owners and applications, a supplier, and a test Jira. It
listens only on 127.0.0.1 and lives in `~/rewrap-lab`.

### 2.1 Start it

```bash
LAB_SCIM=1 scripts/local-lab.sh up
```

The first start takes about a minute (it builds the test Jira and runs the
first scan). You should see:

```text
The lab is running.
  Web UI:      http://127.0.0.1:8090   (sign in with the admin token)
  Admin token: lab-...
  Test Jira:   http://127.0.0.1:18300   project SEC, email bot@example.com,
               API token lab-jira-...
  Jira board:  http://127.0.0.1:18300/board   (the issues Rewrap opened; refreshes itself)
  Sample data: /Users/<you>/rewrap-lab/demo/data
  Logs:        /Users/<you>/rewrap-lab/server.log, agent.log, jira.log
  SCIM:        http://127.0.0.1:8090/scim/v2   token in /Users/<you>/rewrap-lab/lab.env (REWRAP_SCIM_TOKEN)
```

`scripts/local-lab.sh status` prints this again later. The lab uses port
8090, so it can run next to `rewrap up` (8080); set `LAB_PORT` to change it.

### 2.2 Sign in and look around

```bash
open http://127.0.0.1:8090
```

Paste the admin token. Then:

- **Overview:** the score (19/100 for the sample data) and what is at risk.
- **Inventory:** every finding, ranked; open one to see why and how to fix it.
- **Agents:** `laptop-lab`, online, allowed to migrate.
- **Plan** (the migration plan): three applications with owners and deadlines
  (Finance backups, Identity and tokens, Edge and certificates), one
  approved exception, and two suppliers, one of which sent a CBOM.
- **Trends**, **Compliance** and the **Audit log**: every action so far,
  in a tamper-evident chain.

### 2.3 Scan from the server

Click **New scan** (top right of the Overview). On the Jobs page, keep
**Kind** at *Scan*, agent `laptop-lab` and location `~/rewrap-lab/demo/data`,
and click **Queue job**. The agent picks it up within 3 seconds; the job
shows *done* and the Overview updates.

### 2.4 The crypto-agility drill

Open **Agility drill**. It asks: if a quantum computer broke RSA and
elliptic curves tomorrow, what would have to change, who owns it, in what
order, and how long would it take? It reads the latest scans and the plan,
and changes nothing.

- **The tiles:** the agility score (the share of affected usage that could
  switch within 30 days), the affected findings, the days until half and 90%
  could switch, the slowest application, and the findings with no estimate.
- **Critical path:** the slowest application's chain of work.
- **Systems** and **Work, by owner:** each application's work by switch path
  (re-encrypt the archives, reissue the certificates and keys, wait for the
  supplier), in order, with late applications marked against their deadlines.
- Click **Save this run**: the score joins the trend. **Board report** opens
  the page to share or print; **CSV** downloads the work items.
- Pick other scenarios from the list. *US Executive Order 14412 deadlines*
  covers only Finance backups, the application marked high value. *A
  certificate authority is compromised* and *A flaw in a cryptographic
  library* take a parameter: type it (for example `openssl`) and press Enter.

The same drill from the command line, on a scan of the lab's data:

```bash
rewrap scan ~/rewrap-lab/demo/data --format json -o ~/rewrap-lab/scan.json
```

```bash
rewrap drill ~/rewrap-lab/scan.json
```

```bash
rewrap drill --list
```

Without a planning file every finding is "not assigned", so add
`--config plan.json` to see owners and applications run in parallel.

**The drill for real, on copies.** A rehearsal migrates the lab's archives
and backups in a sandbox with the real migration, verifies them, proves the
originals were not touched, and deletes the sandbox:

```bash
rewrap rehearsal --staging ~/rewrap-lab/demo/data/ --keyring ~/rewrap-lab/demo/keys/keyring.json --pgp-key ~/rewrap-lab/demo/keys/pgp-private.asc ~/rewrap-lab/scan.json
```

You should see `5 passed, 0 broke`, the rate, and `Originals: unchanged`.
Certificates and keys are listed as not rehearsed, with why.

[docs/drill.md](drill.md) explains the scenarios, the switch paths, the
estimates and how to write your own scenario.

### 2.5 Tickets in the test Jira

Open the Jira board in a second window, next to Rewrap:

```bash
open http://127.0.0.1:18300/board
```

It shows "No issues yet". In Rewrap, open **Plan**, scroll to
**Tickets**, and click **Connect Jira or ServiceNow**:

| Field | Value |
| --- | --- |
| Tracker | Jira |
| Site address | `http://127.0.0.1:18300` |
| Project key | `SEC` |
| Account email | `bot@example.com` |
| API token | the `lab-jira-...` token `local-lab.sh up` printed |

Click **Test connection** (it should say *connected*), then **Save**.

- **Preview** lists what a sync would do and changes nothing: three new
  issues, one per application.
- **Sync now** does it. The board shows three issues, one per application,
  each listing its findings and owner.
- **Sync now** again: nothing changes, because Rewrap never opens a
  duplicate.

Now open **Agility drill** again: with Jira connected it shows **Drill
tickets**. **Preview tickets** lists one ticket per application with work;
**Open tickets** opens them, and the board shows three more issues titled
"Crypto-agility drill (quantum): ...", each with its work in order. They are
separate from the plan's tickets and never change them.

The test Jira follows Jira Cloud's API rules (sign-in, labels, workflow
transitions) but is not Atlassian's. To use a real Jira Cloud site instead,
enter its address, your email and an API token from
[id.atlassian.com](https://id.atlassian.com/manage-profile/security/api-tokens).

### 2.6 Fix, and watch the tickets follow

Click **New scan** again. First choose **Kind** *Plan migration (dry run)*
with target policy `pq-hybrid` and **Queue job**: the result lists every
change and writes nothing. Then the same with *Migrate*: the agent upgrades
the archives and backups it holds keys for, checking each new file before it
counts as done. Then queue a *Scan*, and on **Plan** click **Sync now**:

- The score rises from 19 to 23, and fewer findings are at risk.
- The Finance backups ticket is updated with what is left; a ticket whose
  application has nothing left at risk is closed.
- The audit log shows the migration, the scans and the syncs, with who
  asked for each.
- On **Agility drill**, **Save this run** again: fewer findings are affected.
  The score can dip, because the quick wins are done and the slower work
  (certificates, the supplier) is what remains; read it with the affected
  count.

What is left (certificates and keys to reissue, tokens to change at their
source) cannot be fixed by rewriting files; the plan says who owns each.

### 2.7 Accounts from SCIM (Okta, Entra ID)

The lab started SCIM with an access rule: members of the identity
provider's group `rewrap-operators` get the operator role. These commands
do what Okta or Entra ID would do:

```bash
source ~/rewrap-lab/lab.env
```

```bash
scim=http://127.0.0.1:8090/scim/v2
```

Create a person (they start with no access):

```bash
id=$(curl -s -X POST $scim/Users -H "Authorization: Bearer $REWRAP_SCIM_TOKEN" -H 'Content-Type: application/scim+json' -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ana@example.com","displayName":"Ana Example","active":true}' | jq -r .id); echo "$id"
```

Add them to the group, which gives them the operator role:

```bash
curl -s -X POST $scim/Groups -H "Authorization: Bearer $REWRAP_SCIM_TOKEN" -H 'Content-Type: application/scim+json' -d "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:Group\"],\"displayName\":\"rewrap-operators\",\"members\":[{\"value\":\"$id\"}]}" | jq .displayName
```

On **Users** in the web UI, Ana is an operator, managed by SCIM. Now she
leaves the company:

```bash
curl -s -X PATCH $scim/Users/$id -H "Authorization: Bearer $REWRAP_SCIM_TOKEN" -H 'Content-Type: application/scim+json' -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}' | jq .active
```

`false`: her account is disabled at once, and the audit log shows each
change made by `SCIM`. A wrong token is refused:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer wrong' $scim/Users
```

prints `401`.

### 2.8 The automated check

```bash
scripts/local-lab.sh check
```

It runs a scan, runs and saves a crypto-agility drill (and its board
report) and rehearses it in a sandbox, connects the test Jira and syncs twice (three tickets, then no
change), opens drill tickets, migrates and rescans (fewer findings at risk, the drill again, a
ticket updated), checks SCIM, and checks the AI agents page (the lab's fake
agents are reported and flagged, no credential value leaves the machine, a
ticket is filed). It ends with `All checks passed.` It changes the
sample data, so run it after a demo, or reset first.

### 2.7a AI agents

The lab makes two fake home folders in `~/rewrap-lab/ai-agents`, with AI
coding agents set up the way a security team would worry about: **dana**
runs Claude Code in bypass mode, with an unencrypted key in reach and an
API key written into its settings; **lee** runs Cursor and Codex, which ask
first, and belongs to the "Developer tools" application. The lab's agent
reports them (its `agent.json` has `"agentwatch": {"enabled": true}`).

1. Open **AI agents** in the web UI. The tiles show 3 agents, 1 in bypass
   mode and 1 that can read keys. dana's agents are **unowned**; lee's
   belong to `devex@example.com`.
2. Read Claude Code's row: a **critical** violation (it acts without
   asking and without a sandbox, and can reach a key), and a **high** one
   for `OPENAI_API_KEY` in plain text. The key's value is nowhere on the
   page, in the CSV or in the export.
3. Click **Preview tickets**, then **File tickets**, and open the Jira
   board: one ticket for the unowned agents.
4. Change the policy at the bottom of the page, for example
   `"bypass": "allow"`, and save: the critical violation goes, on every
   report at once.
5. On the **Audit log** page, `agentwatch.violation` entries are what your
   SIEM would receive.

**On your own Mac**, see your real agents (read-only; nothing is sent
anywhere):

```bash
rewrap agents
```

Add `--logs` to also see which key or credential files Claude Code or
Codex touched in the last 30 days, from their own logs (paths and times
only).

### 2.9 Stop, start again, start over

```bash
scripts/local-lab.sh down
```

stops everything and keeps the data; `scripts/local-lab.sh up` starts it
again as you left it. After an upgrade (`brew upgrade`), run `up` again: it
restarts any part whose program changed, so the lab never keeps serving the
old version.

```bash
scripts/local-lab.sh reset
```

deletes `~/rewrap-lab`, for a clean demo next time.

## 3. The control plane as customers install it

`rewrap up` runs the same server in Docker with PostgreSQL, as a team would
on a server. Follow [docs/demo-guide.md step 17](demo-guide.md#17-the-control-plane-docker):

```bash
mkdir -p ~/rewrap-demo && rewrap demo ~/rewrap-demo
```

```bash
rewrap up --scan ~/rewrap-demo/data
```

It prints the address (`http://127.0.0.1:8080`) and where the admin token
is. Stop it with:

```bash
docker compose --project-directory ~/.rewrap/stack down -v
```

## 4. Load test

The load test drives `rewrap-server` the way a large company would:
hundreds of simulated agents polling, every agent uploading a scan of its
share of the objects, a full rescan, people using the web UI at the same
time, and a ticket sync over the whole inventory. It fails on any error,
if the inventory is wrong, if memory passes a limit, or if agents wait too
long. [docs/scale.md](scale.md) has the full-size results.

Start a database for it (Docker):

```bash
docker run -d --name rewrap-load-pg -e POSTGRES_PASSWORD=load -p 127.0.0.1:55432:5432 postgres:16
```

```bash
export REWRAP_TEST_POSTGRES='postgres://postgres:load@127.0.0.1:55432/postgres?sslmode=disable'
```

**Quick** (CI's gate, about 2 minutes): 200 agents, 200,000 objects.

```bash
scripts/test-load.sh "$(command -v rewrap-server)"
```

**Medium** (about 5 minutes): 500 agents, 1 million objects.

```bash
LOAD_AGENTS=500 LOAD_OBJECTS=1000000 LOAD_USERS=10 LOAD_SPREAD=60s LOAD_STEADY=60s LOAD_MAX_MEM_MB=1024 LOAD_MAX_P99_MS=2000 scripts/test-load.sh "$(command -v rewrap-server)"
```

**Large** (30 to 40 minutes, 16 GB of memory or more): 1,000 agents,
10 million objects, as in docs/scale.md.

```bash
LOAD_AGENTS=1000 LOAD_OBJECTS=10000000 LOAD_USERS=10 LOAD_SPREAD=2m LOAD_STEADY=3m LOAD_MAX_MEM_MB=2048 LOAD_MAX_P99_MS=5000 scripts/test-load.sh "$(command -v rewrap-server)"
```

Each run ends with a table: how fast each round of scans was stored, the
server's peak memory, and the time each kind of call took (p50, p95, p99),
for agents and for people in the web UI. `Errors: 0` and
`matches what was uploaded: true` are the two lines that must hold. Add
`LOAD_RESULTS=~/load.json` to keep the numbers.

Remove the database afterwards:

```bash
docker rm -f rewrap-load-pg
```

## 5. Record it

**Screen:** press `Cmd` + `Shift` + `5`, choose *Record Selected Portion*
(or the whole screen), and *Options* to turn on the microphone if you
narrate. Stop from the menu bar. The file lands on the desktop as `.mov`.

**Before recording:**

- `scripts/local-lab.sh reset`, then `LAB_SCIM=1 scripts/local-lab.sh up`, so
  the numbers match this guide (score 19, three tickets).
- In Terminal, make the text larger (`Cmd` + `+`) and run `clear`.
- Put the Rewrap web UI and the Jira board side by side.
- The tokens on screen belong to the lab and stop working after `reset`;
  reset after recording if you share the video.

**A 12-minute recording**, in this order:

1. The command line (Part 1 by hand, steps 3, 5, 6, 11, 12 and 13): find,
   scan, report, "the scanner cannot change anything", fix.
2. The web UI (2.2 and 2.3): the overview, the plan, a scan from the server.
3. The drill (2.4): "if RSA broke tomorrow": the score, the critical path,
   who owns what; save the run; open the board report.
4. Tickets (2.5): connect Jira, sync, three issues appear on the board.
5. The fix (2.6): migrate, rescan, sync; the score rises and a ticket updates.
6. SCIM (2.7): a person is created, gets access from a group, and loses it.
7. Scale: the result table of a load test run before recording (Part 4).

**Smaller file or a GIF** (`brew install ffmpeg`):

```bash
ffmpeg -i ~/Desktop/recording.mov -vcodec libx264 -crf 28 -preset slow ~/Desktop/rewrap-demo.mp4
```

```bash
ffmpeg -i ~/Desktop/recording.mov -vf "fps=8,scale=1200:-1" ~/Desktop/rewrap-demo.gif
```

## What CI checks so this guide stays true

Every change to Rewrap must pass, among the rest of its tests:

| Check | What it runs |
| --- | --- |
| `local-lab`, on macOS and Linux | Part 2: `local-lab.sh up`, then `check` |
| `local-lab`, on macOS | Part 1: `scripts/test-demo-guide.sh` |
| `demo-guide` | Part 1 on Linux |
| `ui-e2e` | The web UI in a browser, including the Agility drill page |
| `self-hosting` | Part 3: `rewrap up` with Docker |
| `load` | Part 4, quick size |
| `ui-e2e` | the AI agents page in a browser, with a real agent and a fake Jira |
| `agentwatch`, on macOS, Linux and Windows | `rewrap-agentwatch` on each operating system; the README's commands as written |

New features add their own steps to this guide and to these checks, and
the existing steps must keep passing unchanged.

## Coming next

These sections will be added as the features land:

- **Migration agent:** let the agent turn the lab's findings into pull
  requests against a local Git repository, each one tested and re-scanned,
  and watch the drill's score rise after merging them.

## If something goes wrong

- **`rewrap-server` or `rewrap-agent` not found:** `brew install
  miteshpant/tap/rewrap` (the separate `rewrap-scanner` and friends do not
  include them).
- **`address already in use`:** another program has port 8090 or 18300.
  Start with `LAB_PORT=8091 JIRA_PORT=18301 scripts/local-lab.sh up`, and use
  those ports in the steps.
- **`the agent did not check in`:** see `~/rewrap-lab/agent.log`; usually the
  server stopped (`~/rewrap-lab/server.log`). `scripts/local-lab.sh down`, then
  `up`.
- **The Jira connection test fails:** check the address is
  `http://127.0.0.1:18300` (Rewrap allows plain HTTP only on this machine
  or a private network) and that the token is the `lab-jira-...` one.
- **`psql: command not found` in the load test:** `brew install libpq &&
  brew link --force libpq`.
- **The load test fails on memory or `p99`:** another program was busy, or
  the size is too big for the machine; try the next size down.
- **Start over completely:** `scripts/local-lab.sh reset`.
