# Testing every command, one by one

A hands-on test of everything Rewrap does, on a corpus of files, endpoints, a
Kubernetes API and AI agent folders written for the purpose, then the same
data in the web UI. Each step gives the command, what you should see, and,
for the web UI, which page to open. Nothing here touches your own data or
leaves your machine, except the optional steps at the end.

`scripts/test-every-command.sh` runs every command on this page and checks
what it prints, so the page and the binaries are tested together.

> **Who this page is for:** contributors and release testers. It needs a
> clone of the repository and Go, because the corpus and the local test
> tracker are built from source. To try Rewrap without either, follow the
> [live demo guide](demo-guide.md): it uses only the released programs.

You need:

- Rewrap 0.9.7 or later (`brew install miteshpant/tap/rewrap`, or the
  release archives): `rewrap`, `rewrap-agentwatch`, `rewrap-server`,
  `rewrap-agent`.
- A clone of the repository and Go, to write the corpus and run the lab.
- OpenSSL 3 (macOS: `brew install openssl@3`; the corpus finds it).
- `jq` and `curl`.

## 0. Set up

### 0.1 The version

```bash
rewrap version
```
<!-- expect: rewrap v?(0\.(8\.([7-9]|[1-9][0-9])|9\.[0-9]+|[1-9][0-9]+\.[0-9]+)|[1-9][0-9]*\.[0-9]+\.[0-9]+) -->

You should see `rewrap v0.9.7` (or later) and the FIPS mode line.

### 0.2 Write the corpus

From your clone of the repository. The commands on this page assume it is
at `~/src/rewrap`: if yours is elsewhere, use its path wherever
`~/src/rewrap` appears.

```bash
cd ~/src/rewrap
go run ./internal/corpus -o ~/rewrap-corpus
```
<!-- expect: Done: [0-9]+ files -->

About five seconds; it lists each folder and how many files it wrote
(about 170). `~/rewrap-corpus/README.md` says what each folder is for. To
start over at any point (migrate changes files in place), run it again with
`-force`; it only ever replaces a folder it wrote itself.

### 0.3 Start the endpoints and the Kubernetes API

In a **second terminal**, and leave it running:

```bash
cd ~/src/rewrap
go run ./internal/corpus serve -dir ~/rewrap-corpus
```
<!-- background -->

It starts nine local servers (five TLS, four SSH), each set up differently,
and a Kubernetes API with Secrets, Ingresses and cert-manager objects. It
prints what each is and writes `endpoints/targets.txt` and `k8s/kubeconfig`
into the corpus. The ports change every time it starts.

### 0.4 A folder for results, and a keyring of your own

Back in the first terminal:

```bash
mkdir -p ~/rewrap-test && cd ~/rewrap-test
export REWRAP_KEYRING=~/rewrap-test/keyring.json
export C=~/rewrap-corpus
```

Everything you write goes in `~/rewrap-test`; your own `~/.rewrap`
keyring is not used.

## 1. Find what to scan (rewrap-finder)

Every command in this part is also in `rewrap-finder`.

### 1.1 Folders

```bash
rewrap discover --path $C/files -o disc-path.json
```
<!-- expect: Found 1 source: path 1 -->

### 1.2 From a CMDB

```bash
rewrap discover --cmdb $C/inventory/cmdb.csv --host-ports tls:443 -o disc-cmdb.json
```
<!-- expect: Found 3 sources: tls 3 -->

Three hosts from the CMDB's "Host name" column, each as a TLS source on
port 443.

### 1.3 From Kubernetes

```bash
rewrap discover --kubernetes --kubeconfig $C/k8s/kubeconfig -o disc-k8s.json
```
<!-- expect: Found 1 source: k8s 1 -->

### 1.4 By scanning an address range

```bash
rewrap discover --range 127.0.0.1/32 \
  --range-ports "$(sed -n 's#^tls://127.0.0.1:#tls:#p' $C/endpoints/targets.txt | paste -sd, -)" \
  -o disc-range.json
```
<!-- expect: Found 5 sources: tls 5 -->

The five TLS servers from 0.3, found by connecting to each port.

### 1.5 Discovery against the CMDB

```bash
rewrap reconcile --cmdb $C/inventory/cmdb.csv -o reconcile.json $C/inventory/sources.json
```
<!-- expect: coverage 67% -->

Coverage 67%: `shadow.example.com` was found but is not in the CMDB (shadow
IT), and `hr.example.com` is in the CMDB but was not found.

### 1.6 Split the work between agents

```bash
rewrap assign --agents $C/inventory/agents.json --dir assigned $C/inventory/sources.json
```
<!-- expect: east-scanner: 2 sources -->

`east-scanner` gets the two `dc-east` sources, `west-scanner` one, and the
local folder stays unassigned (no agent is labelled for it).

## 2. Scan (rewrap-scanner)

Every command in this part is also in `rewrap-scanner`, which only reads.

### 2.1 Files

```bash
rewrap scan $C/files
```
<!-- expect: [0-9]+ objects, [0-9]+ with cryptography, [0-9]+ quantum-vulnerable -->

A table of findings, riskiest first: RSA, ECDSA and Ed25519 keys (PEM,
PKCS#8, OpenSSH, encrypted and not), certificates, a Java keystore and
PKCS#12, JWE tokens, OpenPGP, age, CMS, `openssl enc` and ZIP files, and
source code in 13 languages. Post-quantum files (an ML-KEM age file, ML-KEM
code) show as risk `none`. The look-alikes in `files/negatives/` must not
appear: `files/labels.json` says which file is which.

### 2.2 Save it, and the report formats

```bash
rewrap scan $C/files -o scan-files.json --format json
rewrap report scan-files.json -o report.html
rewrap report scan-files.json -o report.sarif --format sarif
rewrap report scan-files.json -o report.csv --format csv
```
<!-- expect: Report: report.csv -->

Open `report.html` in a browser: a score, the findings by risk, and how to
fix each. The SARIF file loads into GitHub code scanning.

### 2.3 TLS and SSH endpoints

```bash
rewrap scan --targets $C/endpoints/targets.txt
```
<!-- expect: 9 objects, 9 with cryptography -->

Check against what `serve` printed:

- the two TLS servers with X25519MLKEM768 negotiate it, yet are `high`
  because their certificates are ECDSA;
- the classical-only, TLS 1.0 and RSA key transport servers are `critical`,
  with TLS 1.0/1.1 and RSA listed;
- the SSH server with mlkem768x25519 shows ML-KEM, the others list SHA-1,
  hmac-sha1 or DH group14.

```bash
rewrap scan --targets $C/endpoints/targets.txt -o scan-endpoints.json --format json
```
<!-- expect: Report: scan-endpoints.json -->

### 2.4 Does the network path carry a post-quantum handshake?

```bash
rewrap pqcheck $(grep '^tls' $C/endpoints/targets.txt | head -2)
```
<!-- expect: X25519MLKEM768 -->

`ok` for both: the path carries the larger ClientHello and the server
negotiated X25519MLKEM768.

The same server, as a branch office reaches it through a middlebox that
drops large ClientHellos (`corpus serve` runs one in front of it):

```bash
rewrap pqcheck $(cat $C/endpoints/direct-path.txt) $(cat $C/endpoints/branch-path.txt)
```
<!-- expect: broken -->
<!-- exit: 3 -->

`ok` direct, `broken` through the middlebox: a classical ClientHello of
about 350 bytes passes, the post-quantum one of about 1,500 does not. Exit
code 3, as in CI.

### 2.5 Kubernetes

```bash
rewrap k8s --kubeconfig $C/k8s/kubeconfig
rewrap k8s --kubeconfig $C/k8s/kubeconfig -o scan-k8s.json --format json
```
<!-- expect: Report: scan-k8s.json -->

About 14 objects, located as `k8s://corpus/…` (`corpus` is the
kubeconfig's context): RSA and EC keys and certificates in Secrets, in PEM
and in DER; an Ingress with TLS (`critical`, RSA-2048) and one without TLS
at all (`medium`); cert-manager Certificates; and two Istio mutual TLS
policies, the mesh-wide one strict (`none`) and a permissive one in `web`
(`high`). Secrets that only look like keys are not reported.

### 2.6 What traffic negotiates (from logs)

```bash
rewrap traffic $C/traffic/ssl.log $C/traffic/ssh.log $C/traffic/x509.log $C/traffic/decryption.csv
rewrap traffic $C/traffic/ssl.log $C/traffic/ssh.log $C/traffic/x509.log $C/traffic/decryption.csv -o scan-traffic.json --format json
```
<!-- expect: Report: scan-traffic.json -->

"4 log files, 11 findings": from Zeek and firewall logs, with no
connection made. `pq.example.com` negotiated X25519MLKEM768 and an SSH
session used ML-KEM; `mixed.example.com` and `fw.example.com` negotiated
post-quantum with some clients and classical with others, so they stay
`critical`; the rest is classical.

How much of the traffic is post-quantum, from three days of a sensor's
log with known numbers:

```bash
rewrap traffic --coverage $C/traffic/coverage
rewrap traffic $C/traffic/coverage -o scan-coverage.json --format json
rewrap traffic --coverage --min-share 80 $C/traffic/coverage
```
<!-- expect: 56.7% of connections -->
<!-- exit: 3 -->

56.7% of connections (182 of 321) used a post-quantum key exchange; the
legacy service never did; and `10.20.4.0/24` is listed as a path that may
drop the larger handshake, with the `pqcheck` command to confirm it. The
last command fails with exit code 3, since 56.7% is under 80%.

### 2.7 AD CS certificate templates

```bash
rewrap windows --no-stores --templates $C/windows/templates.ldf
rewrap windows --no-stores --templates $C/windows/templates.ldf -o scan-windows.json --format json
```
<!-- expect: Report: scan-windows.json -->

Six templates from an `ldifde` export, as `adcs://corp.example.com/template/…`:
`User`, `WebServer` and `VPNUserAnySubject` issue RSA-2048 (`critical`),
`CodeSigningSHA1` signs code with SHA-1, `LegacyDevices` still issues
RSA-1024, and `ECCWebServer` is ECDSA P-384 (`high`). The summary says "AD
CS templates": only those were read. (The certificate stores need
Windows: see part 7.)

### 2.8 Cryptographic libraries

```bash
rewrap libs $C/libs/rootfs
rewrap libs $C/libs/rootfs -o scan-libs.json --format json
```
<!-- expect: Report: scan-libs.json -->

OpenSSL 1.0.2k, 1.1.1k and 3.0.9, wolfSSL 5.6.6 and mbed TLS 3.5.1, each
with its post-quantum status: all five are quantum-vulnerable (wolfSSL
has hybrid ML-KEM key exchange only from 5.8.0; no mbed TLS release has
ML-KEM yet). The README that mentions OpenSSL is not reported.

```bash
rewrap libs --matrix
```
<!-- expect: ML-KEM -->

Which library version first ships post-quantum algorithms, with sources.

### 2.9 Crypto misuse in code

```bash
rewrap misuse $C/code/misuse
rewrap misuse $C/code/misuse -o scan-misuse.json --format json
```
<!-- expect: Report: scan-misuse.json -->

Static nonces and IVs, `math/rand` keys, disabled TLS verification,
hardcoded keys, weak key derivation and ECB, in Go, Python and Java, each
at a line.

```bash
rewrap misuse $C/code/clean
```
<!-- expect: 0 findings -->

### 2.10 A supplier's CBOM

```bash
rewrap import-cbom --vendor acme $C/cbom/acme-gateway.cdx.json -o scan-acme.json
```
<!-- expect: 1 quantum-vulnerable -->

### 2.11 Scan what discovery found

```bash
rewrap scan --sources disc-range.json
```
<!-- expect: 5 objects, 5 with cryptography -->

## 3. Plan and own

### 3.1 Applications and owners from a CMDB

```bash
rewrap owners import $C/inventory/cmdb.csv --plan plan-from-csv.json
rewrap owners import $C/inventory/servicenow-cmdb.json --plan plan-from-servicenow.json
```
<!-- expect: 25 added -->

The CSV gives 3 applications; the ServiceNow export 25, leaving out retired
servers and warning about one application without an owner.

### 3.2 Who owns what was found

```bash
rewrap owners check --plan $C/plan/plan.json scan-files.json scan-endpoints.json scan-k8s.json
```
<!-- expect: % of findings at risk have an owner -->

About three quarters have an owner. The rest (source code in C, Rust and
other languages no application claims) is listed with an example.

### 3.3 The board report

```bash
rewrap board --config $C/plan/plan.json scan-files.json scan-endpoints.json scan-k8s.json -o board.html
```
<!-- expect: at risk, [0-9]+ ready -->

Open `board.html`: five applications with owners, target dates and
progress, the top risks, one approved exception (EX-12) and two suppliers.

### 3.4 Crypto-agility drill

```bash
rewrap drill --list
rewrap drill --scenario quantum --config $C/plan/plan.json scan-files.json scan-endpoints.json
rewrap drill --scenario quantum --config $C/plan/plan.json scan-files.json -o drill.html
```
<!-- expect: agility score [0-9]+/100 -->

What would have to change if RSA and elliptic curves broke, by system and
owner, in what order and how long, and an agility score. Another scenario,
on the library scan:

```bash
rewrap drill --scenario library-flaw --param library=OpenSSL --config $C/plan/plan.json scan-files.json scan-libs.json
```
<!-- expect: Affected: 3 of -->

Three OpenSSL copies to upgrade, none claimed by an application (the
`libs/` folder is not in the planning file).

## 4. Fix (rewrap-remediator)

### 4.1 Keys and policies

```bash
rewrap keygen --label test-key
rewrap keygen --scheme Ed25519MLDSA65 --label test-signer
rewrap keys
rewrap policies
```
<!-- expect: pq-hybrid +X25519MLKEM768 -->

Two keys in `~/rewrap-test/keyring.json`, and the policies with
`pq-hybrid` as the default.

### 4.2 Encrypt, look inside, decrypt

```bash
echo "hello corpus" > note.txt
rewrap encrypt -o note.txt.rwp note.txt
rewrap inspect note.txt.rwp
rewrap decrypt -o note.out note.txt.rwp && cat note.out
```
<!-- expect: hello corpus -->

`inspect` shows the recipient as X25519MLKEM768, not quantum-vulnerable,
without needing the key.

### 4.3 Sign, verify, and catch a change

```bash
cp $C/sign/contract.txt $C/sign/contract.txt.sig .
rewrap sign --anchor contract.txt.sig contract.txt
rewrap verify --require-pq contract.txt.rws contract.txt
```
<!-- expect: valid: .*post-quantum.*1 anchor\(s\) checked -->

A hybrid Ed25519 + ML-DSA-65 signature that also countersigns the existing
RSA signature (the anchor, kept next to the `.rws` file).

```bash
echo "one more clause" >> contract.txt
rewrap verify contract.txt.rws contract.txt
```
<!-- expect: INVALID: document has changed -->
<!-- exit: 1 -->

### 4.4 Rehearse, then upgrade the demo data

```bash
rewrap scan $C/demo/data -o scan-demo.json --format json
rewrap rehearsal --staging $C/demo/data/ --keyring $C/demo/keys/keyring.json \
  --pgp-key $C/demo/keys/pgp-private.asc scan-demo.json
```
<!-- expect: passed -->

The rehearsal migrates copies in a sandbox and checks them; the originals
are unchanged and the sandbox is removed.

```bash
rewrap plan $C/demo/data --keyring $C/demo/keys/keyring.json --pgp-key $C/demo/keys/pgp-private.asc
rewrap migrate $C/demo/data --keyring $C/demo/keys/keyring.json --pgp-key $C/demo/keys/pgp-private.asc --yes
rewrap scan $C/demo/data
```
<!-- expect: 5 done -->

`plan` shows 5 planned and why the rest is skipped (keys and tokens need a
person); `migrate` upgrades the RWP backups and OpenPGP archives; the scan
afterwards scores higher.

### 4.5 OpenPGP keys

```bash
rewrap pgp keygen --name "Test User" --email test@example.com -o pq.asc --public pq-pub.asc
```
<!-- expect: Public key: -->

### 4.6 age files to post-quantum age

```bash
rewrap age keygen -o pq-id.txt
R=$(sed -n 's/^# public key: //p' pq-id.txt)
rewrap migrate $C/migrate/age/data --policy age-pq --age-identity $C/migrate/age/keys/old.txt \
  --age-identity pq-id.txt --age-recipient "$R" --yes
rewrap scan $C/migrate/age/data
```
<!-- expect: ML-KEM-768\+X25519 -->

Both files re-encrypted to the ML-KEM-768 + X25519 recipient (the
recipient is long, so it is read from the identity file).

### 4.7 CMS / S/MIME to ML-KEM

```bash
rewrap cms keygen -o pq-cms
rewrap migrate $C/migrate/cms/data --policy cms-pq --cms-key $C/migrate/cms/keys/old.key \
  --cms-key pq-cms.key --cms-recipient pq-cms.pub --yes
rewrap scan $C/migrate/cms/data
```
<!-- expect: ML-KEM-768, AES-256-GCM -->

### 4.8 ZIP archives to AES-256

```bash
rewrap migrate $C/migrate/zip/data --policy zip-aes256 \
  --zip-password-file $C/migrate/zip/keys/password.txt \
  --zip-new-password-file $C/migrate/zip/keys/new-password.txt --yes
rewrap scan $C/migrate/zip/data
```
<!-- expect: WinZip AES-256 -->

One archive was ZipCrypto, the other AES-128; both are AES-256 under the
new password.

### 4.9 Server settings

```bash
rewrap remediate nginx
```
<!-- expect: pqcheck -->

Try `apache`, `haproxy`, `caddy`, `envoy` or `rewrap remediate` for the
list.

### 4.10 Fix code and configuration

`demo` also makes a `services` folder: an nginx and an SSH server
configuration and three dependency files.

```bash
rewrap demo fixdemo >/dev/null
rewrap scan fixdemo/services
rewrap fix fixdemo/services
```
<!-- expect: 5 fixed, 0 need a person -->

`fix` shows each change and the checks it passed (re-scan, compatibility,
requirement kept) and writes nothing. The scan before it scores 33/100.

```bash
rewrap fix fixdemo/services --write
rewrap scan fixdemo/services
```
<!-- expect: Exposure score: 100/100 -->

The same five changes, written; the scan after them finds nothing. With a
model (`--model`) it also proposes source-code changes, and `--pr` opens
them as pull requests ([migration agent](migration-agent.md)).

## 5. AI agents (rewrap-agentwatch)

Every command in this part is also in `rewrap-agentwatch`, which only
reads. The corpus has three people:

- **ana** runs Claude Code in bypass mode, with tokens in plain text, a
  database password in an MCP server's arguments, keys in reach, and a log
  showing Claude Code read a key and an SSH key;
- **ben** is careful: Cursor with deny rules, Codex asking first, VS Code
  and Gemini CLI;
- **cara** has an in-house agent and hostile files a cloned repository
  could carry.

### 5.1 What is there

```bash
H=(--home ana=$C/agents/homes/ana --home ben=$C/agents/homes/ben --home cara=$C/agents/homes/cara)
rewrap-agentwatch agents --no-processes "${H[@]}"
```
<!-- expect: AI agents on .*: [0-9]+ found -->

Claude Code (bypass), Codex, Cursor, Gemini CLI and VS Code with Copilot,
their MCP servers, and the plain-text credentials by name (never the
value). Look for:

- `args[2]` on the `postgres` server: the password in its arguments;
- an MCP file in `cara/src/evil` whose server name shows `?` where the
  terminal escape codes were: nothing reached your terminal;
- the scan did not hang on the FIFO in `cara/src/fifo`, the symlink loop
  or the 2 MB MCP file.

### 5.2 With the policy, owners, the scan and the logs

```bash
rewrap scan $C/agents/homes -o scan-agents.json --format json
rewrap-agentwatch agents --no-processes "${H[@]}" \
  --families-file $C/agents/families.json --policy $C/agents/policy.json \
  --people $C/agents/people.csv --config $C/agents/plan.json \
  --with scan-agents.json --logs --logs-since 720h
```
<!-- expect: protected-touched -->

Now six agents: the families file adds Acme Assist, cara's in-house agent.
Each has an owner from `people.csv`, and the policy finds 21 violations,
including:

- `protected-touched` (critical): ana's log shows Claude Code read the
  protected `deploy/site.key` and the SSH key;
- `protected-reach` (high): it can read them and `~/.aws/credentials`;
- `min-versions`: VS Code's Copilot 0.30.1 is older than the policy's 0.31.0;
- `allowed-families`: Gemini CLI is not allowed;
- `allowed-mcp`: servers not on the allowed list.

Not caught, as `docs/agentwatch.md` says: the `base64 -d` line in the log
(a log shows the command, not what it opened).

### 5.3 For CI: fail on a severity, and JSON

```bash
rewrap-agentwatch agents --no-processes "${H[@]}" --policy $C/agents/policy.json --with scan-agents.json --fail-on critical
```
<!-- expect: policy violations at or above "critical" -->
<!-- exit: 3 -->

```bash
rewrap-agentwatch agents --no-processes "${H[@]}" --format json -o agents.json && jq '.agents | length' agents.json
```
<!-- expect: ^[0-9]+$ -->

### 5.4 Stop it: each agent's own deny settings

```bash
rewrap-agentwatch enforce --policy $C/agents/policy.json -o agent-settings
```
<!-- expect: Claude Code \(blocks\) -->

A settings file per agent, where it goes on each system, and what each
cannot block. Now put Claude Code's in ana's home (on a real machine, it
goes to the managed settings path it prints) and look again:

```bash
cp $C/agents/homes/ana/.claude/settings.json ana-settings.bak
cp agent-settings/claude-code/managed-settings.json $C/agents/homes/ana/.claude/settings.json
rewrap-agentwatch agents --no-processes --home ana=$C/agents/homes/ana --policy $C/agents/policy.json --with scan-agents.json | grep -c "protected-reach" || true
cp ana-settings.bak $C/agents/homes/ana/.claude/settings.json
```
<!-- expect: ^0$ -->

`0`: with the deny rules in place, Claude Code no longer reaches the
protected keys, and bypass mode is off.

### 5.5 Agents it does not recognize

Start something that looks like an agent tool, then look at running
processes:

```bash
bash -c 'exec -a goose sleep 120' &
rewrap-agentwatch agents | grep -A3 -i "possible ai agents" || true
kill %1 2>/dev/null || true
```
<!-- skip -->

`goose` is listed as a possible AI agent, with why.

## 6. The web UI

The lab runs the control plane, an agent, a test Jira and fake agents on
your machine (port 8090). Here it also gets the corpus.

### 6.1 Start the lab

```bash
cd ~/src/rewrap
scripts/local-lab.sh up
cd ~/rewrap-test
export TOKEN=$(sed -n 's/^REWRAP_ADMIN_TOKEN=//p' ~/rewrap-lab/lab.env)
export API=http://127.0.0.1:8090/api/v1
```
<!-- expect: The lab is running -->

Open http://127.0.0.1:8090 and sign in with the admin token it printed.
**Overview** shows the lab's own sample data.

### 6.2 Send the corpus scans to the server

```bash
for f in scan-files scan-endpoints scan-k8s scan-traffic scan-coverage scan-windows scan-libs scan-misuse scan-acme; do
  curl -sf -X POST -H "Authorization: Bearer $TOKEN" $API/scans/import --data-binary @$f.json >/dev/null && echo "imported $f"
done
```
<!-- expect: imported scan-acme -->

- **Overview**: the totals jump (about 180 findings), the score drops, and
  the top risks are the corpus's.
- **Inventory**: filter by risk, search `k8s://`, `adcs://` or `libcrypto`;
  each finding says how to fix it.
- **Traffic**: the post-quantum share of the two log reports together
  (56.5% of 331 connections: the three days of coverage logs and the
  Zeek and firewall logs of 2.6), by day, `10.20.4.0/24` as a path that may drop the larger handshake with its
  `pqcheck` command, and services lowest share first.

### 6.3 The corpus's applications, owners and supplier

```bash
curl -sf -X PUT -H "Authorization: Bearer $TOKEN" $API/ee/plan/config --data-binary @$C/plan/plan.json >/dev/null
curl -sf -X POST -H "Authorization: Bearer $TOKEN" "$API/ee/plan/cbom?vendor=acme" --data-binary @$C/cbom/acme-gateway.cdx.json >/dev/null
curl -sf -H "Authorization: Bearer $TOKEN" $API/ee/plan | jq '.systems | length'
```
<!-- expect: ^[0-9]+$ -->

This replaces the lab's own planning file (6.9 puts it back).

- **Plan**: five applications with owners, target dates and progress; the
  exception EX-12; suppliers Acme (planned) and Globex (unknown); the
  board report, CSV and federal inventory buttons.
- **Compliance**: NIST and other frameworks mapped to the evidence;
  "Download CBOM".
- **Agility drill**: run the quantum scenario; the agility score and the
  work per application. Try "A flaw in a cryptographic library" with
  OpenSSL.
- **Trends**: one day of data so far: it fills as scans repeat.

### 6.4 Tickets in the test Jira, from the browser

On **Plan**, choose "Connect Jira or ServiceNow" and enter:

- the test Jira's address, http://127.0.0.1:18300;
- project `SEC` and email `bot@example.com`;
- the API token: the `JIRA_TOKEN` line in `~/rewrap-lab/lab.env`.

Then "Sync now". Or from the command line:

```bash
export REWRAP_JIRA_EMAIL=bot@example.com
export REWRAP_JIRA_TOKEN=$(sed -n 's/^JIRA_TOKEN=//p' ~/rewrap-lab/lab.env)
rewrap tickets sync --plan $C/plan/plan.json --jira http://127.0.0.1:18300 --project SEC scan-files.json scan-endpoints.json scan-k8s.json
rewrap tickets sync --plan $C/plan/plan.json --jira http://127.0.0.1:18300 --project SEC --apply scan-files.json scan-endpoints.json scan-k8s.json
rewrap tickets sync --plan $C/plan/plan.json --jira http://127.0.0.1:18300 --project SEC --apply scan-files.json scan-endpoints.json scan-k8s.json
```
<!-- expect: Nothing to change -->

The first shows what it would do, the second opens one ticket per
application at risk, the third changes nothing. Open
http://127.0.0.1:18300/board to see them.

### 6.5 An agent that watches the corpus's AI agents

On **Agents**, register an agent named `corpus-laptop` and copy its token
into `corpus-agent.token`. Or:

```bash
curl -sf -X POST -H "Authorization: Bearer $TOKEN" $API/agents -d '{"name":"corpus-laptop"}' | jq -r .token > corpus-agent.token
cat > corpus-agent.json <<J
{"server": "http://127.0.0.1:8090",
 "sources": ["$C/agents/homes"],
 "state_dir": "$HOME/rewrap-test/corpus-agent-state",
 "poll_interval": "3s",
 "agentwatch": {"enabled": true, "interval": "1m", "logs": true, "alert_interval": "1m",
   "families_file": "$C/agents/families.json",
   "homes": ["ana=$C/agents/homes/ana", "ben=$C/agents/homes/ben", "cara=$C/agents/homes/cara"]}}
J
curl -sf -X PUT -H "Authorization: Bearer $TOKEN" $API/ee/agentwatch/policy --data-binary @$C/agents/policy.json >/dev/null
REWRAP_AGENT_TOKEN=$(cat corpus-agent.token) rewrap-agent --config corpus-agent.json > corpus-agent.log 2>&1 &
sleep 10; curl -sf -H "Authorization: Bearer $TOKEN" $API/ee/agentwatch | jq '.totals.agents'
```
<!-- expect: ^[0-9]+$ -->

- **Agents**: `corpus-laptop` online, next to the lab's agent.
- **AI agents**: about nine agents on two machines; the tiles count bypass,
  keys in reach, plain-text credentials and unowned agents; by owner; each
  agent's violations. "Preview tickets" and "File tickets" open one per
  owner in the test Jira.

### 6.6 Alerts

On **AI agents**, under Alerts, set the webhook to
`http://127.0.0.1:18300/hooks/corpus` (the test Jira collects webhooks),
from `high`, and choose "Save channels". Under the buttons it says
"Saved: sending to webhook, from high up" (or "Not saved" and why). Then
"Send test alert": "Test alert sent". Or:

```bash
curl -sf -X PUT -H "Authorization: Bearer $TOKEN" $API/ee/agentwatch/alerts \
  -d '{"webhook_url":"http://127.0.0.1:18300/hooks/corpus","min_severity":"high"}' >/dev/null
curl -sf -X POST -H "Authorization: Bearer $TOKEN" $API/ee/agentwatch/alerts/test | jq -r .ok
```
<!-- expect: true -->

Either way, check the server has the webhook (the address itself is never
shown again):

```bash
curl -sf -H "Authorization: Bearer $TOKEN" $API/ee/agentwatch/alerts | jq .webhook
```
<!-- expect: ^true$ -->

Now make Claude Code touch a protected file it has not touched yet, and
wait for the alert (up to two minutes):

```bash
A=$C/agents/homes/ana
printf '{"type":"assistant","timestamp":"%s","cwd":"%s","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"%s/.aws/credentials"}}]}}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$A" "$A" >> $A/.claude/projects/-payments/session-1.jsonl
for i in $(seq 40); do
  curl -sf http://127.0.0.1:18300/hooks/corpus | jq -e '[.[] | select(.alert.message // "" | contains(".aws/credentials")) | select(.alert.rule == "protected-touched")] | length > 0' >/dev/null && { echo "alert received"; break; }
  sleep 3
done
```
<!-- expect: alert received -->

Any file in a protected path counts, not only keys: `~/.ssh/known_hosts`
is not a key, but `~/.ssh/**` is protected.

```bash
printf '{"type":"assistant","timestamp":"%s","cwd":"%s","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"%s/.ssh/known_hosts"}}]}}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$A" "$A" >> $A/.claude/projects/-payments/session-1.jsonl
for i in $(seq 40); do
  curl -sf http://127.0.0.1:18300/hooks/corpus | jq -e '[.[] | select(.alert.message // "" | contains("known_hosts")) | select(.alert.rule == "protected-touched")] | length > 0' >/dev/null && { echo "alert received"; break; }
  sleep 3
done
```
<!-- expect: alert received -->

- **AI agents**, "Recent alerts": the critical `protected-touched` alerts
  for `.aws/credentials` and `.ssh/known_hosts`.
- **Audit log**: `agentwatch.alert` entries, the scan imports, the plan
  and policy changes, the tickets; "chain verified" at the top. The
  webhook URL appears nowhere.

### 6.7 The rest of the pages

- **Jobs**: start a scan of `corpus-laptop`'s folder; it finishes in a few
  seconds and updates Inventory.
- **Policies**: the encryption policies and which is the default.
- **Users** and **API tokens**: empty until someone signs in with single
  sign-on (`docs/control-plane.md`).

### 6.8 The lab's own test

```bash
cd ~/src/rewrap && scripts/local-lab.sh check; cd ~/rewrap-test
```
<!-- skip -->

The lab's eight-step end-to-end test. Run it before 6.3 or after 6.9: it
expects the lab's own planning file.

### 6.9 Put the lab back

```bash
kill %1 2>/dev/null || pkill -f "rewrap-agent --config corpus-agent.json" || true
cd ~/src/rewrap && scripts/local-lab.sh reset && cd ~/rewrap-test
```
<!-- skip -->

`reset` deletes the lab; `up` starts a fresh one.

## 7. Optional: needs the internet, Docker, Windows or a cloud account

None of these run in the test script; each only reads.

```bash
rewrap index --list $C/index/sites.txt --out index    # the Quantum Readiness Index of public sites
rewrap up --scan $C/files                             # server, PostgreSQL and an agent with Docker
rewrap windows                                        # on Windows: the certificate stores
rewrap aws --region us-east-1                         # with read-only AWS credentials
rewrap azure --subscription SUBSCRIPTION_ID           # with read-only Azure credentials
rewrap gcp --project PROJECT_ID                       # with read-only Google Cloud credentials
rewrap k8s --context YOUR_CONTEXT                     # a real cluster from your kubeconfig
```
<!-- skip -->

## 8. Clean up

Stop `serve` with Ctrl-C in the second terminal, then:

```bash
rm -rf ~/rewrap-corpus ~/rewrap-test
```
<!-- skip -->
