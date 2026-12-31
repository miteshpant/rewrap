# Binaries: finder, scanner, remediator, agentwatch

Rewrap's command line is built from one source tree into separate binaries,
so a security team can approve the parts that only read on their own, and
deploy the part that holds keys to fewer machines.

| Binary | What it does | What it may touch |
| --- | --- | --- |
| `rewrap-finder` | Lists what should be scanned, as a source list: AWS, Azure and Google Cloud accounts, Kubernetes contexts, servers seen in traffic logs, what a CMDB export names, and (when asked) services in IP ranges | Reads the records and cloud APIs it is pointed at. Writes its source list. Connects to nothing it lists, except the addresses of a `--range` you ask it to probe. |
| `rewrap-scanner` | Finds and rates cryptography: files and S3, databases, code, TLS and SSH endpoints, cloud accounts, Kubernetes, Windows, traffic logs, libraries in software | Reads only. Writes its own report. Holds no keys. |
| `rewrap-remediator` | Upgrades it: re-encrypts files, reissues certificates, prints server settings, signs | The keys you give it, and write access to what it upgrades |
| `rewrap-agentwatch` | Finds the AI agents on a machine: who has them, which run, which MCP servers they start ([agentwatch.md](agentwatch.md)) | Reads agent configuration files and the process list. Keeps metadata only: no arguments, secret values or prompts. Changes nothing. |
| `rewrap` | Every command of the others, plus planning (`board`, `owners`, `tickets`), `up` and `index` | Everything above |

**Tested: the finder and scanner write nothing but their output.**
`scripts/test-writes-nothing.sh`, run in CI, scans a planted folder (keys,
an archive, a compressed file, a symlink out of the folder, a named pipe,
unreadable and read-only files) with both programs, traced with `strace`.
No file is opened for writing, created, renamed, removed or re-moded
anywhere but the output folder, and the scanned data, `HOME` and `TMPDIR`
are unchanged. A planted writer checks that the test can see a write. What each program reads, connects to and
sends is on one page for security reviewers: [security-review.md](security-review.md).

`rewrap` stays the all-in-one binary for individual users, demos and existing
scripts: no command changes. The finder and scanner meet in a source list
([spec/SOURCES-v1.md](https://github.com/miteshpant/rewrap/blob/main/spec/SOURCES-v1.md)),
which you can also write by hand or export from an inventory you already
keep.

## Commands in each

| | `rewrap-finder` | `rewrap-scanner` | `rewrap-remediator` | `rewrap` |
| --- | :---: | :---: | :---: | :---: |
| `agents` (only in `rewrap-agentwatch` and `rewrap`) | no | no | no | yes |
| `discover`, `reconcile` | yes | no | no | yes |
| `scan`, `report`, `import-cbom`, `libs`, `misuse` (report only) | no | yes | no | yes |
| `aws`, `azure`, `gcp`, `k8s`, `windows`, `traffic` | no | yes | no | yes |
| `plan`, `migrate`, `pgp`, `age`, `cms`, `cert`, `remediate` | no | no | yes | yes |
| `keygen`, `keys`, `encrypt`, `decrypt`, `sign`, `demo` | no | no | yes | yes |
| `inspect`, `verify`, `policies`, `pqcheck` | no | yes | yes | yes |
| `version` | yes | yes | yes | yes |
| `misuse --fix` | no | no | no | yes |
| `board`, `owners`, `tickets`, `up`, `index` | no | no | no | yes |

A command that belongs to another binary is refused as unknown, with that
binary's help.

## The boundary is checked, not promised

On every change, CI (`make split`):

- runs each binary's tests, which check that it has exactly its own commands
  and that `rewrap-scanner misuse` cannot rewrite code;
- fails if `rewrap-scanner` or `rewrap-finder` links any package that re-encrypts or replaces
  data (`pkg/migrate`, `pkg/agex`, `pkg/cmsx`, `pkg/zipx`), reissues
  certificates (`pkg/certlife`), wraps keys with a KMS or HSM (`pkg/kms`,
  `ee/`), creates OpenPGP keys (`pkg/pgp`) or writes tickets
  (`pkg/tickets`) (`scripts/check-split.sh`);
- fails if `rewrap-agentwatch` links any of those, or any scanner or server
  code: it reads agent configurations and the process list, nothing else.

The scanner's cloud inventory gets its read-only tokens from
`pkg/cloudauth`, which holds no keys.

## Getting them

Each release has an archive per binary and platform, built reproducibly and
signed like the rest:

```
rewrap_<version>_<os>_<arch>             rewrap, rewrap-server, rewrap-agent
rewrap-finder_<version>_<os>_<arch>      rewrap-finder
rewrap-scanner_<version>_<os>_<arch>     rewrap-scanner
rewrap-remediator_<version>_<os>_<arch>  rewrap-remediator
rewrap-agentwatch_<version>_<os>_<arch>  rewrap-agentwatch (from v0.8.6)
```

From source:

```bash
go build -tags rewrap_scanner -o rewrap-scanner ./cmd/rewrap
```

```bash
go build -tags rewrap_remediator -o rewrap-remediator ./cmd/rewrap
```

```bash
go build -tags rewrap_finder -o rewrap-finder ./cmd/rewrap
```

```bash
go build -tags rewrap_agentwatch -o rewrap-agentwatch ./cmd/rewrap
```

`make build` builds all five into `bin/`.

With Homebrew, each binary is its own formula (rewrap-agentwatch from
v0.8.6), and `rewrap` installs all
five. A machine has either `rewrap` or the separate formulas: Homebrew
refuses to install both, since they hold the same binaries.

```bash
brew install miteshpant/tap/rewrap-scanner     # the read-only scanner, and nothing else
brew install miteshpant/tap/rewrap             # rewrap, the server, the agent and the four binaries
```

Each also has its own container image, signed with Sigstore and built for
amd64 and arm64, holding that one program and nothing else (checked in CI):

```bash
docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap-scanner scan /data
```

| Image | Holds |
| --- | --- |
| `ghcr.io/miteshpant/rewrap` | `rewrap`, `rewrap-server`, `rewrap-agent` |
| `ghcr.io/miteshpant/rewrap-finder` | `rewrap-finder` |
| `ghcr.io/miteshpant/rewrap-scanner` | `rewrap-scanner` |
| `ghcr.io/miteshpant/rewrap-remediator` | `rewrap-remediator` |
| `ghcr.io/miteshpant/rewrap-agentwatch` | `rewrap-agentwatch` (from v0.8.6; mount the home folders it should read) |

Linux packages and the Windows installer still carry the all-in-one `rewrap`
only.

## Finding what to scan

```bash
rewrap-finder discover --path /srv/share --kubernetes --traffic /var/log/zeek --cmdb cmdb.csv -o sources.json
```

`--path` adds a local folder or share. `--kubernetes` adds one `k8s` source per context of the kubeconfig
(kubectl's, or `--kubeconfig`; `--context` limits it to the contexts
named). Each source records its cluster and API server as labels, and the
kubeconfig file when one was named, so the scanner uses the same one. No
credential from the kubeconfig is copied into the list.

`--traffic <logs>` reads Zeek `ssl.log` and `ssh.log` and firewall TLS or
decryption logs exported as CSV (PAN-OS included), and adds every TLS and
SSH server they show connections to, whether or not anyone listed it, with
how many connections and clients it had and how many used a post-quantum
key exchange (`observed_*` labels). The logs themselves are added as a
`logs` source, so the scanner also reports what those connections
negotiated. Nothing is contacted.

`--cmdb <export>` reads a CMDB or spreadsheet export (CSV, or ServiceNow
JSON) the way `rewrap owners import` does, matching column names loosely,
and adds what it names with its application as `system` and its owner (or
support group) as `owner`: buckets become `s3` sources, database, TLS and
SSH URLs become sources of their type, and each host becomes one source per
`--host-ports` entry (`tls:443` by default; `tls:443,ssh:22` adds SSH),
since a CMDB says a machine exists, not which ports it serves. Local paths,
wildcards, retired rows and rows without an application are skipped and
counted in the summary, never guessed. A host that is both in the CMDB and
in the traffic logs is one source carrying both, so the list shows what is
in use and who owns it. A source found by
more than one discovery is listed once, with every discovery in `found_by`.

### AWS

```bash
rewrap-finder discover --aws-organization --dns -o sources.json
```

`--aws` covers the account the credentials belong to (the SDK's usual
chain: environment, profile, SSO or instance role). `--aws-organization`
lists every active account of the organization (run it with credentials
for the management account or a delegated administrator) and assumes a
read-only role in each member account: `RewrapReadOnly` unless
`--aws-role` names another. `--aws-account` and `--aws-region` narrow it;
by default every region enabled in each account is covered.

For each account and region it adds:

- an `aws` source, which the scanner reads for KMS keys, certificates and
  TLS policies (in a member account, through the same role, recorded in the
  `role-arn` label);
- every S3 bucket;
- every RDS instance and Aurora cluster endpoint running PostgreSQL or
  MySQL/MariaDB (other engines are counted in a note);
- the TLS host names of load balancer listeners, API Gateway custom domains
  and CloudFront distributions, aliases included;
- with `--dns`, every Route 53 `A`, `AAAA` and `CNAME` record name, as a
  TLS endpoint on port 443: names nobody listed. Wildcards are counted, not
  listed.

A missing permission hides only that part and is named in the summary. The
calls are all list and describe calls; the member-account role needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ec2:DescribeRegions", "s3:ListAllMyBuckets",
      "rds:DescribeDBInstances", "rds:DescribeDBClusters",
      "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeListeners",
      "elasticloadbalancing:DescribeSSLPolicies", "elasticloadbalancing:DescribeLoadBalancerPolicies",
      "apigateway:GET", "cloudfront:ListDistributions", "acm:ListCertificates",
      "kms:ListKeys", "kms:DescribeKey",
      "route53:ListHostedZones", "route53:ListResourceRecordSets"
    ],
    "Resource": "*"
  }]
}
```

The scanner uses the same role for the account's `aws` sources. A database
found this way has no user or password in its location; until a credential
reference is added, the scanner still checks its connection's TLS, which
needs none.

### Azure and Google Cloud

```bash
rewrap-finder discover --azure-management-group corp --gcp-parent organizations/123456 -o sources.json
```

`--azure` adds every subscription the identity can read (or those under
`--azure-management-group`, or `--azure-subscription`), each as an `azure`
source the scanner reads for Key Vaults and Application Gateways, plus every
PostgreSQL and MySQL flexible server, every web app host name and every
host name an Application Gateway serves over HTTPS (wildcard listeners name
no host and are left out). It needs
Reader on the subscriptions or the management group; the token comes from
`AZURE_MANAGEMENT_TOKEN` or the machine's managed identity.

`--gcp` adds every active project the identity can read (or those under
`--gcp-parent organizations/ID` or `folders/ID`, or `--gcp-project`), each
as a `gcp` source the scanner reads for Cloud KMS and SSL policies, plus the
address of every Cloud SQL PostgreSQL and MySQL instance. It needs
`roles/browser` on the organization or folder and `roles/cloudsql.viewer`;
the token comes from `GOOGLE_OAUTH_ACCESS_TOKEN` or the metadata server.

Azure storage accounts and Cloud Storage buckets are counted in a note, not
listed: the scanner does not read Azure Blob or Google Cloud Storage yet.

### IP ranges

```bash
rewrap-finder discover --range 10.20.0.0/16 --range-ports tls:443,tls:8443,ssh:22 --rate 50 -o sources.json
```

`--range` finds TLS and SSH services on networks no inventory covers. It is
the one discovery that connects: for each address and port it opens a TCP
connection, sends nothing, listens for half a second, and closes it. A
server that sends an SSH banner is listed as `ssh://`, whatever port it is
on. A server that speaks first in another protocol (an SMTP or FTP greeting)
is not listed, and the skipped list says why. A port that stays silent, as
a TLS server does, is listed with the label `detected: open port only; TLS
not confirmed`: the scan of the source list then shows what it really is.
It runs only when asked, only
inside the ranges given, at most `--rate` attempts a second (100 by
default), and refuses range sets over `--max-hosts` addresses (65,536 by
default). Ask the network's owner before probing it: an intrusion detection
system will see the attempts.

### Sources nobody listed

No inventory is complete, so the finder starts from records that are hard
to hide from and grows outward:

- **Cloud organizations and DNS:** `--aws-organization`, Azure management
  groups, Google Cloud organizations, and `--dns` for every Route 53 name.
- **Certificate transparency:** `--ct-domain example.com` searches the
  public logs (through crt.sh) for every certificate ever issued under the
  domain, and adds each name as a TLS endpoint. Only the search service is
  contacted.
- **Traffic:** `--traffic` adds every server that clients actually use.
- **Leads from scans:** `--from-scan scan.json` adds the host names the
  certificates an earlier scan found were issued for, and, from a
  `rewrap k8s` scan, the hosts each Kubernetes Ingress serves over TLS. Run
  discovery, scan, and discover again from the scan, and the estate is
  uncovered step by step.
- **IP ranges**, when asked (`--range`).

Then compare the result with the CMDB:

```bash
rewrap-finder reconcile --cmdb cmdb.csv -o reconcile.json sources.json
```

It reports how many of the hosts and buckets the CMDB names were found by a
discovery other than the CMDB itself (its coverage), what discovery found
that the CMDB does not name (shadow IT), and what the CMDB names that
nothing found (stale records or blind spots). Assets are machines and
buckets, not names: a row's host name, FQDN and IP address count as one
machine, found if discovery found it by any of them (`db01` matches
`db01.corp.example.com`). A coverage figure is the
honest answer to "did you find everything": no tool does, and the figure
shows the gap closing.

## Who scans what

An agent scans only what its own configuration lists, so a compromised
server cannot point it anywhere new. Routing therefore happens offline:
`assign` splits a source list into one list per agent, by what each agent
can reach.

```json
{"agents": [
  {"name": "dc-east-db", "labels": {"zone": "dc-east"}, "types": ["postgres", "mysql"]},
  {"name": "dc-east",    "labels": {"zone": "dc-east"}},
  {"name": "aws-prod",   "labels": {"account": "123456789012"}}
]}
```

```bash
rewrap-finder assign --agents agents.json --dir lists sources.json
```

A source goes to the first agent (in file order) whose labels all match the
source's labels and whose `types`, if given, include the source's type;
`--all` gives it to every agent that matches. An agent must name labels or
types, so none silently takes everything. Agents scan paths, repositories,
S3, PostgreSQL, MySQL, TLS and SSH; accounts, clusters, logs and images, and
sources no agent reaches, go to `unassigned.json` for `rewrap-scanner`, so
no agent may be named `unassigned`, and two agent names may not differ only
in upper and lower case.

Install each list on its agent, `"source_lists": ["dc-east.json"]` in
`agent.json` ([control plane](control-plane.md)). Discovery labels sources
with what it knows (`account`, `region`, `cluster`, `subscription`,
`project`); add your own, such as `zone`, before assigning.

## Each program's options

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
([Crypto-agility drill](drill.md)). It reads only.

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
| `--policy FILE`, `--fail-on SEVERITY` | check agents against your policy (default: the built-in baseline) and exit 3 on violations at or above `low`, `medium`, `high` or `critical` ([details](agentwatch.md#are-they-allowed)) |
| `--logs`, `--logs-since 30d` | opt-in: read Claude Code's and Codex's own session logs for keys and credential files they touched; keeps tool, path and time only ([details](agentwatch.md#what-they-touched-from-their-own-logs-opt-in)) |
| `--people FILE`, `--config plan.json` | who owns each agent: OS accounts to people, and the planning file's systems and owners ([details](agentwatch.md#who-owns-them)) |
| `--format json`, `-o FILE` | save the report |
| `--no-processes` | installed agents only, without the process list |
| `--families` | list the agents it recognizes |
| `--no-sweep` | skip looking through home folders for project MCP files (`.mcp.json`, a repository's `.cursor/mcp.json`) outside the agents' own folders ([details](agentwatch.md#mcp-configurations-anywhere-in-the-home)) |
| `--families-file FILE` | add your own agents (in-house or new tools) by executable, command-line marker and config path ([details](agentwatch.md#agents-it-does-not-know-yet-custom-families)) |

It lists each agent with its user, whether it runs, its version and the MCP
servers it starts (with the names of the environment variables they get,
never the values), and what it may do: whether it asks before acting or
runs in a bypass mode, whether it can run shell commands, its sandbox, and
the extra folders it is given ([details](agentwatch.md#what-each-agent-may-do)).
It then shows which keys and credential files each agent can read (from a
scan given with `--with`, and well-known files such as `~/.ssh/id_*` and
`~/.aws/credentials`), and credentials written in plain text into agent and
MCP configs, by name only ([details](agentwatch.md#which-secrets-they-can-reach)).
It also reports **possible AI agents it does not recognize** (an MCP server
no known agent started, a new agent tool, a program holding an AI provider's
API key) so they can be classified with a families file
([details](agentwatch.md#possible-ai-agents-it-does-not-recognize)).
**Protected resources and alerts:** list what must never be touched
(`"protected_paths": ["/srv/keys/**"]` in the policy); an agent that can
reach one, or whose log shows it touched one, raises an alert within about
two minutes, to your SIEM, a webhook or Slack
([details](agentwatch.md#protected-resources-and-alerts)).
**Prevention:** `rewrap-agentwatch enforce` turns the protected paths into
each agent's own deny settings (Claude Code managed settings, Cursor,
VS Code, Codex, Gemini CLI) to deploy with MDM, and says plainly what each
agent's controls can and cannot block ([details](agentwatch.md#prevention-each-agents-own-deny-rules)).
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
ServiceNow, and a JSON export ([details](agentwatch.md#in-the-control-plane)).

![The AI agents page in the control plane](assets/ai-agents.png)

## In the web UI

The control plane (`rewrap-server`) works the same whichever programs you
use: it shows what agents and uploads report. Scanning works with every
agent; planning and migrating only through an agent whose own `agent.json`
sets `allow_migrate`. On **Jobs**, the Migrate choice is greyed out for a
scan-only agent, and the server refuses such a job anyway. Discovery runs
outside the server, with `rewrap-finder`; lists installed on agents
(`source_lists`) appear as those agents' sources.

![New job: Migrate is greyed out for a scan-only agent](assets/ui-scan-only-agent.png)

## Scanning a source list

```bash
rewrap-scanner scan --sources sources.json -o report.html
```

Each source is scanned by its type; findings carry the source's `id` and
`system` as the `source_id` and `system` labels. A source the command does
not scan yet (for example an `aws` account, which `rewrap-scanner aws`
scans) is listed in the report's errors with the command to use, so the
result is never marked complete when part of the list was skipped. Database
passwords are named by reference (`"credential": "env:PAYROLL_DB_PASSWORD"`)
and never appear in the list, the report or an error.
