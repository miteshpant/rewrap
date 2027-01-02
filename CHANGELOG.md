# Changelog

All notable changes to Rewrap. Dates are release dates.

## v0.9.9

An MCP server, so AI coding agents can ask Rewrap where the
quantum-vulnerable cryptography is. `rewrap-scanner mcp` runs on your
machine over standard input and output: nothing to host, nothing
uploaded. Its tools (scan, libs, misuse, drill and explain) run Rewrap's
own read-only commands.

### Added
- **`rewrap-scanner mcp`** (also `rewrap mcp`, [docs](docs/mcp.md)): an
  MCP server for Claude Code, Cursor, Codex and other agents. It reads only
  inside `--root` (a path outside is refused before it is looked up, and
  so is a symbolic link that leads out), makes no network connection
  unless started with `--network`, and refuses flag-like targets and
  unknown arguments, so no call can make a command write a file.
- `explain` answers whether NIST's schedule of December 30, 2026
  disallows an algorithm after 2027.

### Testing
- The `strace` write test now also runs a whole MCP session, so the
  scanner's "writes nothing" claim covers the MCP server too. The MCP
  Inspector lists and calls every tool.

## v0.9.8

NIST's schedule of December 30, 2026. NIST brought its dates forward:
elliptic curves smaller than 384 bits (P-256, X25519, Ed25519) are
deprecated now and disallowed after 2027, RSA and larger curves are
deprecated after 2028, and quantum-vulnerable public-key algorithms are
planned to be disallowed after 2032.

### Added
- **`rewrap drill --scenario nist-2027`**: what must change before NIST's
  2027 cutoff for curves under 384 bits, who owns it and how long it
  takes. Hybrids such as X25519MLKEM768, which NIST keeps allowed, are
  not retired.
- **Compliance control PQC-6** in the `nist-pqc` pack: fails on
  elliptic curves smaller than 384 bits, with the same exceptions.

### Changed
- The `nist-pqc` pack, the README and the docs cite NIST's new schedule
  in place of NIST IR 8547's 2030 and 2035. A `nist-pqc` report on the
  same data can now show one more failing control (PQC-6).
- The README says up front that Rewrap is free for internal use, with no
  sign-up.
- Dependencies: 16 Go module updates (mostly the AWS SDK), the golang
  base image of the containers, the TypeScript and Java SDKs'
  dependencies, and CI's GitHub Actions (checkout 7, setup-go and
  setup-python 7.1, upload-artifact 7, action-gh-release 3).
  THIRD_PARTY_NOTICES.md lists the new versions.

## v0.9.7

Fixes from testing 0.9.6 on a Mac, one command at a time. The lab restarts
what an upgrade changed; `migrate` says when it kept OpenPGP originals;
`rewrap board` shows real traffic; `rewrap-agent` counts the keys its own
scans found in an AI agent's reach, so the AI agents page agrees with the
command; work nobody owns no longer counts toward the agility score; and
wolfSSL and Mbed TLS are rated from their release notes. Two outputs
change for scripts: `inspect` writes `type` and `kid`, and a server
setting that offers post-quantum key exchange is now a finding at risk
none.

- `scripts/local-lab.sh up` restarts a server, agent or test Jira whose
  program changed since it started, so after an upgrade the lab no longer
  keeps serving the old version.
- `migrate` says when OpenPGP files were imported next to their originals:
  each such file's note reads "original kept", and a warning says the
  originals are still quantum-vulnerable (the next scan counts them) and
  names `--replace-original`.
- `rewrap board` has the Real traffic section when it is given a saved
  traffic scan, merged by the same rules as the control plane (it was
  silently left out).
- `rewrap-agent` counts the keys its own scans found in an AI agent's
  reach, as `rewrap-agentwatch agents --with` does: the AI agents page no
  longer misses keys outside the well-known credential files.
- The drill's agility score no longer counts work no system claims as
  ready: nobody owns it yet. A drill whose affected findings are all
  unassigned scores 0, not 100, and says why.
- The rehearsal summary's counts add up: findings tried but not applicable
  are counted as skipped, and the stored-data line says the files were
  copied into the sandbox (there can be more files than findings).
- `rewrap libs` rates wolfSSL and Mbed TLS from the capability matrix
  instead of "support unknown": wolfSSL has hybrid ML-KEM TLS key exchange
  since 5.8.0 (ML-KEM on by default since 5.9.1); no Mbed TLS release has
  ML-KEM yet (checked through 4.3.0).
- A server configuration that offers post-quantum key exchange is reported
  at risk none ("offers X25519MLKEM768"), so fixed files stay in the
  inventory instead of the scan saying "0 with cryptography".
- Hints name the program you ran: the coverage report's `pqcheck` command
  and `remediate`'s Verify lines say `rewrap-scanner pqcheck` from
  `rewrap-scanner`, and `rewrap-scanner scan` from a program without `scan`.
- `report` says "Converted the scan of" and `import-cbom` says "Imported",
  not "Scanned": neither scans anything.
- `k8s` lists findings riskiest first, as every other scan does.
- The in-place migration warning no longer says Rewrap "does not decrypt"
  a format it has just decrypted to migrate: it opens such files only to
  migrate them and has no command to decrypt them for you.
- The migration guide explains in one place which migrations keep the
  originals (OpenPGP to RWP) and which replace them (an upgrade in the
  same format), and why.
- `encrypt -o file` says what it wrote and with which policy (nothing is
  added when the encrypted data goes to standard output).
- `inspect` writes each recipient's `type` and `kid` in lower case, like
  its other keys and the RWP header (they were `Type` and `KID`; a script
  that read those names needs the new ones).
- `tickets sync --apply` ends with what it did ("jira: 4 created."), as the
  dry run ends with what it would do.
- The web UI wraps long locations after a `/` instead of in the middle of
  a word (Inventory, Overview, Jobs, Agents, Plan, Audit log).
- The AI agents page counts computers, not reports: two agents on one
  computer are one machine.
- `discover --range` says "tried 1 address", not "1 addresses".
- `assign` says clearly why a source is unassigned and what to do with it.
- The traffic summary says "traffic logs in 4 locations: 4 log files" instead of "4 log locations: 4 log files".
- `misuse` says "for misuse in Go, Python and Java: 1 source file", not "1 source file (Go, Python, Java)".
- ZIP migration notes say "(was ZipCrypto)" for one entry and "(before: ...)" for several.
- `fix` says "fixed (by rules)" for each file, not "fixed rules".
- The audit log says "1 finding" for an import of one finding.
- `corpus serve` names the endpoint behind the middlebox instead of "the endpoint above it".
- The testing guide gives the counts the commands print and says `~/src/rewrap` stands for your clone.

## v0.9.6

How much real traffic is post-quantum, and evidence that cannot be gamed.
`rewrap traffic --coverage` reads Zeek, firewall and proxy access logs and
reports the share of connections that used a post-quantum key exchange, per
service, client network and day, with the network paths that may drop the
larger handshake; the web UI's Traffic page, the board report and tickets
show it, and `--min-share` gates CI on it. `rewrap demo` writes sample logs
to try it in a minute. Three adversarial reviews hardened the merge of
uploaded traffic reports so one source cannot raise another's figures.
Also: an operator's import can no longer make an agent's finding look
fixed; source code in tests is listed but not scored; a CI test proves the
finder and scanner write nothing outside their output, with a one-page note
for security reviewers; source lists get published test vectors; and the
web UI pages large inventories and audit logs.

### Added

- **Test vectors for source lists** (`spec/vectors/sources-v1.json`):
  documents a reader must accept or reject, so another tool can check its
  source lists against the spec. The reference reader passes them all. [D12]
- The source-list reader matches member names exactly and rejects a member
  given twice: `LOCATION` no longer overrides `location`, so the list a
  reviewer reads is the list scanned. The spec says so and states every
  limit the reader enforces; the vectors grow to 49. [PF-7]
- **A catalog in the README.** "What Rewrap does" lists every capability
  with the program that has it, its command and its guide; a test fails
  when a command is missing from it.
- **The every-command test runs each command in its own program.**
  `REWRAP_SPLIT=1 scripts/test-every-command.sh` sends each step to the
  program that ships the command (rewrap-finder, rewrap-scanner,
  rewrap-remediator, rewrap-agentwatch; rewrap only for its own), checks
  that each program refuses the others' commands, and lists which
  program ran what. The walkthrough gained a `rewrap fix` step.

- **A video tour of the web UI.** The README's "See it" links to a
  [6-minute tour on YouTube](https://youtu.be/yU3ZaLrTe1Y) of every page
  on v0.9.5, recorded on sample data.
- `scripts/test-every-command.sh` can keep its lab running
  (`REWRAP_KEEP=1`) in a fixed folder (`REWRAP_WORK=/srv/example`), to
  look around or record.
- **Container Image Index.** A weekly public scorecard of which popular
  container images ship a cryptographic library that can do post-quantum
  TLS: widely used official images at their latest tag
  (`index/images.txt`), and older tags people commonly pin (`index/images-pinned.txt`), read
  with `rewrap libs`. Published at
  https://miteshpant.github.io/rewrap/container-index/.
- **README: "For a small team: five minutes".** Scan, fix and keep it
  fixed in one repository, with no server, before the team features.
- **The Quantum Readiness Index adds every U.S. federal `.gov` domain**,
  from CISA's list, as its own sector.
- **`rewrap traffic` reads proxy access logs.** JSON or `key=value` lines,
  such as nginx logging `$ssl_curve` (docs/traffic.md has the log format),
  give the same per-endpoint post-quantum counts as Zeek and firewall logs.
  A new `--fields` file names fields a log calls something else.
- **Traffic coverage.** `rewrap traffic`'s JSON report has a new
  `traffic_coverage` section: post-quantum, classical, unknown, resumed and
  failed connections overall, per service, per client network (IPv4 /24,
  IPv6 /64, so no single address is kept) and per day.
- **`rewrap traffic --coverage`** reports the post-quantum share of real
  connections: overall, the services with the lowest share, the client
  networks that never used a post-quantum key exchange, and per day, as text,
  JSON or CSV. `--since` shows the change in points since an earlier JSON
  report.
- **Paths that may drop the post-quantum handshake.** `rewrap traffic`
  flags client networks whose handshakes to a service fail while other
  networks reach it with a post-quantum key exchange (high confidence when
  classical handshakes from there work), with the `rewrap pqcheck` command
  to confirm it from that network: in the coverage report, the JSON
  (`suspect_paths`) and a `suspect_paths` label on the endpoint's finding.
- **`pqcheck --sources found.json`** tests every TLS endpoint in a source
  list, such as the load balancers, gateways and Ingress hosts discovery
  found in cloud inventory, whose real handshake the cloud scans did not try.
- `rewrap-finder discover --azure` also lists the host names Azure
  Application Gateways serve over HTTPS, and `--from-scan` adds the hosts
  each Kubernetes Ingress serves over TLS (from a `rewrap k8s` scan).
- **Traffic page** in the web UI and `GET /api/v1/traffic`: the post-quantum
  share of real connections across every log source, by day, with suspect
  paths and their `pqcheck` command, services lowest share first and client
  networks that never used it. Uploaded coverage is kept only when its
  totals add up.
- **Traffic by application.** With a migration plan, the Traffic page lists
  the post-quantum share per application, with its owner and paths to check
  (`GET /api/v1/ee/traffic/applications`), and the board report has a **Real
  traffic** section.
- **Traffic events for the SIEM.** A newer scan of a log source writes
  `traffic.share_dropped` (share down 5 points or more), `traffic.failures_rose`
  and `traffic.suspect_path` audit entries, which reach Splunk or Sentinel
  with the rest of the audit log. Application tickets also show the
  application's real-traffic share and paths to check.
- Traffic coverage from different log sources is merged per service from
  the most cautious report, so one upload cannot raise another source's
  figures or count the same logs twice, and every part of an uploaded
  report is checked (no overflow, no rows that do not add up, suspect
  paths only between a network and a service of that report). The
  Traffic page lists each source's own figures. [HR-1]
- `traffic.path_broken` audit entries come only from an agent's own path
  check of its own `tls://` source, once when the verdict changes,
  attributed to the agent and cleaned of control characters. A
  `path_check` label in an imported scan, or on another location, no
  longer writes anything. [HR-2]
- A server name in traffic logs (chosen by the client) is used in a location
  only when it is a real host name, else the server address is; the
  suggested `rewrap pqcheck` command is built only for a plain
  `tls://host:port` and is rebuilt by the server, never taken from an
  upload, and text in audit entries and the terminal is cleaned of control
  characters. [HR-3]
- Key=value access logs whose lines run past 512 bytes (with a user agent,
  for example) are read as key=value instead of being refused as a CSV.
  [HR-4]
- Access logs: the TLS server name (`ssl_server_name`) wins over nginx's
  configured `server_name` (often `_`), and Logstash's `@version` is no
  longer read as the TLS version (`@timestamp` is read as the time). [HR-5]
- Client addresses with a port (Envoy's `ip:port`, `[v6]:port`) or a
  forwarded-for list are grouped by network (/24 or /64) like plain ones,
  so clients are not listed one by one and suspect paths are found. [HR-6]
- Log times outside 1990 to 2200 (`NaN`, `Inf`, `1e30`) are treated as
  missing instead of giving impossible dates. [HR-7]
- The server reads stored traffic coverage once per change to the inventory
  instead of on every Plan page, board report and Traffic page request.
  [HR-8]
- The same traffic report sent from two sources counts once (client
  networks and days included), and a source whose logs end more than 30
  days before the newest source's no longer counts; the Traffic page lists
  both as not counted. [HR-9]
- Access logs count connections, not requests, when they carry the
  connection number (nginx `$connection` or `$connection_requests`, a
  connection ID); otherwise the report, the JSON (`per_request`) and the
  Traffic page say how many requests were counted as handshakes. [HR-10]
- A ticket opened because real traffic was below target stays open while
  traffic data is missing (it no longer closes as "no findings at risk"),
  closes when traffic meets the target even for an application without
  scan evidence, and a reopen says traffic is still below target instead
  of "0 finding(s) are still at risk". [HR-11]
- `--min-share NaN`, and a NaN `traffic_min_share` or `min_pq_share` in the
  plan, are refused instead of silently passing. [HR-12]
- A person limited to some applications sees the count and dates of only
  the log sources that report their services. [HR-13]
- Past 5,000 services or client networks, the report says the rest are
  counted together as "other", the server accepts that row, and at most
  5,000 suspect paths are kept (the strongest leads); a report over the
  limits is refused with its reason instead of being cut silently. [HR-14]
- Imported algorithm names the classifier does not recognise keep the
  importer's own fields instead of becoming "unknown" at medium risk. [HR-15]
- Azure Application Gateway listeners are listed on their own frontend port
  (8443, for example), not always on 443. [HR-16]
- Overview: sources not assessed (nothing read, shown as "?") sort after
  the sources with findings at risk, not ahead of critical ones. [HR-17]
- The server refuses traffic coverage dated before 1990 or after tomorrow,
  and never measures staleness past its own clock, so a report dated in the
  future (or a log with a wrong clock) cannot make every other source look
  stale. [HR-18]
- Traffic coverage is merged per host from a single source, the most
  cautious, so another upload cannot add a port or a differently written
  address to a host someone else reports; services must be written as
  `tls://host:port` in lower case; client networks and days are added only
  from sources whose figures are used. [HR-19]
- A ticket opened for low post-quantum traffic also stays open when that
  application's own traffic disappears from the data (its log source went
  stale or was removed). [HR-20]
- `traffic.path_broken` fires whatever way the agent's job names the
  endpoint (`tls://host`, `https://host`, `host:port`), not only
  `tls://host:port`. [HR-21]
- Documented and pinned in a test: a report whose key exchange is not known
  hides another source's measured share for that host (it fails safe, below
  any target), because preferring a known share would let a forged report
  raise a host whose real logs do not record it. [HR-22]
- Server names in traffic logs count as host names only when they are real
  DNS names (labels of 1 to 63 characters, at least one letter) or IP
  addresses: `_`, `a..b`, `foo-` and all-digit names fall back to the
  server address. [HR-23]
- A forwarded-for list groups by its last entry, the address the proxy
  itself saw, not the first, which the client can write; client names with
  a port and IPv6 zones are grouped too. [HR-24]
- The merged count of connections counted per request comes only from the
  sources whose figures are used and never exceeds the connections. [HR-25]
- Overview: any assessed source scoring below 100 sorts with the sources at
  risk, ahead of not-assessed ones, whether or not its findings are
  quantum-vulnerable. [HR-26]
- The traffic source list shows an agent's current name after a rename
  (names are no longer cached with the coverage), and the guide says that
  on a large inventory new figures can take a few seconds to show. [HR-27]
- **Try traffic coverage in a minute.** `rewrap demo` also writes three days
  of sample Zeek logs (`rewrap-demo/logs`) with known numbers, including a
  branch network behind a middlebox. The test corpus has the same logs, and
  `corpus serve` runs a middlebox that drops large ClientHellos, so
  `rewrap pqcheck` shows a broken path for real (testing every command,
  steps 2.4 and 2.6).
- **Post-quantum share targets.** `rewrap traffic --min-share 80` exits 3 when
  under 80% of real connections used a post-quantum key exchange, or when
  the share is not known. In the plan, `traffic_min_share` (and an
  application's `min_pq_share`) set targets: the Traffic page and board
  report show them, and an application below its target gets a ticket even
  with no findings, closed once it reaches it.
- **Agent path check** (`"path_check": true`, off by default): an agent
  scanning a `tls://` source also runs the `pqcheck` path test from its own
  network; a broken path is on the finding (at least high) and in the audit
  log as `traffic.path_broken`.

### Fixed

- A source code finding's line is now its riskiest call (a quantum-vulnerable
  one first), not the first line naming any algorithm; a file that only
  names an algorithm, with no call using it, is labelled `operation: none`
  (a method reached through it, a constant passed to a call or set as a
  key attribute is a use; a compared or assigned constant is a name). [PF-5]
- Source code findings in test code no longer lower the score (keys and
  certificates still count wherever they are): they are still listed
  (labelled `test_code`) and counted in `test_code_by_risk`, in reports,
  the overview, the plan and trends. The label counts only on a test path,
  so an uploaded scan cannot exempt a real finding, and only the path below
  the scanned folder is judged (code checked out under `/srv/ab-testing` is
  not test code). [SCF-16, PF-4]
  Upgrade note: scans stored before this change have no test-code counts,
  so a source's score (and its trend) can rise once, on its first rescan.
  `--fail-on` still counts test code: it gates on findings, not the score.
  [PF-9]
- An operator's scan import can no longer make an agent's finding look
  fixed: an imported finding that rates a file as less at risk than an
  agent's newest scan of it is left out, and the import says so; the
  import's own summary is then set aside, so the dropped finding cannot
  come back through its claimed counts; another spelling of the same path
  (`//`, `./`, `../`, case) is the same file. [FND-7, PF-1, PF-2]
  The guide states what this rule does not do: an older agent scan of a
  wider source still holds a file at risk, and a lower-risk extra finding
  for an agent's file must come from the agent's scan. [PF-3]
- New test: `rewrap-finder` and `rewrap-scanner` write nothing outside their
  output file. A CI job traces both with `strace` on a planted folder and
  checks the scanned data, `HOME` and `TMPDIR` are unchanged; a one-page
  note for security reviewers (docs/security-review.md) lists what each
  reads, connects to, sends and writes. [D15]
- The write test checks every path a traced call names (resolved, so
  `out/../x` is outside), calls on descriptors, extended attributes and
  network connections, and plants six kinds of write to prove it sees each;
  CI fails if `strace` is missing. [PF-6]
- The upgrade test no longer fails on release day: it tests against the
  newest release whose archive and checksums are published, not "latest",
  whose files may still be uploading. If the two newest releases both lack
  the archive, it fails (the file names may have changed) instead of
  quietly testing an ever older release. [PF-8]
- Web UI: the Overview lists sources worst first (lowest score, then most
  critical findings) and 25 at a time, instead of every source
  alphabetically on one long page. [UI-1]
- Web UI: the Inventory shows its findings 50 at a time (highest risk
  first, as before); changing a filter starts again at the first page. [UI-2]
- Web UI: the Audit log shows 100 entries a page, newest first, with
  Newer and Older, instead of up to 1,000 at once. `GET /api/v1/audit`
  takes `limit` and `before` (an entry number) to page; without them it
  answers as before. [UI-3]
- A scan imported through the API that names its algorithms only
  (`{"name": "RSA-2048"}`) is now classified by the server on import: the
  kind, quantum-vulnerable verdict, risk and advice are filled in as the
  scanner would write them. Before, such findings counted on the Plan page
  but dropped out of the agility drill. What the importer did say is kept,
  and a finding is only ever marked more at risk, never less. Scans from
  `rewrap-scanner` were not affected. [UI-4]
- The agility drill and its board report now name the organization the
  way the Plan page does: the planning file's `organization`, or the name
  given in the setup guide when the planning file has none. Before, the
  drill read the planning file only, so the two pages could disagree. [UI-5]
- **The Quantum Readiness Index's results now reach its page.** Its weekly
  runs worked, but their data branch had been deleted, so the page still
  said no scan had been published. A missing data branch is now rebuilt
  from the earlier runs' artifacts, history included.
- **The Quantum Readiness Index trend compares like with like.** Adding
  every federal `.gov` site lowered the overall percentage although no
  site went backwards. The chart now draws one line per sector (the four
  largest), and earlier weeks' sector figures are filled in from the
  stored runs.
- **The Container Image Index no longer claims to list the most pulled
  images.** Docker Hub lets anonymous clients read only the first page of
  its listing, and ignores the request to sort it by pulls. The index
  refuses such a page rather than call it the most pulled, and the
  weekly run now uses its public list (`index/images.txt`); the pages
  say "widely used" instead of "most pulled".

### Changed

- The GitHub Action example pins v0.9.5.

## v0.9.5

The release before 1.0: Rewrap now fixes code and configuration as well
as stored data, and an adversarial review of every capability found 161
problems, 150 of them fixed here. `rewrap fix` changes server settings,
dependency files and, with a model you choose, source code, and only
offers a change that a verification gate has rebuilt, re-scanned and
tested; a model's tests run in a sandbox. `rewrap demo` now shows it: its
new `services` folder goes from 33 to 100. The review fixes close ways to
pass CI without evidence, to overwrite keys, to game the agility score,
to inject into ServiceNow queries and spreadsheets, to leak tokens from
agent configurations, and to fool the migration agent's checks. A few
results change on the same data (more findings, tickets closing later);
see Changed. Files and settings saved by earlier versions keep loading.

### Added

- **Server configurations and dependency files:** the scanner reports TLS
  server configurations (nginx, ingress-nginx, Apache, HAProxy, Envoy,
  Caddy) and OpenSSH `KexAlgorithms` that list no post-quantum key
  exchange, and `go.mod` below Go 1.24 and Bouncy Castle below 1.79 in
  Maven and Gradle builds, each with its file and line and how to fix it.
  Only explicit settings are reported; examples in documentation are not.
- Python `cryptography` pinned below 47.0.0, the first release with ML-KEM
  and ML-DSA, and a Node.js version whose bundled OpenSSL lacks ML-KEM
  (before 22.20.0 or 24.5.0, or any 23) are reported in `requirements`,
  `pyproject.toml`, `Pipfile`, `package.json`, `.nvmrc` and
  `.node-version`. The rules fixer raises simple pins and leaves ranges
  and upper bounds to a person. Both versions were checked against PyPI
  and nodejs.org.
- Go source with an explicit `tls.Config` `CurvePreferences` that leaves
  out `tls.X25519MLKEM768` is reported (Go 1.24's default prefers it).
- **Rules fixer** (`pkg/fix`): the smallest correct change for those
  configuration and dependency findings. It puts the hybrid group first
  and keeps the classical fallback, raises `go.mod` to 1.24 and Bouncy
  Castle to 1.79, then re-scans its own result.
- **`rewrap fix`** ([docs](docs/migration-agent.md)): the migration agent.
  Rules first, then a model if you set one, either an OpenAI-compatible
  API (Ollama, vLLM, LM Studio) or Anthropic. Every change is checked:
  re-scan, standard-library imports only, build, vet and tests offline,
  tests unchanged. Secrets are redacted before anything reaches a model,
  and an answer that touches them is refused. It writes only with
  `--write`, and never commits. In `rewrap` and `rewrap-remediator`.
  Each change passes a gate whose checks are listed as passed, failed or
  skipped:
  - compatibility with older clients (post-quantum first, classical
    fallback kept);
  - the platform's own validator (`nginx -t`, `haproxy -c`, `sshd -t`…),
    run on the original and the change;
  - Go's public API unchanged;
  - every changed function run by a test, and at least half the changed
    statements.

  A model may add a new test to cover its change, never edit an existing
  one.
- **`rewrap fix` for Python, JavaScript, TypeScript and Java code.** The
  gate checks imports: standard library, the project's own code and
  dependencies it already declares, never a new one. It also checks that
  public names are kept, runs a syntax check (Python and JavaScript), and
  runs the project's tests on the original and the change, reporting them
  as skipped when they cannot run here. The model gets each language's
  hybrid APIs, checked against the library documentation or an installed
  copy. A new test can be added in each language's naming convention.
- **[Migration agent safety](docs/agent-safety.md)**: each threat, its
  defence and the test that proves it, and the limits. CryptoMigrateBench
  documents its results format and how to publish a score.
- **Drill with `rewrap fix`**: the drill counts the affected findings
  `rewrap fix` takes on (rules, model, runbook), and `rewrap drill
  --with-fix` estimates work its rules fully cover as review, merge and
  deployment (0.5 to 2 days). TLS and SSH server configurations and
  dependency files are now placed on their switch paths (configuration,
  library); the drill called them unknown.
- **`rewrap fix --runbook FILE`**: a Markdown plan for what no file edit
  fixes. Stored data, by format: back up, `plan`, `migrate` with a
  journal, scan again, retire. Certificates and keys, soonest expiry
  first: key exchange first, then reissue through `rewrap-remediator
  cert`. It changes nothing, and key paths are placeholders.
- **`rewrap fix --pr`**: opens the checked changes as GitHub pull requests
  or GitLab merge requests, one per CODEOWNERS owner, with each change's
  reasons and gate results in the description. It works in a temporary
  worktree, so your checkout is not touched. It pushes only new
  `rewrap/pq-fix-…` branches, never forced, and finds an open request
  instead of opening another. It never merges.
- **CryptoMigrateBench v0** ([docs](docs/cryptomigratebench.md)): 148
  migration tasks (50 configuration; 40 library: Go, Bouncy Castle,
  Python, Node.js; 48 code: Go, Python, Node.js, TypeScript, Java; 10
  signature: Go, Python, Node.js) with checks
  that prove a fix, a scoring harness for any solver, and the rules as the
  baseline, enforced in CI.

### Changed

- **The migration agent's gate is stricter.** From an adversarial review:
  a model's tests run in a sandbox on Linux (no network, home folders
  hidden), and only the names of failing tests go back to the model. A
  model's change whose tests did not run is *unverified*, not fixed, and
  is not written or opened without `--allow-unverified`. New tests may
  not switch others off (`TestMain`, `conftest.py`, `.only` and similar),
  and every one of the repository's tests must be seen passing by name.
  A removed classical algorithm must be replaced by ML-KEM or ML-DSA, and
  in Go a hybrid must use both secrets. CryptoMigrateBench applies the
  same checks, requires every hidden test by name, and its hidden Python
  tests no longer catch their own failed assertions.
- **The code scanner reports Go crypto functions taken as values**
  (`var enc = rsa.EncryptOAEP`), which ran unreported.
- **The setup guide no longer opens by itself after an import.** When
  scans were uploaded and no agent is enrolled, the web UI opens the
  Overview; the guide is still a click away.
- **A shorter README.** Its first screen says who Rewrap is for, what
  you get and why now; each program's options moved to
  [Binaries](docs/binaries.md#each-programs-options). The every-command
  walkthrough says it is for contributors (it needs a clone and Go) and
  points evaluators to the demo guide.
- **Licensing questions answered.** [LICENSING.md](LICENSING.md) answers
  what service providers, consultancies and product makers (OEMs) may do,
  in plain words, with a pointer to the licence text.
- **Certificate advice fits certificates.** A certificate or request was
  told to "re-wrap immediately" or to "add a hybrid signature". It is now
  told to reissue (at once below RSA-2048), and that browsers do not
  accept post-quantum certificates yet, while a private CA can issue them.
- **Docs and wording.** The docs site lists the migration agent, its
  safety page, CryptoMigrateBench and the every-command walkthrough (a
  test now fails when a page is missing from the navigation). The public
  roadmap no longer uses internal step codes. `scan --target` says it
  takes an RWP policy name (also `--rwp-policy`), next to `--targets`,
  which takes a file of endpoints. `make build` also builds
  `rewrap-server` and `rewrap-agent`. The GitHub Action example pins
  v0.8.7. The web UI names the federal plan as the CLI does. The result
  table shows paths relative to the scanned folder (reports keep full
  paths), and help shows the default keyring as `~/.rewrap/keyring.json`
  instead of the full path of whoever ran it.
- **The demo shows `rewrap fix`.** `rewrap demo` also makes a `services`
  folder (nginx and SSH configurations, Go, Node.js and Python
  dependency files); `rewrap fix services --write` takes its score from
  33 to 100. The `data` folder and its numbers are unchanged.
- **A server configuration fix says what it needs underneath** (OpenSSL
  3.5 or later, OpenSSH 9.9 or later) when the server's own check could
  not run here.
- **The agility score cannot be raised by splitting systems.** The drill
  ran every system in parallel, so splitting one owner's system into
  many raised the score (32 to 100 in the review). A team (the plan's
  `team`, or else the owner) now does its systems one after another,
  highest priority first; unowned systems share one team.
- **`--fail-on` never passes a scan without evidence.** A scan that could
  read nothing (a wrong path, an unreachable host, missing credentials)
  now exits 3 with `--fail-on`; it exited 0. The gate also counts every
  finding, including those `--min-risk` leaves out of the listing
  (`--min-risk critical --fail-on high` passed with high findings). The
  text summary shows the first error reasons, not only their number.
- **Key generation never replaces a key.** `pgp keygen`, `age keygen` and
  `cms keygen` refuse an existing file (an existing key and everything
  only it can open would be lost) unless `--force` is given. They never
  follow a symbolic link, always write mode 0600, and refuse `-o` equal to
  `--public`.
- **Any file in a protected path counts.** An agent touching any file
  under a policy's `protected_paths` (`/srv/payments/customers.csv`, not
  only keys) is recorded from its log and is a critical
  `protected-touched` violation and alert. Outside protected paths, only
  key and credential files are recorded, as before. `rewrap-agent` reads
  the protected paths from the control plane
  (`GET /api/v1/agent/agentwatch/protected`).

### Fixed

- `rewrap scan` no longer passes over what it cannot read in full: archives nested more than three levels deep, ZIP files over 256 MiB, the end of files past 256 MiB and archives that unpack to more than 1 GiB are listed under `skipped` in the result, and the assessment becomes partial.
- Archive members larger than 64 MiB are now searched for keys (up to 256 MiB) instead of being skipped.
- `rewrap scan` now finds PEM private keys inside binary files, such as a key stored in a SQLite database or compiled into a program (files up to 64 MiB are searched in full).
- A private key after many other PEM blocks (for example a CA bundle with a key appended) is now found, however many blocks come first.
- Compression bombs no longer exhaust memory: gzip and tar files are streamed, every file's archives unpack to at most 1 GiB, and deep reads share a memory budget across workers.
- `rewrap scan` now says how many directories it skipped by name (`.git`, `node_modules`, `vendor` and similar), lists them in the JSON report (`excluded_dirs`), and the new `--all-dirs` flag scans them too.
- One key, one finding: a base64-encoded key file and a ZIP whose stored member holds a key are each reported once, and a certificate bundle names its algorithm once instead of once per certificate.
- `rewrap misuse --fix` now edits only the files the check reads: it no longer follows symbolic links out of the directory, and leaves vendored code, hidden directories such as `.git`, generated files and test files (unless `--include-tests`) alone. Each file is replaced in one step, keeping its permissions.
- Source code, server configurations and dependency files are now analysed in full (up to 16 MiB), so a cryptographic call or setting past the first 256 KiB of a file is found; larger files are listed as read in part.
- In C, C#, PHP, Ruby, Swift and Rust code, comments and text inside strings are no longer read as code: a comment that names ML-KEM no longer makes a file count as a post-quantum hybrid, and commented-out calls are no longer reported. [SCF-8]
- `rewrap scan` now finds JSON Web Keys and key sets (JWK, JWKS): a private key is reported as an unencrypted private key, public keys as public keys, with their key IDs.
- Finite-field Diffie-Hellman private keys, public keys and `DH PARAMETERS` files are now named by their prime's size (for example `DH-2048`) and reported as quantum-vulnerable; below 2048 bits they are critical.
- JSON reports now write empty lists as `[]` instead of `null` (for example a scan with no findings, or a finding with no named algorithm).
- The terminal summary of `rewrap scan` and `rewrap misuse` now shows control characters in file and archive member names escaped (for example `\x1b`), so a crafted name can no longer rewrite the table, hide a finding or fake a safe one.
- Server configuration checks now read nginx `ssl_conf_command Groups`, OpenSSL's `openssl.cnf` `Groups =` and nginx directives spread over several lines; `rewrap fix` updates them too.
- A TLS configuration whose only post-quantum group is the pre-standard Kyber draft (X25519Kyber768Draft00) is now reported at medium risk, to move to ML-KEM, instead of as classical key exchange at critical risk.
- Source code that writes a server configuration (for example `KexAlgorithms` inside a Python string) is no longer reported as an SSH or TLS server configuration.
- SARIF reports now give one result per line for a source or configuration file with several findings (not only the first line), and paths are relative to the root of the git repository the scanned folder is in, so code scanning places results on the right files when you scan a subfolder. JSON findings list every line they cover (`lines`).
- A made-up private key in source code (a placeholder such as `MIIEow...test0000` or `AAAA...`) is no longer reported as a hardcoded key at critical risk; real key material still is.
- The Go code scan now follows dot imports (`import . "crypto/rsa"`) and finds `CurvePreferences` set by assignment (`c.CurvePreferences = ...`) as well as in a `tls.Config` literal; `rewrap fix` rewrites both forms.
- The code scan recognises more libraries: paramiko, PyNaCl, PyJWT and python-jose, node-forge, jsonwebtoken, OpenSSL Diffie-Hellman, DSA, Blowfish and RC2 calls, .NET `DSA.Create` and RC2, and Rust `ring`, `des` and `RsaPrivateKey::new` key sizes.
- Dependency checks now cover Bouncy Castle's `-jdk15to18` artifacts, and a `go.mod` whose `godebug default=` names a release before Go 1.24 (which keeps classical key exchange whatever its `go` line says).
- The scanning guide no longer says Python and Node.js dependencies are unchecked; it lists the minimum versions each check uses.
- `rewrap misuse` now rates a fixed AES-GCM (or other AEAD) nonce in Python and Java as critical, the same as in Go; a fixed CBC IV stays high. Rule IDs, and so existing suppressions, are unchanged.
- **Upgrades keep working.** Three of the review's stricter checks apply
  to new input only. A planning file or stored plan with an exception
  covering everything (`tls:`, `/tmp*`) or a system claiming every
  finding still loads, with those patterns left out and a warning each
  (saving a new one is refused). A stored AI agents policy with an
  every-file protected path (`**/*`) still loads, without that path. A
  single-organization server still sends alerts to a webhook on its own
  network (an internal SIEM); a multi-tenant server refuses private
  addresses unless started with `REWRAP_ALERTS_ALLOW_PRIVATE=1`.
- ServiceNow ticket sync no longer lets an application id, host or folder name change the search it sends: query characters are escaped, and only a ticket whose key matches exactly is ever updated or closed. Before, a folder named like `x^ORactive=true` could make Rewrap close another team's incidents.
- A ticket is now closed, and an application shown as 100% done, only when every one of its places (each host, bucket and folder in its patterns) was rescanned by a scan that read everything. A host left out of the scans, or one that could not be reached, no longer counts as fixed. The plan lists such places under `unscanned` (new `unscanned_count`, `unscanned`, `incomplete_scans` and `systems_unscanned` fields), and progress stays below 100% until they are rescanned.
- `rewrap tickets sync` without `--unassigned` no longer closes the tickets an earlier run with `--unassigned` opened for unowned places, and such a ticket is closed only when its place was rescanned completely.
- A system past its target date with no evidence it is done (never scanned, or a place not rescanned completely) is now shown as overdue.
- `rewrap owners import` (and Import owners on the Plan page) no longer overwrites a system written by hand that has the same id. For the same application it only fills in what is missing and adds its hosts, and warns where values differ. An application with a different name gets an id of its own.
- Applications whose names are written in other scripts (Cyrillic, Chinese, and so on), or that differ only in accented letters, are no longer merged into one system called "app". Each one gets its own stable id.
- A second, different export imported under the same name (two files called `cmdb.csv`, or the server's default name) no longer removes the first export's applications. Rewrap keeps them and says so.
- A system with no classification and no `secrecy_years` is now scored with the same assumed 10-year secrecy horizon as a finding no system claims. Before, it was scored as 0 years, so adding an application to the plan could push its findings down the list.
- `rewrap owners check --min-coverage` (and `board` and `tickets sync`) now refuse a file that is not a Rewrap scan, such as `{}` or the planning file given by mistake. Before, such a file passed the coverage gate as "nothing at risk".
- `rewrap board`, `owners check` and `tickets sync` now count each finding once. The same scan given twice, an older scan of the same place, or an older scan that a newer one covers no longer adds findings, as was already the case in the control plane. A note on standard error says what was left out.
- Exceptions can no longer cover a whole kind of place or a top folder: patterns such as `tls:`, `host:*` and `/tmp*` are refused, as `*` already was. A planning file that has one must name the specific place before it loads. `host:NAME` and `bucket:NAME` exceptions now match, as they do in system patterns; before they never matched anything.
- Planning files with glob patterns (`*`, `?`) are much faster on large inventories: each pattern is now compiled once instead of once per finding.
- Every cell of the board CSV and of the federal CSV exports is now protected against spreadsheet formulas, including system ids, vendors, exception ids, formats and migration paths. Before, only some columns were.
- `reconcile` now counts machines and buckets, not names. A CMDB row's host name, FQDN and IP address count as one asset, found if discovery found it by any of them, and a short name matches its full name. Before, one machine could count three times and look unfound.
- The audit entry for a change to the planning settings in the control plane now says what changed, not only how many systems, exceptions and vendors there are. An exception that is added, extended or widened shows its pattern, approver, expiry and reason.
- `assign` refuses an agent named `unassigned`, whose list was overwritten by the list of sources no agent reaches, and two agent names that differ only in upper and lower case, which are one file on macOS and Windows.
- Jira tickets for places whose names differ only in upper and lower case, spaces or letters of other scripts (`/srv/Pay` and `/srv/pay`) no longer share one ticket. Such keys get a short hash in their label. A ticket an earlier version opened is found again only when its description names the exact key. Labels of plain keys do not change.
- A system pattern that would claim every finding (`*`, `/`, `tls:`, `s3://`) is now refused, as it already was for `host:*`. An owner such as `TBD`, `n/a` or `unknown` no longer counts towards owner coverage, and `owners import` leaves it empty with a warning.
- `discover --cmdb` now says when two CMDB records name different applications or owners for the same host or database, instead of silently keeping the first.
- `discover` no longer repeats a database password in its "skipped" messages, and `owners import` no longer copies a password from a database URL in a CMDB export into the planning file.
- `discover` now exits with an error when it found no sources at all (a wrong folder, a log in another format, a CMDB export with nothing to scan), instead of succeeding with an empty list. The list is still written.
- Importing a supplier CBOM in the control plane now warns when the vendor id is not in the planning file yet, since its findings would belong to no vendor. On the command line, the new `import-cbom --config plan.json` flag checks the same. A vendor id with `/` or `\` is refused.
- `rewrap tickets sync` refuses a Jira or ServiceNow address that is not `https://` (plain `http://` is still accepted for `localhost`), so credentials are never sent in the clear. It now fails, instead of staying silent, when it cannot write its state file.
- The `rewrap-finder` help now lists `-o` under `discover`, where it belongs, and the `--all` flag of `assign`.
- AI agents: a token written into an MCP server's command (`env GITHUB_TOKEN=... npx`), used as a server's name or an environment variable's name, or put in a URL's path is no longer kept in reports, the control plane or the export; only the program (`npx`) is kept, and the token is reported as a plain-text credential by name. `rewrap-agentwatch agents -o` now writes the report readable by its owner only. Reports already stored on the server are cleaned when read.
- AI agents: a report sent by an enrolled agent is filed under the host the server recorded for that agent, whatever host the report names, and the agent can no longer name its agents' owners; alerts and audit events name the agent's own host.
- AI agents: more plain-text credentials are recognized: values with a slash (AWS secret keys), values that start with `$` but are not variable names, values that only begin with a `<placeholder>`, `Token ...`/lower-case `bearer ...` header values, and tokens in a URL's path.
- AI agents: a key that an agent is told not to read (a deny-read rule) now still counts as in its reach when the agent may run any shell command without asking (bypass, or an allow rule for every shell command), with the reason; a deny rule does not stop `cat`. The `enforce` notes and the docs no longer say that protected keys always leave an agent's reach after deploying the settings.
- AI agents: agents running under an account name longer than 8 characters are now seen as running (the process list no longer cuts the name short).
- AI agents: an agent's log now shows it taking a whole folder: a protected folder named in any command (`tar czf - /srv/keys`) is a critical violation and alert, and a folder holding keys that is copied, archived, sent or searched through (`cp -r ~/.ssh /tmp`) counts as touching those keys. A `cd` earlier in the same command is followed.
- AI agents: logs are read more thoroughly for keys and protected files: paths through a linked folder, Claude Code's Grep, Glob and LS tools, the paths given to MCP file tools (Claude Code and Codex), and a quoted `"$HOME"` are now recognized.
- AI agents: Codex's `config.toml` is now read as real TOML: a profile chosen in the file (`profile = "..."`) sets the approval and sandbox reported, MCP servers written as inline tables, dotted keys or `'quoted'` names are listed, and their arguments are checked for plain-text credentials. A profile that would run without asking and without a sandbox is named, since `codex --profile NAME` selects it.
- AI agents: Claude Code's hooks (commands it runs by itself, shown as event and program only), its `apiKeyHelper` (reported as a plain-text credential when it prints a key) and projects' own `.claude/settings.json` (bypass mode or any command allowed there now counts) are now read. The home sweep also reads projects' `.gemini/settings.json`, `.vscode/settings.json` and `.codex/config.toml`, not only files named `*mcp*.json`.
- AI agents: Claude Code's `settings.local.json` now adds to `settings.json` instead of replacing its allow and deny lists.
- AI agents: a settings or MCP file that starts with a byte-order mark (as some Windows editors write) is now read, and a settings file that exists but cannot be parsed is reported as a note instead of being treated as empty.
- AI agents: the home sweep now looks inside folders named build, dist, target, vendor and Local and goes 12 folders deep (was 7), and says in a note when it stopped at that depth or found an MCP file it could not parse.
- AI agents: violations of MCP configurations found outside the agents' folders, and of possible agents Rewrap does not recognize, now count in `--fail-on`, in the violation and plain-text credential totals of the text report, and in the control plane's audit events and alerts.
- AI agents: a `~/.claude.json` larger than 4 MB (it keeps every project's history) no longer hides the MCP servers in it: the file is read as a stream, keeping only the servers.
- AI agents: alert webhooks now refuse private networks, this machine, carrier-grade NAT, unique local IPv6, NAT64 and 6to4 addresses that carry a blocked IPv4 address, and IP addresses written in hex, decimal or octal, both when saved and when the connection is made, so the "send a test alert" button cannot probe the server's own network. This changes a default: to send alerts to a receiver inside your network (or plain http to the server's own machine for testing), start the server with `REWRAP_ALERTS_ALLOW_PRIVATE=1`.
- AI agents: the CSV of the AI agents page no longer lets a value an agent reported (an account name, a version) run as a spreadsheet formula: cells starting with `=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with `'`.
- AI agents: alerts are now delivered to the webhook and Slack in the background, so a slow or stalling channel no longer holds up the agent (or report upload) that raised them.
- AI agents: the built-in rule that no agent may reach an unencrypted key now works without a scan: AWS and Google Cloud credentials, the Azure token cache, `.netrc` and `.git-credentials` count as unencrypted, and an SSH key without a passphrase does too (only its header is looked at). Expect new `secrets-in-reach` violations on machines with such files.
- AI agents: more ways of starting an agent without approvals are recognized (`gemini -y`, `codex -a never -s danger-full-access` and the same with `-c`, `claude --allow-dangerously-skip-permissions`, `cursor-agent -f`), and on Linux an agent started with `CLAUDE_CONFIG_DIR` or `CODEX_HOME` is judged by the settings, MCP servers and logs in that folder.
- AI agents: possible unknown agents are found by more AI key names (for example `CLAUDE_CODE_OAUTH_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`, `<PROVIDER>_API_KEY`), and an agent tool or an extra AI key started by a known agent is now reported (marked `started-by-known-agent`); its MCP servers and the keys it hands down still are not.
- AI agents: the policy's `allowed_mcp` list can no longer be passed by naming a server after an allowed one, or by running anything through an allowed launcher: a local server is checked against `commands` and a remote one against `hosts`; for `npx`, `uvx`, `docker`, `node` and other launchers the package, image or script must be listed (`npx @modelcontextprotocol/server-github`), and `names` count only when the policy lists no commands (or hosts) to check against. Reports now carry each launched server's `package`. Policies that listed only `"npx"` will see new `allowed-mcp` violations until they list the packages.
- AI agents: protected paths that mean "every file" in another spelling (`**/*`, `/*`, `~/*`, `**/*.*`, `C:/**/*`) are now refused like `/**`, and the Codex settings written by `enforce` no longer claim that a person approves each command: they say that commands inside Codex's sandbox run without asking and can still read protected paths, and that a profile or start flag can override the file.
- AI agents: a single line of an agent's log longer than 64 MB is no longer read into memory whole: it is skipped, the lines around it are still read, and a note says how many were skipped.
- AI agents: setting a session log's modification time back (`touch -d`) no longer hides it from the log reader on Linux and macOS: a log whose metadata changed recently is read too.
- The migration agent now withholds more kinds of secret from the model: Stripe, SendGrid and Twilio keys, Slack, Discord and Teams webhook URLs, Azure `AccountKey=` values, short passwords in connection strings, values of variables named like keys (`signingKey`, `HMAC_KEY`), byte-array keys, padded base64 keys and PEM key bodies without their header.
- `rewrap fix --write` no longer follows a linked folder in the path of a changed file or a new test, so it cannot create or change files outside the folder you scanned.
- `rewrap fix --pr` no longer reuses a `rewrap/pq-fix-…` branch that someone else created first with different content; it pushes the change to a new branch with a random suffix instead.
- `rewrap fix --pr` now runs git with the repository's hooks switched off and without Rewrap's own `REWRAP_…` variables, so hooks in a repository can no longer read the forge token or the model key.
- `rewrap fix` now shows control characters in its terminal output as visible escapes, and escapes the model's explanation, file names and finding details in pull request descriptions, so neither can fake output, add links or images, or mention people.
- `rewrap fix` now puts the post-quantum group inside the quotes of a quoted list (for example `ssl_ecdh_curve "prime256v1:secp384r1";` or a quoted `KexAlgorithms`), instead of writing a setting the server would refuse.
- Runbooks from `rewrap fix --runbook` now give working certificate commands (`cert acm-request --domain …`, `cert k8s-renew --namespace … --name …`), and a runbook made with the all-in-one `rewrap` names `rewrap` in its commands instead of the split `rewrap-remediator` and `rewrap-scanner`.
- File names in a runbook are now shown exactly as written: a name with backticks, new lines or Markdown can no longer add text or commands to it, and a folder name with a new line is quoted on one line.
- `rewrap fix --pr` reads CODEOWNERS more like GitHub and GitLab do: `docs/*` no longer owns files in folders below `docs`, a GitLab rule with no owners takes its section's default owners, and escaped spaces in paths (`my\ dir/`) work.
- `rewrap fix` now refuses a change that makes code weaker in ways the post-quantum re-scan does not rate: switching TLS verification off, a fixed nonce or IV, ECB mode, a hard-coded key or predictable random numbers, even behind a `rewrap:ignore` comment. The new "no weakening" check appears in the output and in pull requests. CryptoMigrateBench applies the same check.
- `rewrap misuse` now finds a fixed AEAD nonce that is only read by `append` (for example `g.Seal(append(header, nonce...), nonce, …)`).
- Rewrap now finds Bouncy Castle's `-jdk15to18` artifacts below 1.79 in Maven and Gradle builds, and `rewrap fix` raises old Bouncy Castle modules to the newest version the file already uses (not always 1.79), so modules no longer end up on mixed versions.
- SSH scans no longer let a hostile server make Rewrap use unlimited memory: the version line is capped at 1 KiB and the lines before it at 64 lines and 32 KiB.
- TLS checks that time out or cannot connect (post-quantum support, old TLS versions, weak cipher suites) are now reported as `unknown`, and listed in a new `not_assessed` label, instead of being reported as "no".
- The Azure Key Vault token is now sent only to Key Vault hosts over https; next-page links, key and certificate IDs and redirects are followed only on the vault's (or Resource Manager's) own host. A `--vault` URL that is not a Key Vault host is reported as an error.
- Passwords in network targets (for example `tls+postgres://user:password@host`) are replaced with `REDACTED` in reports, error messages and `pqcheck` errors.
- Kubernetes scans stop with an error when the API server repeats a continue token, and after 10,000 pages, instead of listing forever.
- SSH host certificates (`…-cert-v01@openssh.com`), security-key host keys and `ssh-ed448` are now rated by their key, and a host key type Rewrap does not know is rated medium for review instead of being ignored. The offered host keys are in a new `host_keys` label.
- OpenSSL versions with a `+quic` suffix, as embedded in Node.js, are now recognised by `rewrap libs`.
- `rewrap libs` on a `docker save` image merges layers in the manifest's order, so files deleted or replaced by a later layer are no longer reported.
- `rewrap libs` reads image layers of any size as a stream instead of skipping layers over 512 MiB; zstd-compressed layers and oversized files inside images are listed as errors (the scan is marked partial) instead of being skipped silently.
- The capability matrix rates OpenSSL series newer than its support table (3.6, 4.x) as low ("support end date not in the capability matrix") instead of clean, and flags Go releases older than the two newest (1.26 and 1.27) as no longer supported (at least medium).
- `rewrap traffic` reads key exchange groups written as IANA code points (`0x11EC`, `0x11eb`, `0x6399`, `4588`, `unknown-4588`) or as name and code (`X25519MLKEM768 (0x11EC)`), and no longer counts a group it does not recognise as classical: such groups are listed in a new `unknown_groups` label and rated medium.
- `rewrap pqcheck` checks that the server still answers a small handshake before blaming the network path, and says when post-quantum support is unknown because a follow-up check did not finish.
- Endpoints that do not offer TLS 1.3 are labelled `tls13: no` and told to enable TLS 1.3 first, since post-quantum key exchange needs it.
- Network scans connect to a host name once and send every later check to the address that answered, recorded in a new `address` label. New `--sni` flag for `scan` and `pqcheck` (or `?sni=name` on a target) probes a virtual host by IP address.
- `rewrap discover --range` no longer crashes with a very large `--rate`.
- New `--timeout` flag for `scan` and `pqcheck` (per connection, default 8s); an endpoint that refuses or cannot be reached now fails after one attempt instead of three.
- Cloud metadata token requests never go through an HTTP proxy, do not follow redirects, time out after 15 seconds, and no longer make token requests for other endpoints wait.
- Text a server sends (SSH banners and algorithm names, MySQL and SMTP greetings) is cleaned of control characters before it goes into reports.
- SSH scans accept up to 64 lines before the server's version line (was 20), as RFC 4253 allows.
- `rewrap discover --range` listens briefly after connecting (still sending nothing): a server with an SSH banner is listed as `ssh://`, a server that speaks another protocol first is skipped, and a silent port is listed with `detected: open port only; TLS not confirmed`.
- `rewrap discover -o` now suggests `rewrap scan --sources` when run from `rewrap` (it still suggests `rewrap-scanner` from `rewrap-finder`).
- New STARTTLS targets `tls+smtp://`, `tls+imap://`, `tls+pop3://` and `tls+ldap://`; intermediate certificates' keys are inventoried (new `chain_keys` label); targets files accept comments at the end of a line.
- Serving several organizations: the server now refuses to start when two tenants would share a SCIM token or a single sign-on client secret (for example both leaving them to `REWRAP_SCIM_TOKEN` or `REWRAP_OIDC_CLIENT_SECRET`). A new `sso.client_secret_env` setting lets each tenant name its own variable.
- A job's error message from an agent is now kept to 4 KB, and audit log entries have size limits, so a faulty or hostile agent can no longer bloat the job list and the audit log. Audit forwarding to a SIEM now sends batches of limited size and shortens very large entries left by earlier versions (the server's own log keeps them whole), so a collector's request size limit no longer stops forwarding for good.
- Audit log: if the newest entries and the log's sealed head are deleted while the server is stopped, the next start no longer adopts the shortened log as if it came from an older version. It seals the log again with an `audit.resealed` entry, and `GET /api/v1/audit/verify` reports `"resealed": true`.
- Several servers sharing one database: a scan stored by a server whose clock runs behind another's is now still shown as its source's newest scan, and the inventory no longer loses that source's findings.
- Uploads: besides storing four uploads at a time, the server now stores at most 256 MB of uploads at once (a larger one is stored alone), so several very large scans arriving together cannot exhaust its memory. Imported scans' source names are written in one normal form (`/srv/./x` and `/srv//x` become `/srv/x`), so different spellings of a source are one source.
- CSV downloads (scan report, readiness drill, AI agents, and all text columns of the migration plan) now put a `'` before any value that starts with `=`, `+`, `-`, `@`, a tab or a carriage return, so a spreadsheet cannot run text from an uploaded scan as a formula.
- Audit log: scan and CBOM imports now name the importer by name and account ID (`alice <usr_…>`), like every other entry, instead of by display name only, which a person can choose.
- Team features: new setting `token_sign_in_days`. When set, a person's personal API tokens stop working once they have not signed in for that many days, and work again when they sign in. Use it with single sign-on without SCIM, where nothing tells Rewrap that someone has left. Off by default.
- AI agent alerts: the webhook and Slack URLs, which contain credentials, are now stored encrypted in the database, like a ticket tracker's token. URLs saved by earlier versions are encrypted when the server starts; nothing needs to be entered again.
- AI agents: a report uploaded by a Rewrap agent that names another machine is now shown under the agent's own host name (or its name), so one agent cannot pass its findings and alerts off as another machine's. Agent heartbeats are size-limited: the version and host name are shortened if very long, and a heartbeat with more than 10,000 sources or a source longer than 4 KB is refused.
- Sign-in protection: once 50 different tokens have been refused from one address within 10 minutes, the server refuses every request with a token from that address (HTTP 429) until the 10 minutes are up. Repeating one stale token (for example a deleted agent that is still running) does not count against the limit. An admin token shorter than 32 characters now causes a warning when the server starts; it still works.
- Serving several organizations: a ticket tracker or alert webhook that a tenant's administrator sets in the browser is now reached only at public internet addresses, so it cannot be used to probe the provider's own network. Trackers set in a tenant's team configuration file are not limited, and `"private_outbound": true` in the tenants file allows private addresses for a tenant. Single-organization servers are unchanged.
- Serving several organizations: a slow ticket sync at one tenant no longer holds up ticket syncs at the others.
- `rewrap migrate` no longer drops other people's access to shared RWP files: a file also encrypted to a key whose private part your keyring does not hold (a colleague's or an escrow key) is now refused with an explanation, instead of being re-encrypted to your key alone. Pass `--allow-fewer-recipients` to drop them on purpose.
- `rewrap migrate` to a policy that is not post-quantum (such as `legacy-x25519`, or a classical default) now leaves files that are already post-quantum as they are, warns in the report, and the prompt no longer calls it an upgrade.
- Upgrading OpenPGP, age or CMS files in place now warns, in the prompt and the report, that only software with post-quantum support can open the new copies, and points to `--keep-original`.
- `--keep-original` with an RWP policy used to be ignored while the originals were replaced; it is now refused with an explanation. `--keep-original` together with `--replace-original` is refused too.
- `rewrap verify --embedded-key` without `--signer` or the signer in the keyring now exits 1, so scripts no longer take a signature anyone could have made as verified. Add the new `--integrity-only` flag to use it as a corruption check with exit 0.
- Passphrase-protected (scrypt) age files are now reported as skipped with the reason, instead of planned and then failed; the migration guide no longer says they are upgraded.
- `rewrap plan` now checks that the keys or password open each file before saying "planned": OpenPGP imports with the wrong key, ZIP archives with the wrong password and age files with the wrong identity are reported as failing, as `migrate` would.
- KMS calls no longer follow redirects, so the Vault token and data keys are sent only to the address you configured. A Vault address with plain `http://` is now refused unless it is this machine or `"allow_http": true` is set.
- New `rewrap keys export <key ID>` and `rewrap keys import <file>` share public keys, for example a signer's key for `rewrap verify`. An imported key must match its key ID and must not carry a private key.
- `rewrap sign` refuses an `-o` that names the document or an anchor (it would have replaced it), and two anchors with the same file name. `rewrap verify` now names anchors it could not find, and the new `--require-anchors` flag makes a missing anchor an error.
- `rewrap pqcheck` no longer tells a TLS 1.2-only server that enabling post-quantum key exchange is safe: it says to enable TLS 1.3 first. Each handshake in the JSON output now has a `version` field.
- The "no active key" error now gives the exact `rewrap keygen --scheme ...` command, and `rewrap keygen -h` lists every key scheme.
- Keys added to one keyring by commands running at the same time are all
  kept: saves take a lock, add keys saved meanwhile, and sync the file
  and folder. Concurrent `keygen` runs lost keys they reported as saved.
  A keyring other users can read draws a warning.
- Dependency findings (`go.mod`, Bouncy Castle, Python, Node.js) are
  medium at most. The long-secrecy rule raised them to critical as if
  they were data under a weak key.
- Bouncy Castle's ML-KEM and ML-DSA in Java (`MLKEMKeyPairGenerator`,
  `MLKEMGenerator`, `MLKEMExtractor`, `MLDSASigner`, with their parameter
  sets) are recognised, so a Java hybrid built on them is not reported as
  X25519 alone.
- Ed25519 or ECDSA beside ML-DSA in the same source file is treated as a
  hybrid signature (RSA never is). ML-DSA is recognised in Go's
  `crypto/mldsa` (Go 1.27) and Python's `MLDSA*PrivateKey`. Node.js
  `crypto.sign(null, …)` takes its algorithm from the key: when the file
  makes its own Ed25519 or ML-DSA keys, it is no longer reported as an
  RSA, ECDSA or DSA signature.
- Node.js `ml-kem-*` and `ml-dsa-*` key types are recognised, so a
  Node hybrid of X25519 and ML-KEM is no longer reported as X25519 alone.
  In Python, an `MLKEM768PrivateKey` that is only imported no longer
  makes X25519 in the same file count as a hybrid.
- `go.mod` is judged by its `go` line, which sets crypto/tls's defaults,
  and by `godebug tlsmlkem`, not by its `toolchain` line: `go 1.21` built
  with Go 1.25 still uses classical key exchange.
- Hybrid key exchange in source code (X25519 or ECDH beside ML-KEM in the
  same file) is no longer reported as a critical quantum exposure: the
  classical half is shown as part of the hybrid. RSA and signatures in the
  file are still reported.
- OpenSSL's name for P-256, `prime256v1`, is classified as the
  quantum-vulnerable elliptic curve it is (it was medium and not
  quantum-vulnerable).
- On the Plan page, tickets stay listed after a sync that changes nothing
  (they disappeared, though still in the tracker). The sync's API answer
  gains a `tickets` list with every ticket it looked at; `actions` still
  holds only the changes.
- On the AI agents page, saving an alert channel says what happened and
  keeps saying it: "Saved: sending to webhook", or "Not saved" with the
  reason. A browser could block the form silently before, and nothing was
  saved. "Send test alert" with no channel says so.
- Summaries read right: `rewrap traffic` counts log files and findings
  ("4 log files, 11 findings"), not more findings than objects;
  `rewrap windows --no-stores` names only what it read; "1 source file",
  "1 entry".

## v0.8.7

AI agents, from seeing to stopping: agentwatch recognizes agents you
define, finds MCP configurations anywhere in a home, flags agents it does
not recognize, alerts within about two minutes when an agent touches a
protected key, and writes each agent's own deny settings so it cannot.
Every part was tested as an attacker would try to beat it. The other
binaries are unchanged; nothing is removed from any command or API.

### Added

- **Custom agent families:** `rewrap-agentwatch agents --families-file`
  adds in-house or new agents by executable, command-line marker and config
  path; the control plane pushes the same file to every `rewrap-agent`
  (`/api/v1/ee/agentwatch/families`), and policies can name them
  (`custom-…` ids).
- **MCP sweep:** agentwatch looks through each home for MCP configurations
  outside the agents' own folders (a repository's `.mcp.json`,
  `.cursor/mcp.json`, a tool's `*-mcp.json`), adds project files to the
  agent they belong to, and lists the rest with their servers, plain-text
  credentials and violations, also on the AI agents page. `--no-sweep`
  turns it off.
- **Possible AI agents it does not recognize:** running processes that
  look like agents are reported with why: an MCP server no known agent
  started, an agent tool not yet modelled (Goose, OpenCode, OpenHands and
  others), or a program holding an AI provider's API key (Linux, names
  only). Keys exported in a user's shell are reported once instead of on
  every program. Policy: `unknown_agents`, `ignore_unknown`. Shown in the
  text report, the API and the AI agents page.
- **Protected resources and alerts:** `protected_paths` in the policy;
  reaching one is high, touching one (from the agent's own log) critical.
  `rewrap-agent` with `logs` and `alert_interval` sends what agents touched
  within about a minute, and the control plane alerts through the audit log
  (SIEM), a webhook and Slack. Alerts are hardened against a compromised
  agent: the host comes from the agent's identity, duplicates and floods are
  capped, fields are sanitised and escaped, alert URLs cannot reach cloud
  metadata (also after DNS resolution) and are never shown again. The lab's
  check has an eighth step: the alert arrives within 2 minutes.
- Log matching follows `$HOME`, symlinks and key-named globs, and ignores
  relative fragments that name no file (they would report a wrong path).
- **Prevention:** `rewrap-agentwatch enforce --policy policy.json` (and
  `GET /api/v1/ee/agentwatch/enforce`) writes each agent's own deny
  settings for the protected paths: Claude Code managed settings (Read and
  Edit denied, bypass off), Cursor's deny rules, VS Code's ask-first
  settings, and Codex's and Gemini CLI's sandbox settings, with what each
  cannot block. Protected paths that could break or widen a rule, or deny
  everything, are refused when a policy is saved.
- Protected paths accept Windows drives (`C:/keys/**`), written into Claude
  Code's rules in its documented form (`//c/keys/**`); agentwatch matches
  a path and a rule in either form.
- A URL with a password or token in it (a database URL in an MCP server's
  environment) now counts as a plain-text credential.

- **Testing every command:** `go run ./internal/corpus -o ~/rewrap-corpus`
  writes a corpus for every command (files in every format, migration
  inputs with their keys, code, libraries, logs, CMDB, plan, AI agent homes
  with hostile files), and `go run ./internal/corpus serve` runs local TLS
  and SSH endpoints and a Kubernetes API for it.
  `docs/testing-every-command.md` takes each command in turn, then the web
  UI page by page; `scripts/test-every-command.sh` runs it all and checks
  the output.

### Fixed

- On Windows, agentwatch looked for Claude Code's managed
  settings in `C:\ProgramData\ClaudeCode\`, a legacy path Claude Code no
  longer reads, so a file left there could be reported as turning bypass
  off when it did not. It now reads `C:\Program Files\ClaudeCode\`.
- agentwatch now reads an MCP server's command-line arguments for
  credentials: a database password in `postgres://app:PASSWORD@db`,
  `--api-key=VALUE`, `--token VALUE`, or a token passed as an argument.
  They were not reported before. References (`${TOKEN}`, `$API_KEY`) and
  file paths are left alone.
- **Hardening from adversarial tests:** agentwatch reads only regular files
  from home folders, opened without blocking, so a FIFO named `.mcp.json`
  in a cloned repository cannot hang a scan; the text report drops control
  characters and bidirectional overrides, so names from a repository's MCP
  file cannot inject terminal escape codes; an invalid families file from
  the control plane does not stop an agent's report.
- The drill no longer tells you to pass `--config` when you did: findings no
  application claims are described as such.
- Findings no application claims, from a scan of a local folder, are
  grouped by project under a home or temporary folder
  (`/Users/ana/projects/api`, not `/Users/ana`), in `owners check`, the
  board and `tickets sync --unassigned`; a server's folders keep their
  grouping (`/srv/payments`). Windows paths are now grouped too, not one
  group per file. Unowned tickets named after a home folder are closed and
  replaced by one per project on the next sync.
- On the AI agents page, long file paths wrap inside their column instead
  of pushing the table past the edge of the page.

## v0.8.6

AI agents and your keys: a new read-only binary, `rewrap-agentwatch`, finds
the AI coding agents on a machine, what they may do, which keys and
credentials they can reach, who owns them and whether policy allows it,
and the control plane shows them all on one page.

### Added

- **New binary, `rewrap-agentwatch`:** finds the AI agents on a machine
  (Claude Code, Claude Desktop, Cursor, VS Code with Copilot, Codex, Gemini
  CLI, Windsurf, Aider, Continue): for which user, which are running, their
  version, and the MCP servers they start. Read-only, and it keeps metadata
  only: no command-line arguments, environment values or prompts. Also
  `rewrap agents`. See [docs/agentwatch.md](docs/agentwatch.md).
  It also shows what each agent may do (approval and bypass modes, shell,
  sandbox, extra folders), which keys and credential files it can reach
  (with `--with scan.json`), credentials in plain text in agent configs (by
  name only), who owns it (`--people`, `--config plan.json`), and checks it
  against a policy (`--policy`, `--fail-on`). With `--logs` (opt-in) it
  reads Claude Code's and Codex's own logs for keys they touched.
- **AI agents in the control plane:** `rewrap-agent` reports them when
  `agentwatch` is enabled in `agent.json`; the new AI agents page shows
  them by owner under one organization-wide policy, every new violation is
  an audit event for the SIEM, tickets are filed per owner, and
  `/api/v1/ee/agentwatch/export` exports the inventory.

### Testing and packaging

- The local lab has fake AI agents, and `scripts/local-lab.sh check` a
  seventh step for them; the local testing guide walks through the AI
  agents page.
- Release archives, a Homebrew formula (`rewrap-agentwatch`, also installed
  by `rewrap`), the install script and a container image for
  `rewrap-agentwatch`. CI runs it on macOS, Linux and Windows and runs the
  README's commands as written.
- `scripts/check-images.sh` no longer fails at random with exit 141 when
  reading an image's version.

## v0.8.5

The crypto-agility drill: "if this algorithm were broken or banned
tomorrow, what would have to change, who owns it, in what order, and how
long?", answered from the inventory without changing anything, then
rehearsed for real on staging. Also a guide and a one-command lab for
testing everything on your own Mac. (There is no v0.8.4.)

### Added

- **Crypto-agility drill** ([docs/drill.md](docs/drill.md)): "if this
  algorithm were broken or banned tomorrow, what would have to change, who
  owns it, in what order, and how long?", answered from the inventory and
  the planning file, without changing anything. Six built-in scenarios (a
  quantum computer, the US 2030/2031 deadlines, lattice cryptography
  weakened, a CA compromised, a library flaw, legacy algorithms switched
  off) and your own as JSON. Every finding gets a switch path (config,
  library, reissue, code, re-encrypt, vendor, hardware, unknown) with an
  effort range; the work is ordered (libraries, then CAs, then
  certificates, settings and code, then stored data) and gives an agility
  score, time to switch, the critical path and late applications.
  `rewrap drill` and `rewrap-scanner drill` (text, JSON, CSV, HTML,
  `--min-score` for CI); in the web UI an Agility drill page with a board
  report, saved runs and their trend; API under `/api/v1/ee/drill`.
- The drill opens tickets: one per application with work, in the
  connected Jira or ServiceNow, kept apart from the plan's tickets and
  updated or closed when the drill runs again. `rewrap drill --format
  cyclonedx` writes a CBOM of the affected findings with their switch paths
  (schema-checked in CI). Drill runs, settings and tickets are audit events,
  so they reach a SIEM through audit forwarding.
- **Rehearsal** (`rewrap rehearsal`, `rewrap-remediator rehearsal`): the
  drill for real, on staging only, changing nothing in use. Staging TLS
  endpoints get a handshake offering only what the scenario leaves
  (post-quantum only, classical only, or modern TLS only); staging data is
  migrated in a sandbox with the real migration, timed and verified, the
  originals hashed before and after, and the sandbox deleted. Everything
  else is reported as not rehearsed, with why. `--staging` is required.
- docs/drill.md opens with a 15-minute first drill on sample data, run in CI
  exactly as written (`scripts/test-drill-docs.sh`), a sample board report
  (`docs/drill-report.html`) and screenshots.

### Testing and demos

- **Test everything on your own Mac:** [docs/local-testing.md](docs/local-testing.md)
  walks through the command line, the web UI with an agent, tickets in a
  test Jira, SCIM and a load test, step by step, with a recording guide.
  `scripts/local-lab.sh` starts the whole lab with one command and checks
  it end to end (`up`, `check`, `down`, `reset`).
- The test Jira (`internal/faketracker`) has a board page that shows the
  issues Rewrap opened, for demos.
- The load test measures the server's memory on macOS too, and
  `scripts/test-load.sh` takes its size from `LOAD_AGENTS`, `LOAD_OBJECTS`
  and friends (CI's defaults are unchanged).
- CI runs the lab and the demo guide on macOS as well as Linux.

## v0.8.3

A fix for SCIM provisioning in the self-hosted stack and the Helm chart,
and a README section on connecting Okta or Entra ID.

### Fixed

- **SCIM with `rewrap up`**: the self-hosted stack now passes
  `REWRAP_SCIM_TOKEN` from `.env` to the server. Before, turning SCIM on in
  that stack left the server unable to start ("set REWRAP_SCIM_TOKEN").
- **SCIM with Helm**: `server.scimTokenSecret` names a Secret holding the
  token, like `server.oidcClientSecret` for single sign-on.

### Documentation

- **README: Accounts from Okta or Entra ID (SCIM)**: how to turn SCIM on,
  connect Okta or Entra ID, what each change in the identity provider does
  in Rewrap, and a one-line check of the connection.

## v0.8.2

The GitHub Action runs the read-only scanner, and the README shows how to
install Rewrap on every platform and add it to any repository's workflows.

### Changed

- **The GitHub Action runs the read-only scanner.** It installs
  `rewrap-scanner` instead of the all-in-one `rewrap` (falling back to
  `rewrap` for releases before v0.8.0, and building the scanner when it
  builds from source), with the same signature and attestation checks.

### Documentation

- **README install by platform**: macOS, Linux, Windows (MSI and zip),
  Docker, Go and GitHub Actions in one table.
- **README: In GitHub Actions**: a copy-paste workflow that scans a
  repository on every push and pull request, reports to the Security tab and
  a pull request comment, and fails on critical findings.

## v0.8.1

Container images for the three programs, so a team that runs Rewrap in
containers can pull the read-only scanner on its own.

### Added

- **Container images per program**: `ghcr.io/miteshpant/rewrap-finder`,
  `rewrap-scanner` and `rewrap-remediator`, each holding that one program,
  for amd64 and arm64, with an SBOM, provenance and a Sigstore signature,
  like `ghcr.io/miteshpant/rewrap`. CI checks each image's contents before
  it is pushed (`scripts/check-images.sh`): the scanner image holds nothing
  but `rewrap-scanner` and refuses `migrate`.

### Documentation

- **README, step by step**: finder → scanner → remediator on the same
  sample data, with screenshots from the v0.8.0 release and a recording of
  the web UI opening and closing Jira tickets (against a local test Jira).
- **Scale at 5,000 agents** ([docs/scale.md](docs/scale.md)): 10 million
  objects from 5,000 agents on one 4-CPU machine, every object stored once,
  434 MB peak memory, but responses slowed to seconds; sizing advice above
  about 1,000 agents.

### Dependencies

- Playwright 1.66.0 for the web UI tests; `actions/upload-pages-artifact`
  5.0.1.

## v0.8.0

Rewrap in three parts a security team can approve one by one:
`rewrap-finder` lists what to scan, `rewrap-scanner` finds and rates
cryptography and cannot change anything, and `rewrap-remediator` makes the
fixes. The all-in-one `rewrap` keeps every command. Detection on 100
popular open-source projects went from 81% to 94% of known crypto call
sites.

### Added

- **Homebrew formula per binary**: `brew install miteshpant/tap/rewrap-finder`,
  `rewrap-scanner` or `rewrap-remediator` installs that binary alone;
  `brew install miteshpant/tap/rewrap` now installs all of them (as one
  formula, so it conflicts with the single-binary ones). The macOS CI job
  installs the scanner alone, then everything.
- **`demo` in rewrap-remediator**: the sample data and its keys can be made
  without the all-in-one `rewrap`.
- **Demo guide in three parts**: install only the binaries you need, then
  the finder, the scanner and the remediator in turn.
- **Separate binaries** ([docs/binaries.md](docs/binaries.md)). `rewrap-scanner`
  is read-only: it finds and rates cryptography and holds no keys.
  `rewrap-remediator` holds keys and makes changes. `rewrap` keeps every
  command, so nothing existing changes. Each release adds a signed,
  reproducible archive per binary and platform. CI fails if the scanner
  links code that changes data, reissues certificates, manages keys or
  writes tickets (`make split`, `scripts/check-split.sh`); in the scanner,
  `misuse` reports and never rewrites code.
- **rewrap-finder**: `discover` writes a source list from records an
  organization already keeps. `--kubernetes` adds every kubeconfig
  context; `--traffic` adds every TLS and SSH server seen in Zeek or
  firewall logs (PAN-OS included) and the logs themselves; `--cmdb` adds
  the hosts, buckets and databases a CMDB export names, with their
  application and owner. A source found more than once is listed once,
  with every discovery in `found_by`. It connects to nothing it lists.
  `--aws` / `--aws-organization` add every account and region of an AWS
  Organization (assuming a read-only role in member accounts), with its S3
  buckets, RDS and Aurora PostgreSQL/MySQL endpoints, and the TLS host
  names of load balancers, API Gateway domains and CloudFront; `--dns`
  adds every Route 53 record name. `--azure` and `--gcp` add every
  subscription or project (or those under a management group, organization
  or folder) with their PostgreSQL and MySQL servers and Azure web app
  names. `--range CIDR` probes IP ranges for TLS and SSH services nobody
  listed: opt-in, rate-limited, TCP connect only, and capped in size.
  `--ct-domain` adds every name in public certificate transparency logs;
  `--from-scan` adds the host names of certificates an earlier scan found.
  `reconcile --cmdb` compares a source list with the CMDB: coverage, what
  the CMDB lacks (shadow IT) and what nothing found. Certificate findings
  now carry their host names in a `dns_names` label. `assign --agents`
  splits a source list into one list per agent by labels and types, and
  agents read locally installed lists (`source_lists` in `agent.json`), so
  routing never lets the server widen what an agent touches. `--path` adds a
  local folder or share. The install script takes `REWRAP_BINARY` to install
  any of the binaries. On the web UI's Jobs page, Migrate is greyed out for
  scan-only agents. `scan
  --sources` now also scans `k8s`, `logs`, `aws`, `azure` and
  `gcp` sources (through the same role), and checks a
  database's connection TLS even when it has no credential yet.
- **Source lists** ([spec/SOURCES-v1.md](spec/SOURCES-v1.md), `pkg/sources`):
  an open JSON format saying what to scan, with references to secrets
  (`env:NAME`, `file:/path`) and never the secrets themselves. `scan
  --sources list.json` scans every source in one run, labels findings with
  the source's id and system, and lists any source it did not scan.

### Improved detection

Gaps found by the 100-project study, closed. Rerun on the same 100
projects: 94.4% of known crypto call sites found, up from 81%
(research/oss-pq-readiness-2026-12).

- **Node.js:** `publicEncrypt`, `privateDecrypt`, `privateEncrypt` and
  `publicDecrypt` (RSA); `createSign` and `createVerify` (an RSA, ECDSA or
  DSA signature, named precisely when the algorithm string says so); the
  one-shot `crypto.sign` and `crypto.verify`.
- **Key types set at run time:** `generateKeyPair(type)` in Node and
  `KeyPairGenerator.getInstance(algorithm)` in Java, when the algorithm is a
  variable, are reported as "key pair (algorithm set at run time)" (medium,
  not counted as quantum-vulnerable) instead of being skipped; a constant
  such as `KeyType.EC` is read as its algorithm.
- **Wrappers:** a project's own `generateKeyPair()` and `genKeyPair()`
  calls in Java; jose's `generateKeyPair("ES256")` and other JWS/JWE names;
  Signal-protocol `Curve.generateKeyPair()` (X25519); Hutool
  (`SecureUtil.generateKeyPair`, `SecureUtil.rsa`, `new RSA`, `SecureUtil.sign`,
  SM2); Bouncy Castle's lightweight API (`RSAKeyPairGenerator`, `RSAEngine`,
  `ECDSASigner`, `ECKeyPairGenerator`, `Ed25519Signer`, `DSASigner`,
  `X25519Agreement` and others).
- **Go:** calls through the standard library's own implementation packages
  (`crypto/internal/fips140/...`) and `golang.org/x/crypto` copies of
  `ed25519` and friends.
- **Test code:** findings in test code and test data carry a
  `test_code: yes` label, by Go, Java, Python and JavaScript naming
  conventions. They are still reported: test keys leak and get copied.

### Changed

- The cloud token helpers used by the read-only Azure and Google Cloud
  inventories moved to `pkg/cloudauth`; `pkg/kms` keeps its functions as
  thin wrappers, so existing callers are unaffected.

### Dependencies

- Go: AWS SDK (config, ACM, API Gateway, CloudFront, ELB, KMS, S3),
  `golang.org/x/crypto` 0.62.0 and `golang.org/x/sys` 0.51.0.
- TypeScript SDK: `@noble/ciphers`, `@noble/curves` and `@noble/hashes`
  2.5, `@noble/post-quantum` 0.8 (its tests pass unchanged); Playwright
  1.65.2 for the web UI tests.
- GitHub Actions: `sigstore/cosign-installer` 4.1.4,
  `actions/setup-node` 7.2.0, `actions/deploy-pages` 5.0.1,
  `docker/setup-qemu-action` 4.4.0, `anchore/sbom-action` 0.24.4.

## v0.7.7

A detection fix: legacy encrypted PEM keys are named and counted as
quantum-vulnerable.

### Fixed

- Detection: a legacy encrypted PEM key (`Proc-Type: 4,ENCRYPTED`) now
  names its family from the PEM type (RSA, EC or DSA) and counts as
  quantum-vulnerable. Before, only its cipher and MD5 key derivation were
  reported, so it was rated critical but not quantum-vulnerable. Its size or
  curve stays hidden by the encryption and the finding says so.

## v0.7.6

A fix for the web UI's Inventory page.

### Fixed

- Web UI: the Inventory page no longer loses its minimum risk filter and
  search a few seconds after opening it from the Overview. The Overview's
  10-second refresh kept running on other pages and redrew them.

## v0.7.5

Fixes for all 54 findings of an independent review of v0.7.1 (two
critical, in migration), and the scale follow-ups: rolling upgrades,
faster inventory search and ticket sync over millions of findings.

### Added

- Rolling upgrades: servers can be upgraded one at a time from the
  previous release while the others serve. CI runs the latest release's
  server and the new build on one PostgreSQL database on every change
  (`scripts/test-rolling-upgrade.sh`); skip releases with all servers
  stopped, as before.
- `GET /api/v1/inventory` takes an optional `limit` (highest risk first;
  default and maximum 5,000, as before).
- The load test (`scripts/loadtest -tickets`, and `scripts/test-load.sh` in
  CI) syncs tickets to a fake Jira over the whole inventory and fails if
  the sync does.

### Performance

- Inventory search is faster: on PostgreSQL the trigram index is looked
  up with the search term's most selective word, and findings are sent
  as stored instead of being decoded and re-encoded. On 3 million
  findings a search went from 198 to 67 ms typically, the first
  inventory page from 69 to 17 ms. The web UI asks for the 500
  highest-risk matches and says when there are more.
- Ticket sync to Jira or ServiceNow builds tickets while the scans
  stream, keeping only what each ticket lists: on 200,000 findings the
  server peaked at 72 MB instead of 473 MB, and 1,000,000 findings synced
  in 1.9 s.

### Security

An independent review of v0.7.1 found 54 issues; all are fixed or, where a
fix needs a format change, stated precisely in the docs.

- Migration no longer acts on a staging file by name: a user who could write
  a folder in a migrated tree could have a root migration change the mode of
  any file.
- OpenPGP upgrade and import refuse files holding more than one message, or
  text around the armor, instead of keeping only the first message and
  deleting the rest with `--replace-original`.
- A recipient named twice is refused, and every upgrade reports when the
  file becomes readable by more keys than before.
- `rewrap cert renew` stages the certificate and key before replacing
  either, keeps symlinks (certbot `live/`), owner and mode, writes backups
  exclusively, and saves the new pair if it cannot install it.
- An RWP header whose member names differ only by Unicode case folding is
  refused, so a classical recipient cannot hide beside a post-quantum one.
- A CMS message with an AES-GCM nonce and tag Go cannot combine is refused
  instead of crashing the run.
- Access scopes match a location prefix only at a path separator:
  `/srv/payroll` no longer covers `/srv/payroll-archive`.
- A tampered signature anchor is INVALID, not "not found".
- ZIP upgrades refuse archives with data outside their entries and no
  longer hold whole entries in memory.

### Fixed

- Detection: post-quantum, composite, Ed448/X448, DSA, RSA-PSS and
  secp256k1/brainpool keys and certificates in PEM and DER are named and
  rated; age identities, PuTTY keys, SSH public keys and certificates,
  CSRs, CRLs, 7z AES, detached S/MIME and `gpg -s` messages are found;
  archives are recognised by content (JAR, Office, gzip without a suffix);
  one key gives one finding.
- Ratings: S/MIME capability lists and hash sizes are no longer read as
  ciphers and key sizes; SSH keys and signing-only certificates rate as
  signatures; encrypting a key never raises its rating; JWE CBC-HMAC is
  authenticated; placeholder keys and code that names a PEM header are not
  keys; KMS recipients are quantum-safe only for symmetric keys.
- Migration: files on a retired key are rekeyed; the journal follows the
  policy definition; `plan` makes the decisions `migrate` makes; new files
  keep the original's owner and mode; leftover staging files are reported.
- `pqcheck` reaches P-384-only, post-quantum-only and RSA-transport servers,
  and notices post-quantum support a server does not prefer. `traffic`
  keeps reading past a malformed line and recognises the SSH ML-KEM/NIST
  hybrids.
- CBOM export carries ML-DSA, ML-KEM and SLH-DSA parameter sets and levels.
- Strict FIPS mode is refused with an error instead of a crash, and the
  `pq-fips` and `cnsa2` descriptions say exactly what they meet.

### Changed

- Ticket sync opens one ticket per unowned place, keyed as the migration
  plan names it (`host:NAME`, `bucket:NAME` or a folder). Before, only each
  place's first finding used that key, so a place could get a second
  ticket keyed by its bare host name; such tickets are closed on the next
  sync as now covered by the place's ticket. Every open ticket is
  refreshed once after the upgrade (its findings digest changed format),
  with a comment saying the refresh does not by itself mean the findings
  changed.
- `rewrap verify --embedded-key` without a trusted key prints
  `unauthenticated:` instead of `valid:`, and no longer satisfies
  `--require-pq` (exit code 1): anyone can change a document and sign it
  again with a new key, which the signature then embeds. Name the signer's
  key ID with the new `--signer rk_…` flag, or import its public key, to
  verify who signed.
- `rewrap-server` refuses to start when single sign-on has a
  `default_role` of `operator` or `admin` and no `allowed_domains`: every
  account on the identity provider would get that role. List your domains,
  or set `"allow_any_domain": true` if the provider admits only your
  people.

## v0.7.1

### Fixed

- `rewrap up` could wait forever for its agent ("waiting for the agent to
  connect") when the installation's database had been deleted, for example
  with `docker compose down -v`, but its saved agent token kept: the agent
  started with a token the server no longer knew. The saved token is now
  checked, and the agent registered again when the server rejects it.
- `rewrap up` says when an existing installation runs an older image than
  the `rewrap` command, and how to upgrade it (`--image`); it never upgrades
  one unasked.

## v0.7.0

Rewrap is ready for large organizations and the people who run it for
them. One server holds 10 million objects from 1,000 agents in 149 MB of
memory, and it can be backed up, restored and run on several servers. Access
can be limited to some applications or business units, accounts come from
the identity provider through SCIM, and service providers can serve several
customers from one server. Dependency-Track, CBOMkit, Splunk and Microsoft
Sentinel work with tested examples, and a compatibility policy says what
keeps working from one release to the next.

### Upgrading from v0.6.0

- Stop every server, back up the database (`rewrap-server backup` is new:
  for this upgrade, copy the SQLite file or use `pg_dump`), upgrade, start.
  The database is updated in place; CI upgrades a v0.6.0 database on
  SQLite and PostgreSQL on every change.
- The audit key file must hold the key in hex. If you created it with the
  Helm chart's earlier instruction (`openssl rand 32`), the server could not
  start with it; create one with `openssl rand -hex 32`.
- A server whose audit key file is missing no longer makes a new key over an
  existing audit log: point `--audit-key` at the original key.
- Upload Rewrap's BOM to Dependency-Track with `--format cyclonedx-files`:
  Dependency-Track 4 rejects BOMs with cryptographic-asset components.
- Agents keep heartbeating while the server asks them to wait their turn to
  upload; upgrade servers first, then agents (older agents still work).

### Enterprise access

- **Access limited to some applications.** A person or an identity-provider
  group can be limited to some systems or business units (`access` grants,
  or `PATCH /api/v1/ee/users/{id}` with a `scope`). They see only their
  findings in the overview, inventory, scans, reports, plan, trends and
  compliance reports; they can scan places that hold something of theirs
  and plan or migrate only places wholly theirs. Every route refuses them
  unless it filters by scope, so new features stay closed by default.
  Limited people are at most operators. Systems gain `business_unit` (and a
  Business unit column in the CMDB import).
- **SCIM 2.0 provisioning.** Okta, Microsoft Entra ID and others create,
  update, deactivate and delete accounts at `/scim/v2`; group memberships
  decide role and scope. Losing every granted group, deactivation or
  deletion disables the account and deletes its sessions and API tokens at
  once. Single sign-on links to the provisioned account by email.
- **Tenants for service providers.** `rewrap-server --tenants` serves several
  organizations, each with its own database, audit key, admin token and
  team configuration, chosen by hostname only. The MSP view
  (`/msp/v1/tenants`) lists each tenant's numbers, never its data.
  See docs/msp.md.

### Ecosystem

- **Dependency-Track:** a `cyclonedx-files` format (CLI and server reports)
  lists files with their cryptography as properties; CI uploads it to a
  running Dependency-Track 4.13.6.
- **CBOMkit:** importing a CBOM now rates keys and certificates that refer to
  their algorithms with CycloneDX 1.6's `relatedCryptographicAssets`, or only
  by name and OID, as cbomkit-theia writes them. Before, they were rated
  safe. CI runs a round trip with cbomkit-theia v1.3.0.
- **Splunk and Microsoft Sentinel:** audit forwarding speaks Splunk's HTTP
  Event Collector (`splunk-hec`) and the Azure Monitor Logs Ingestion API
  (`azure-monitor`). `integrations/` has a Splunk app (dashboard, alerts) and
  a Sentinel deployment template with analytics rules.
- **Cloud marketplaces:** a listing kit in `deploy/marketplace`.

### Compatibility

- **docs/compatibility.md** says what keeps working across releases: RWP
  files forever, the `/api/v1` routes and fields, agents one minor release
  older, CLI commands, flags and exit codes, report formats, configuration,
  databases and backups; and how anything is retired. CI enforces it:
  recorded API and CLI surfaces, pinned RWP test vectors, and an upgrade
  test from the latest release.

### Scale and reliability

- **Load-tested at 10 million objects and 1,000 agents.** `scripts/loadtest`
  drives a server the way a large estate would: agents polling like
  rewrap-agent, full scans uploaded and replaced, people using the web UI.
  The results and how to reproduce them are in docs/scale.md, and a smaller
  run is a CI gate on every change (no errors, bounded memory, agents never
  wait).
- **Bounded memory for heavy views.** The migration plan, compliance
  reports, federal exports and trends read the latest scans one at a time
  instead of holding every finding in memory. The plan lists its 5,000
  highest-priority items (the CSV export 100,000), and still counts every
  finding (`items_total`). Slow views are cached per inventory, served
  while a fresh copy is computed, and refreshed in the background after new
  scans arrive (`X-Rewrap-As-Of` says when a view was computed). The
  organization-wide CBOM is refused above 1,000,000 findings, with the
  per-source export to use instead.
- **Uploads wait their turn.** The server stores a few scan uploads at a
  time and asks agents to retry later when busy (503 with Retry-After), so
  a burst of large scans no longer starves the rest of the API. Agents
  keep heartbeating while they wait, and wait up to an hour. Findings are
  written several hundred rows per statement.
- **Faster hot paths.** Expired job leases are swept at most every few
  seconds instead of on every agent poll, the findings index keeps each
  source's newest scan only, the overview reads scan summaries in batches,
  and inventory search uses a trigram index on PostgreSQL (when the pg_trgm
  extension is available). `rewrap-server --keep-scans` sets how many scans
  are kept per source.
- **Backup and restore.** `rewrap-server backup` writes a consistent copy
  of a running server's database, authenticated with the audit key; `rewrap-server restore`
  restores it into a new SQLite or PostgreSQL database in one transaction
  and checks the audit log. Backups move between SQLite and PostgreSQL. A
  restore drill runs in CI on every change and before every release.
- **High availability.** docs/high-availability.md covers several servers
  on PostgreSQL behind a load balancer. Ticket sync and audit forwarding
  now run on one server at a time (a PostgreSQL advisory lock), so they no
  longer repeat per server. A failover test in CI stops each of two servers
  in turn while a real agent scans: scans keep completing, every job runs
  once, and the audit log stays valid.

### Security

An internal review against the independent review's scope found the
issues below; each is fixed with a test. The
[pre-audit review](docs/pre-audit-review.md) lists them in full. It was not
an independent review.

- **Access limited to some applications** could be widened: a location
  written another way (`/srv/./payroll`) passed the checks, and the single
  sign-on `default_role` gave scoped people organization-wide access. Both
  are fixed. Scoped people also no longer see other applications' agent
  sources, organization totals or broad jobs' counts, and can cancel only
  their own jobs or jobs wholly on their applications.
- **SCIM** takes over an account someone already has from single sign-on,
  so deprovisioning reaches it; a sign-in no longer disables an account SCIM
  manages.
- **Audit log:** a missing sealed head is now tampering (every server seals
  the log when it starts; an older unsealed log is adopted once, with an
  entry saying so).
- **Backups** are authenticated with the audit key, and a restore checks
  that and the restored audit log before committing; restores are audited.
  `rewrap-server backup` needs the audit key (`--audit-key`, or
  `<db>.audit-key`).
- **Migrations** no longer lose a write made while a file is replaced (an
  atomic swap on Linux), never overwrite a file that appeared meanwhile,
  delete an original only if unchanged, refuse symlinks, keep setuid,
  setgid and sticky bits, and refuse to upgrade OpenPGP, age or CMS files
  to fewer recipients unless `--allow-fewer-recipients` is given.
- **RWP:** non-canonical X25519 keys and headers with duplicate JSON keys
  are refused, and headers hold at most 1,024 recipients and 256 metadata
  entries. The specification now explains authenticity and the limits of
  header-only rewrap.
- **Tenants** may not share a database, audit key, team configuration or
  token however its path is written; a malformed database URL's error no
  longer repeats its password.

### Fixed

- Two servers starting together on one PostgreSQL database could deadlock
  while updating the schema or building the search index.
- The Helm chart's and integration guide's command for creating the audit
  key wrote raw bytes, which the server cannot read: it now uses
  `openssl rand -hex 32`. A malformed key file now says how to make one.
- A server whose audit key file is missing no longer creates a new key over
  an existing audit log (which could never verify it); it refuses to start
  and says why.

## v0.6.0

Rewrap no longer stops at a report. It reaches the places teams said it
missed (Kubernetes, Windows and Active Directory, network traffic, database
connections, and source code read with its syntax), and it fixes more of
what it finds: certificates are reissued over ACME, into AWS Certificate
Manager or through cert-manager, and CMS/S-MIME files and ZIP archives are
re-encrypted in place. Plans handle shared infrastructure and the OMB
M-26-15 migration plan, trackers connect from the browser, and the
benchmark now compares Rewrap with other open-source tools on the same
corpus.

### Added: places Rewrap reaches

- **Kubernetes scanner.** `rewrap k8s` reads a cluster's Secrets, Ingress
  TLS, cert-manager Certificates and Istio mutual TLS policies and reports
  the algorithms they use, plain-HTTP Ingresses and mutual TLS that is off
  or not enforced. It only reads and never keeps a secret's value. Signs in
  with any kubectl context (exec plugins such as EKS, GKE and AKS work), a
  JSON kubeconfig, or the pod's service account; a least-privilege
  ClusterRole is in `deploy/kubernetes/scanner-rbac.yaml`. Agents scan
  `k8s://in-cluster` or `k8s://CONTEXT` sources, and the setup wizard
  offers a Kubernetes source. Tested on a kind cluster in CI; the detection
  benchmark has a Kubernetes category. See docs/kubernetes.md.
- **Windows certificate stores and AD CS templates.** `rewrap windows`
  reads the machine's and user's certificate stores: each certificate's
  algorithm, size, hash and expiry, and whether its private key is in
  software, the TPM or a smart card and whether it can be exported. It
  also reads AD CS certificate templates, from Active Directory on a
  domain-joined machine (`--ad`) or an ldifde export anywhere: algorithm,
  minimum key size, hash, validity, version 1 templates, and the ESC1
  pattern. Agents scan `winstore://` and `adcs://ad` sources; the setup
  wizard offers both. Tested on a Windows runner with seeded certificates;
  the detection benchmark has a Windows category.
- **Passive discovery from network logs.** `rewrap traffic` reads Zeek
  `ssl.log`, `ssh.log` and `x509.log` (TSV or JSON, gzip too) and firewall
  TLS / decryption logs exported as CSV (PAN-OS column names and common SIEM
  names), and reports every endpoint seen in real traffic: how many
  connections used a post-quantum key exchange, which clients did not,
  protocol versions, ciphers and server certificates. Nothing is contacted.
  Agents read a log folder on a schedule with a `traffic://` source; the
  setup wizard offers it. See docs/traffic.md.
- **Database connection TLS.** `rewrap scan tls+postgres://host` and
  `tls+mysql://host` check PostgreSQL, MySQL and MariaDB servers, which
  start TLS inside their own protocol: whether TLS is offered at all
  (plaintext is high risk), versions, cipher suites, post-quantum key
  exchange and the certificate, without credentials. Every database column
  scan (CLI or agent) now adds this finding for the server it reads.
- **Deeper code analysis.** Go, Python, Java (and Kotlin) and JavaScript
  (and TypeScript) are now read with their syntax instead of text patterns:
  crypto calls in comments, docstrings and strings are no longer reported,
  import aliases are resolved, and key sizes, curves and cipher modes are
  read from arguments and constants (RSA-1024, ECDSA-P224, AES-ECB through
  a constant). On a harder benchmark corpus the old matcher scored 80%
  precision and 83% recall; the new analysis 100% and 100%.

### Added: fixing what it finds

- **Reissue certificates.** `rewrap cert renew` orders a new certificate
  with a new key over ACME (Let's Encrypt, or a private CA such as step-ca
  with `--acme-directory`), proves the domains with HTTP-01 (its own
  responder or a webroot), and replaces the files with backups; with
  `--acm-arn` it re-imports into the same AWS Certificate Manager ARN so
  load balancers pick it up unchanged. `rewrap cert acm-request` requests a
  stronger ACM certificate; `rewrap cert k8s-renew` reissues a cert-manager
  Certificate with a new key algorithm and waits for it. Tested against
  Pebble, moto's ACM and cert-manager on kind.
- **CMS / S/MIME and ZIP migration.** `--policy cms-pq` re-encrypts CMS
  enveloped data (S/MIME messages, `.p7m`, `openssl cms` output) from RSA
  or ECDH recipients to ML-KEM recipients (RFC 9629, AES-256-GCM), keeping
  DER, PEM or S/MIME form; the result opens in OpenSSL 3.6+.
  `rewrap cms keygen` creates the ML-KEM key pair. `--policy zip-aes256`
  re-encrypts ZipCrypto and AES-128 ZIP entries with WinZip AES-256 under
  the archive's password (read from a file, never the command line),
  keeping everything else; the result opens in 7-Zip and WinZip. Both are
  verified by decrypting the result before the original is replaced. The
  scanner now tells WinZip AES-128 from AES-256.
- **Crypto misuse for Python and Java.** `rewrap misuse` now checks Python
  and Java/Kotlin too, with 14 rules (ECB mode, fixed IVs and nonces,
  hardcoded keys, short RSA/DSA keys, disabled TLS verification and
  trust-all managers, weak PBKDF2, `random`/`java.util.Random` secrets),
  each measured on a labelled corpus (60 cases across Go, Python and Java,
  100% precision and recall). Suppress with `# rewrap:ignore` or
  `// rewrap:ignore`.

### Added: planning and tracking

- **Shared places have one accountable owner.** When several applications
  in the CMDB claim a place equally (a shared server, bucket or library),
  the finding is no longer silently given to whichever comes first. The
  application marked as a platform owner (`"platform": true`, or a Platform
  column in the CMDB) is accountable; the others list the finding as shared
  on their tickets, show "waiting on shared fix", and their tickets close
  with the same clean rescan. Ties without a platform owner are listed on
  the Plan page under "Shared between applications" for someone to
  confirm. The finding counts once in totals.
- **Connect Jira or ServiceNow in the browser.** Administrators connect a
  tracker from the Plan page's Tickets panel instead of editing the
  server's configuration file and environment: address, project or table,
  credentials, how often to sync, and whether places without an owner get
  tickets. **Test connection** signs in and reads the project or table
  without changing anything. The token or password is stored encrypted
  (AES-256-GCM, key derived from the audit key outside the database), is
  never sent back or audited, and is not reused for a different address.
  A tracker in the configuration file still takes precedence. API:
  `GET/PUT/DELETE /api/v1/ee/tickets/settings`, `POST /api/v1/ee/tickets/test`.
- **Federal migration plan (OMB M-26-15).** `rewrap board --format
  federal-plan` and the Plan page's **Migration plan (M-26-15)** write one
  row per system: fix or replace (replace when the CMDB says it cannot
  support post-quantum cryptography or its vendor has no plan; fix when the
  CMDB says it can or every finding is in files Rewrap upgrades or on TLS
  1.3 services; review otherwise), the key establishment and signature
  deadlines that apply (2030 and 2031 for High Value Assets and high-impact
  systems, 2035 for the rest), the memo phase of the target date and
  whether it is late, and whether the system's TLS services negotiate TLS
  1.3 (required by 2 January 2030). The CMDB import reads a `pqc_support`
  column. See docs/federal-inventory.md.

### Added: measuring

- **A public benchmark comparison.** The benchmark corpus now has samples
  made by openssl, ssh-keygen, keytool, gpg, age and zip, and
  `scripts/bench/compare.sh` runs gitleaks, cbomkit-theia and semgrep's
  cryptography rules on the same corpus, each scored on what it claims to
  cover. Results and the commands to reproduce them are on the "Compared
  with other tools" page; a weekly workflow reruns it.

### Upgrade notes

- Scans of Go, Python, Java and JavaScript source now name key sizes,
  curves and modes (RSA-1024 rather than RSA) and no longer report crypto
  calls that appear only in comments or strings: finding counts for source
  code can change between v0.5 and v0.6 scans of the same code.
- `rewrap misuse` now also checks Python and Java/Kotlin files. A CI gate
  such as `rewrap misuse . --fail-on medium` can report findings it did
  not report before; suppress a reviewed one with `# rewrap:ignore <rule>`
  or `// rewrap:ignore <rule>`.
- Database column scans add a finding for the server's connection TLS; a
  server without TLS lowers the score.
- Encrypted ZIP archives are reported as WinZip AES-128, AES-192 or
  AES-256 instead of "WinZip AES".
- Two built-in policies are new, `cms-pq` and `zip-aes256`. Agents read
  new optional configuration: `cms_keys`, `cms_recipients`,
  `zip_password_file`, `zip_new_password_file`, and the source kinds
  `k8s://`, `traffic://`, `winstore://` and `adcs://ad`.
- The Helm chart is 0.3.0.

## v0.5.1

Fixes found while running v0.5.0 for real: the installer copes with a
release that is still being published or was tagged by mistake, the Agents
page shows the right commands for each computer, and the README explains
how to connect single sign-on.

### Added

- **Single sign-on setup in the README**: the three steps to connect an
  OpenID Connect identity provider, with the issuer and groups notes for
  Microsoft Entra ID, Okta and Google.

### Fixed

- **The installer skips a latest release whose tag is not a version.** A
  release tagged `v.0.5.1` by mistake (since deleted) made every
  `install.sh` run stop with "not a release version". Asked for the latest
  release, the installer now skips such a tag like one still being
  published and installs the newest proper release, saying so. A malformed
  version asked for with `REWRAP_VERSION` is still refused.
- **API token expiry is labelled correctly.** The form said "0 = never",
  but tokens always expire: 0 meant the 90-day default, and one year is the
  most. The field now reads "Expires in (days, at most 365)" and accepts 1
  to 365.
- **The Agents page shows the right commands for your computer.** After
  Register agent it showed only the Linux commands, with `sudo` and a
  placeholder server address; on a Mac, `sudo` then asked for a password
  and the address was wrong. It now has the same Linux, macOS (Homebrew,
  no `sudo`) and Windows tabs as the setup guide, with this server's
  address filled in, and both open on the visitor's own platform. The
  setup guide's macOS tab no longer shows a stray "null".
- **The installer no longer fails while a release is being published.** A
  release is public a few minutes before its build has uploaded the files.
  Asked for the latest release in that window, `install.sh` now installs the
  newest release whose archive and signature are already there, says so,
  and suggests running it again. A version asked for with `REWRAP_VERSION`
  is never swapped. The CI install test expects the same.

## v0.5.0

A team can now run Rewrap themselves in an afternoon: one command starts a
server, agents install like any other software, a setup guide in the browser
reaches a first report, the CMDB gives every finding an owner, the work
lands as tickets in Jira or ServiceNow that close themselves when a rescan
proves the fix, and leaders get trends. Federal agencies can export the
yearly OMB M-23-02 inventory. One page, docs/team-guide.md, walks through
all of it.

### Upgrade notes

- **The setup guide opens for administrators** on their first sign-in in
  each browser session until it is finished or skipped, including on
  servers upgraded from v0.4.0 that already have scans. **Skip setup**
  closes it for good.
- **The Overview leads with progress** (the share of findings already
  post-quantum or fixed); the exposure score is still shown, with what
  holds it down.
- **No database or configuration changes are required.** The server
  configuration file gains an optional `tickets` section; existing files
  keep loading. Agents from v0.4.0 keep working with a v0.5.0 server.
- **Helm chart 0.2.0** defaults to this release's image (`appVersion`
  0.5.0; it had not moved since v0.2.0).

### Added

- **`rewrap up`: a team server in one command.** With Docker installed, it
  starts PostgreSQL, the server and an agent, registers the agent, runs a
  first scan through the server and prints the result. Secrets are generated
  once and kept; the web UI listens on 127.0.0.1 only. `--scan` points the
  agent at a folder (read-only). See docs/control-plane.md.
- **Agent installers for Linux, macOS and Windows.** Releases include `.deb`
  and `.rpm` packages with a hardened systemd service that runs the agent as
  its own `rewrap` user, and a Windows `.msi` that registers the
  `RewrapAgent` service. The Homebrew formula gains `brew services` support.
  `rewrap-agent enroll` sets the server, sources and token in one command,
  reading the token so it stays out of shell history.
- **Run Rewrap for your team**: a one-page guide (docs/team-guide.md) from
  install to the first tickets, with backups, upgrades and what to do when
  something goes wrong. `rewrap up` now writes `config/server.json` for team
  settings (tickets, single sign-on, audit forwarding) and passes Jira,
  ServiceNow and single sign-on credentials from `.env` to the server.
  From following it as a first-time user: the setup guide now opens on
  first sign-in after `rewrap up` too; sign-in accepts the token pasted with
  its quotes from `.env`; the Agents page shows the enroll commands; the
  Jobs form picks an online agent; a ticket sync that fails says so instead
  of "nothing to change"; errors in the server's configuration file name
  the line and column; the board report uses the organization name from
  the setup guide; and the agent started by `rewrap up` keeps a fixed host
  name, so its findings stay matched to their owner.
- **Setup guide in the web UI.** A new installation opens a four-step guide
  for administrators: name the organization, choose what to scan, connect an
  agent (install and enroll commands filled in for Linux, macOS or Windows),
  and run the first scan, ending on the score and the findings to fix first.
- **Owners from your CMDB.** `rewrap owners import` and the Plan page's
  Import owners read a CSV or ServiceNow export (one row per server, bucket
  or path) and assign every finding its application, owner and team. The plan
  shows the share of findings at risk with an owner and lists the places no
  application claims. `rewrap owners check --min-coverage` gates CI. Planning
  patterns gain `host:NAME` and `bucket:NAME`; agents record the host they
  scanned on, and `rewrap scan --host` does the same for CLI scans.
  Retired or decommissioned assets are left out of an import.
- **Tickets in Jira and ServiceNow.** `rewrap tickets sync` and the Plan
  page's Tickets panel open one ticket per application with findings at risk,
  assigned through its owner and team, update it only when its findings
  change, and resolve it when a rescan shows them fixed. Tickets are found
  again by a stable key (a Jira label, ServiceNow's correlation_id), so there
  are no duplicates. The CLI previews until `--apply`; the server can sync on
  a schedule (`tickets` in the server configuration).
- **Trends.** A Trends page shows findings at risk, critical findings and
  progress (the share already post-quantum or fixed) over 30, 90 or 365 days,
  for the organization and for each application with its change, and exports
  CSV. History is rebuilt day by day from stored scans.
- **The Overview leads with progress**: the share of findings already safe,
  with its change over 90 days and a chart. The exposure score stays beside
  it, with what holds it down; it is a strict verdict that stays low while
  any critical finding remains, so in a large estate it rises only near the
  end. The overview API gains `progress`.
- **Federal inventory export (OMB M-23-02).** `rewrap board --format federal`
  and the Plan page's Federal inventory write the annual inventory of
  quantum-vulnerable cryptography: one row per system, algorithm and
  function, prioritized by High Value Asset, FIPS 199 impact and how long the
  data must stay protected, and say which systems lack a FISMA ID, FIPS 199
  level or HVA flag. The CMDB import reads those fields too. See
  docs/federal-inventory.md.

### Security

- **Builds use Go 1.27.5** (release archives, container image, CI). It fixes
  four Go standard-library vulnerabilities that govulncheck reports as
  reachable from Rewrap: GO-2026-7038 (encoding/json), GO-2026-7049 and
  GO-2026-7051 (net/http), and GO-2026-7052 (net/http HTTP/2). v0.4.0 binaries
  were built with Go 1.27.4.

### Fixed

- **Reports no longer claim that only file headers are read.** Text files,
  archives and database columns are read further; the footer now says the
  scan was read-only.
- **An empty result is explained.** When no cryptography is found, the HTML
  report says nothing is at quantum risk but that this does not mean the data
  is protected, instead of "0 of 0 protected objects".

## v0.4.0

The first release under the Functional Source License. Functionally it is
v0.3.0 with the new license; earlier versions are retracted.

### Upgrade notes

- **New license.** Rewrap stays free to use, modify and self-host for any
  purpose, at any scale, including in production. Offering it, or a
  modified version, in a competing commercial product or service now needs
  a commercial license. Each release becomes Apache-2.0 two years after it
  is published. See LICENSING.md.
- **v0.1.0 to v0.3.0 are retracted** in go.mod: `go get` and `go install
  @latest` skip them, and Go warns anyone who pins one. They keep their
  original Apache-2.0 / AGPL-3.0 terms. Upgrade to v0.4.0.

### Changed

- **License: Functional Source License (FSL-1.1-ALv2).** Rewrap
  stays free to use, modify and self-host for any purpose, at any scale,
  except offering a competing commercial product or service. Each release
  becomes Apache-2.0 two years after it is published. The SDKs (`sdk/`) stay
  Apache-2.0 and the RWP specification stays CC-BY-4.0. v0.3.0 and earlier
  keep their Apache-2.0 / AGPL-3.0 terms. See LICENSING.md.

## v0.3.0

Rewrap is now easy to try: one command installs a verified release without
Go, and the score shows progress. This release adds a published detection
benchmark (its first run found and fixed six scanner gaps), integrations
for the tools security teams already use, and the materials for an
independent review.

### Upgrade notes

- **Exposure scores change.** The same data scores higher than in v0.2.0
  (see "Changed" below). A CI gate on the GitHub Action's `score` output
  may need a new threshold. `--fail-on` gates on finding risk and is
  unaffected.
- **More findings, by design.** DER private keys, keys indented in YAML,
  and OpenSSL 3 key generation in C are now detected. Java and PKCS#12
  keystores holding RSA or EC keys are now rated quantum-vulnerable. A scan
  of the same data can report more than v0.2.0 did.
- **Java SDK** now depends on Bouncy Castle 1.87 (`bcprov-jdk18on`), which
  moved its ML-KEM classes. If your application pins an older Bouncy
  Castle, update it with the SDK. The SDK's API is unchanged.
- **Builds use Go 1.27.4** (release archives, container image, CI). The
  minimum for `go install` stays Go 1.26.

### Added

- **One-command install without Go.**
  `curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh` installs
  the latest release on Linux and macOS, and only after proving it came from
  the release workflow: by its Sigstore signature (cosign), its GitHub
  attestation (gh), or checksums the docs site copied from a release it had
  verified. With none of these it refuses instead of trusting a checksum
  downloaded next to the archive.
- **Homebrew:** `brew install miteshpant/tap/rewrap`, with the formula
  updated by each release.
- **Integrations** ([docs](docs/integrations.md)): pre-commit hooks
  (`rewrap-scan`, `rewrap-misuse`), a GitLab CI template, a Helm chart for
  the server and agents, and a Dependency-Track upload example. CBOMs from
  other tools, such as the CycloneDX project's examples, import with the
  right verdicts. Rewrap's CBOM output is checked against the official
  CycloneDX 1.6 schema in CI.
- **Detection benchmark** ([docs](docs/benchmark.md)): precision, recall
  and verdict accuracy per category, on a labelled corpus of real files
  (keys, certificates, keystores, encrypted files, archives, source code in
  12 languages, look-alikes) and live local TLS and SSH servers. It is
  regenerated in CI, which fails on a regression or a stale table. The
  corpus can be exported with labels for scoring other scanners.
- **Governance:** `MAINTAINERS.md`, `GOVERNANCE.md` (roles, how to become
  a maintainer, two approvals for format and cryptography changes once
  there are two maintainers), and a "where to start" section in
  `CONTRIBUTING.md`.
- **Independent review package** ([docs](docs/audit.md)): the scope in
  priority order, nine questions for reviewers (from the KEM combiner to
  the audit chain), and the materials that already exist.

### Fixed

Gaps found by the first run of the detection benchmark:
- PKCS#8, PKCS#1 and SEC 1 private keys stored as DER are now detected.
- PEM keys indented inside YAML or code are now detected.
- C code using OpenSSL 3 key generation (`EVP_RSA_gen`, `EVP_EC_gen`,
  `EVP_PKEY_Q_keygen`, `EVP_PKEY_CTX_new_from_name`) is now detected.
- An empty PEM block (header and footer only) is no longer reported as a
  key.
- Java keystores: the certificates inside are read, so an RSA or EC
  keystore is rated quantum-vulnerable.
- PKCS#12 files holding a private key are rated quantum-vulnerable, like
  encrypted PKCS#8 keys: the key type is hidden by the password, but such
  keys are RSA or EC in practice.

### Changed

- **Exposure score no longer saturates.** In v0.2.0 any four critical
  findings scored 0, so a small problem and a huge one looked the same and
  progress was invisible until most findings were fixed. The worst finding
  still sets the ceiling (below 40 with any critical finding, 70 with any
  high, 90 with any medium), but below it the score now falls smoothly with
  the weighted count of findings: 1 critical scores 36, 10 score 20, 40
  score 3. Harmless files still never raise it. Expect higher numbers than
  v0.2.0 for the same data, including in the GitHub Action's `score` output.
- Reports, the CLI summary and the dashboard say what holds the score down
  ("Held below 40 by 10 critical findings").
- **Dependencies:** Go 1.27.4; TypeScript SDK built with TypeScript 7;
  Java SDK on Bouncy Castle 1.87, gson 2.15 and JUnit 6; updated GitHub
  Actions (Node 24 runtime). Dependabot now groups minor and patch updates,
  one pull request per ecosystem. The container workflow builds the image
  on pull requests that change it, without pushing. Maven retries Maven
  Central on 429 and 503.

## v0.2.0

Rewrap is now free and open source, every feature included: the server
includes single sign-on, users and roles, compliance packs, planning and
audit export, with no license key. This release also fixes the findings of a
full adversarial review of the project.

### Upgrade notes

- **Migration re-keys by default.** `rewrap migrate` now gives each file a
  new data key and re-encrypts it. The old header-only rewrap kept the data
  key, so copies taken before the upgrade stayed exposed. Pass
  `--header-only` for the old behaviour (see docs/migrating.md).
- **One server binary.** `rewrap-server-ee` is gone: `rewrap-server`
  includes every feature, configured as before with `REWRAP_EE_CONFIG`.
  `license_file` in that file is accepted and ignored.
- **HSM builds** use `-tags hsm` (cgo) instead of `-tags ee`.
- **Secure defaults.** Session cookies are `Secure` (set
  `"secure_cookie": false` only for a local plain-HTTP trial); agents refuse
  plain `http://` server URLs except on loopback; personal API tokens expire
  after 90 days by default and one year at most.
- **Audit key.** The server seals the audit log with a key stored in
  `<db>.audit-key` (or `--audit-key`). Back it up with the database; with
  PostgreSQL it is required.
- **Scores change.** Incomplete scans are labelled "partial" or "not
  assessed", and scores are capped by the worst finding, so expect lower
  numbers than v0.1.0 for the same data.
- **File scans** default to a 10-year secrecy horizon, like the rest of
  Rewrap.
- **Python SDK** needs `cryptography` 48 or later.
- The database schema is upgraded automatically on start.

### Added

- PostgreSQL support for the control plane; several servers can share one
  database.
- `rewrap azure` (Key Vault, Application Gateway) and `rewrap gcp` (Cloud
  KMS, load balancer SSL policies, certificates); `rewrap aws` adds Classic
  Load Balancers, API Gateway and CloudFront.
- SSLv3 detection, TLS servers that support but do not prefer post-quantum
  key exchange, weak cipher suites, SSH MACs, legacy protocol versions in
  cloud TLS policies.
- Source code scanning for PHP, Ruby and Swift, and for key use (not only
  generation) in Go.
- Deep scanning of archives and keys embedded in text files (`--shallow` to
  turn it off).
- `rewrap verify --require-pq`, and a clear label on classical-only
  signatures.
- Microsoft Entra ID sign-in through its verified-email claim
  (`email_verified_claim`).
- Signed, reproducible releases with build provenance and SBOMs;
  `rewrap version --verify` prints the exact verification commands.
- The GitHub Action verifies release binaries before installing them.
- Publishing workflow for the Python, TypeScript and Java SDKs (off until
  enabled).
- The Quantum Readiness Index (`rewrap index`) and the Rewrap GitHub Action.
- Roadmap phases 1-6: post-quantum OpenPGP and age upgrades, migration
  planning and board reports, supply-chain scanning, safe-rollout tooling and
  crypto-misuse detection for Go.

### Fixed

- Migration replaces a file only if it is unchanged since it was read, keeps
  owner, mode and extended attributes, refuses hard-linked files, stages
  next to the target, and skips journal entries only when the file is
  unchanged.
- The agent checks paths after resolving symlinks, matches database sources
  exactly and redacts credentials before reporting them.
- The server recomputes uploaded scan summaries and stamps its own time;
  jobs have leases, heartbeats and cancellation.
- Deleting the newest audit entries is detected; audit write failures turn
  `/healthz` unhealthy.
- SSO login state is bound to the browser; users removed in the identity
  provider are deprovisioned.
- Inventory requests at 40 sources x 25,000 findings: from 9.1 s and 2.8 GB
  to about 150-200 ms and 17 MB.
- Many detection fixes: ECDH and encrypted private keys, expired
  certificates, short DER certificates, TLS library versions, the algorithm
  classifier, CycloneDX asset types.

### Licensing

- Libraries, SDKs, the CLI and the HSM provider: Apache-2.0. Server, agent
  and team features: AGPL-3.0. Specification: CC-BY-4.0. See LICENSING.md.

## v0.1.0

First release: the RWP format, Go SDK and CLI, file, S3, TLS and SSH
scanning, verified migration, hybrid signatures, CycloneDX CBOM export, the
control plane with agents, KMS providers, the Python, TypeScript and Java
SDKs, and an enterprise edition (SSO, roles, compliance packs) under a
commercial license. Release archives carry checksums only (no signatures or
provenance).
