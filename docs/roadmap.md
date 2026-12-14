# Roadmap

Rewrap already finds quantum-vulnerable cryptography and upgrades the common
file formats (see [Roadmap to v0.4](roadmap-v0.md) for what's done). The next
twelve months turn it into something a security team runs end to end on its
own: **discover, prioritize, plan, fix, verify and report**.

## How to read this page

- Work is split into three phases. Each phase is a GitHub
  [milestone](https://github.com/miteshpant/rewrap/milestones) and ends with a
  release.
- Every step says what gets built, how we check it's delivered, and its
  status: ⬜ not started · 🟡 in progress · ✅ done.
- When a step is done, its **Result** cell gets a real, measured number or a
  link to the evidence (a CI run, a benchmark, a release). No step is marked
  done without one.
- Each phase ends with a **gate**: the conditions that must hold before the
  next phase starts.
- The [scorecard](#scorecard) at the bottom gets new numbers at every gate,
  so progress is visible over time.

## Starting point (v0.4.0, December 2026)

Measured with [`scripts/baseline.py`](https://github.com/miteshpant/rewrap/blob/main/scripts/baseline.py) on a 4-CPU Linux
machine. Run it yourself: `python3 scripts/baseline.py`.

| Measure | Result |
| --- | --- |
| Scan 100,000 files (289 MB) | 5.7–6.0 s, 36 MB peak memory |
| Planted files with cryptography found | 467 of 467 |
| Ordinary files wrongly flagged | 0 of 99,500 |
| Download, demo data and first HTML report (scripted, clean machine) | 3.5 s |
| Detection benchmark categories | 9 ([benchmark](benchmark.md)) |
| Largest scan tested | 100,000 files |

---

## Phase A (to March 2027): a team can run it in an afternoon

[Milestone](https://github.com/miteshpant/rewrap/milestone/1) · ships as
v0.5.0

**Goal:** a security team with no help goes from nothing to a working
inventory, with owners and tickets, in one afternoon.

| Step | What gets built | Done when | Status | Result |
| --- | --- | --- | --- | --- |
| A1 One-command self-hosting | `docker-compose.yml` with the server, PostgreSQL and one agent, plus `rewrap up` to write and start it | CI brings the stack up, checks `/healthz` and completes a scan job; a timed run on a fresh VM takes under 10 minutes | 🟡 | `rewrap up` and the CI job `self-hosting` built. With images already downloaded: 7 s (root) and 11 s (non-root user) from nothing to a finished first scan. Fresh-VM timing, including image downloads, still to do |
| A2 Agent installers | Linux (deb, rpm, systemd), macOS (Homebrew service) and Windows (MSI, Windows service) packages, plus `rewrap-agent enroll` | CI installs each package in a clean machine and the agent completes a job | 🟡 | All three platforms built. The .deb and .rpm install on clean Debian 12 and Rocky Linux 9, and the agent completes a scan job as the `rewrap` user; packages are reproducible. CI also runs the .deb as a real systemd service, the formula with `brew services`, and the MSI as a Windows service on a clean Windows runner. Still to do: one design partner installs on a real host |
| A3 First-run wizard | Guided setup in the web UI: organization, agent token, sources (folders, buckets, cloud accounts, domains), first scan | A browser test covers the whole wizard; a first-time user gets a report in 15 minutes or less, timed | 🟡 | Built. In a browser test against a real server and agent, the guide goes from sign-in to first results in 17 s (scripted); CI runs it on every change. Still to do: a first-time user, timed, by hand |
| A4 Owners and applications | Import a CSV or ServiceNow CMDB export that maps hosts, buckets and repos to applications and owners; findings get owners automatically | Tests with a sample CMDB; on real data, at least 90% of findings get an owner | 🟡 | Built: CSV and ServiceNow JSON import (CLI and Plan page), host and bucket matching, owner coverage and gap list. On a realistic dummy ServiceNow CMDB (156 servers, 25 applications, retired servers, missing owners, mixed naming) against 157 real scans: 427 of 427 findings at risk got exactly the right owner, 93% coverage, and the 7% left were the planted gaps (shadow IT, servers without an application). Kept as a regression test. Still to do: a partner's real CMDB |
| A5 Ticketing | Jira and ServiceNow: one ticket per system or finding group, no duplicates, closed automatically when a rescan shows the fix | Integration tests against a Jira Cloud sandbox and a ServiceNow developer instance | 🟡 | Built: Jira Cloud and ServiceNow, one ticket per application (and optionally per unowned place), found again by a stable key, updated only on change, closed when a rescan shows the fix, re-opened if closed too early; preview by default, flood guard. Tested against fakes that follow each API's rules: the dummy 156-server CMDB opens 32 tickets and a second run changes nothing. Still to do: a Jira Cloud sandbox and a ServiceNow developer instance, then a partner |
| A6 Trend dashboard | Exposure score and critical findings over time, per organization and per system, with CSV export | Tests with scans seeded across dates | 🟡 | Built: Trends page and API (organization and per application, 30/90/365 days, CSV). Tested with seeded history (exact values per day) and in a browser on the dummy 156-server company with 13 weeks of history: at risk 603 → 244, progress 0% → 59%, 18 applications improving and 7 stalled shown. Still to do: two or more real scans over time at a partner |
| A7 Government inventory export | Export with the fields US federal agencies report for quantum-vulnerable systems | Field mapping checked against current OMB guidance and documented | 🟡 | Built: `rewrap board --format federal` and Plan → Federal inventory: one row per system, quantum-vulnerable algorithm and function, prioritized (HVA, FIPS 199, protection years), with FISMA ID, FIPS 199, HVA, hosting and OS from the CMDB and a report of what is missing. Mapping documented against M-23-02 and M-26-15, marking which columns rest on the memo and which on public descriptions of the reporting instructions. Still to do: review by someone who files the report |
| A8 "Run Rewrap for your team" guide | One page from install to first tickets, and a 10-minute video | A new team follows it alone with no blocking gaps | 🟡 | Built: [Run Rewrap for your team](team-guide.md), seven steps from install to tickets, plus backups, upgrades and troubleshooting. A first-time reader followed it literally against a real installation; all 9 gaps they hit were fixed (the setup guide now opens after `rewrap up`, a pasted token with quotes signs in, the Agents page shows the enroll commands, tracker errors are no longer shown as "nothing to change", config errors name the line, the board report uses the organization's name, the bundled agent keeps a fixed host name, and `rewrap up` gained a place for ticket and sign-in settings). A captioned walkthrough video was recorded from a real installation. Still to do: a narrated video, and a team outside the project following it |
| A9 Release v0.5.0 | Tag the Phase A release | Release workflow green; fresh `brew upgrade` and compose installs both work | 🟡 | Versions, changelog and Helm chart updated for v0.5.0. Still to do: tag, release workflow, and fresh `brew upgrade` and `rewrap up` installs from the published release |

**Gate A:** teams run Rewrap at least weekly; a new user reaches a first
report in 15 minutes or less; findings have become tickets in a real team's
tracker.

---

## Phase B (to June 2027): coverage that closes the loop

Ships as v0.6.0

**Goal:** Rewrap doesn't stop at a report. It reaches the places teams say it
misses, and it fixes the most common findings, certificates included.

| Step | What gets built | Done when | Status | Result |
| --- | --- | --- | --- | --- |
| B1 Certificate lifecycle | ACME (public and private CAs), AWS Certificate Manager and cert-manager integrations to reissue weak or expiring certificates | Integration tests against Pebble, a local AWS emulator and a kind cluster; a real certificate reissued through Rewrap | 🟡 | `rewrap cert renew` (ACME, HTTP-01, files with backups, ACM re-import), `acm-request`, `k8s-renew` (cert-manager); CI: Pebble, moto, kind with cert-manager. Still to do: a partner reissues a real certificate |
| B2 Kubernetes scanner | Read-only scan of Secrets, TLS Secrets, Ingress TLS and service-mesh mTLS policy | End-to-end test on a kind cluster; Kubernetes category added to the benchmark | 🟡 | `rewrap k8s`, kind test in CI, benchmark category |
| B3 Windows certificate stores and AD CS | Machine and user certificate stores, and AD CS templates (algorithm, key size, validity) | CI on a Windows runner with seeded certificates; Windows category in the benchmark | 🟡 | `rewrap windows`; seeded Windows CI job; Windows benchmark category |
| B4 Passive network discovery | Import Zeek `ssl.log`/`ssh.log` and firewall TLS logs to see what's negotiated in real traffic | Fixture logs produce exactly the expected findings | 🟡 | `rewrap traffic`: Zeek TSV/JSON, x509 join, firewall CSV; agent `traffic://` sources |
| B5 Deeper code analysis | Syntax-aware analysis for Go, Python, Java and JavaScript (key sizes, modes); misuse rules for Python and Java | A harder source-code corpus in the benchmark; precision and recall published with no regression | 🟡 | Syntax-aware inventory for Go, Python, Java, JavaScript (sizes, curves, modes, aliases, constants); 14 Python and Java misuse rules; harder source corpus: 100% vs 80% precision / 83% recall for the old matcher |
| B6 CMS and ZIP migration | Upgrade CMS enveloped data to ML-KEM recipients (RFC 9629); re-encrypt ZipCrypto archives with AES-256 | Round-trip tests; output opens in OpenSSL (CMS) and 7-Zip (ZIP) | 🟡 | `cms-pq` and `zip-aes256` policies; CI decrypts with OpenSSL 3.6 and extracts with 7-Zip |
| B7 A harder, public benchmark | Sanitized real-world samples; other open-source inventory tools run on the same corpus | Results page published with reproducible commands; CI still gates on regressions | 🟡 | Tool-made samples (openssl, ssh-keygen, keytool, gpg, age, zip); gitleaks, cbomkit-theia and semgrep crypto rules scored on the same corpus; results page with reproducible commands and a weekly workflow. Still to do: samples from outside contributors |
| B8 Shared components across applications | A finding several CMDB applications claim (a shared library, a shared host) shows on each application's ticket as shared, with one accountable owner; tied matches are flagged instead of given silently to the first application | Tests with two applications claiming one host: the tie is listed, each ticket names the shared finding, one clean rescan closes it for all | 🟡 | Built: ties are found, a platform owner decides them (`platform` in the plan or a Platform CMDB column), shared findings appear on every claiming application's ticket and close with one rescan, undecided ties are listed for confirmation, totals count once. Tested in Go (plan, import, tickets) and in the owners browser test. Still to do: a partner's CMDB with shared hosts |
| B9 Federal migration plan (OMB M-26-15) | Extend the federal export to the migration plan: fix or replace per system, target dates grouped into the memo's phases, and a TLS 1.3 check against the January 2030 requirement | Every system on the sample company has all three; the mapping is checked against the memo and documented | 🟡 | Built: `rewrap board --format federal-plan` and Plan → Migration plan (M-26-15): one row per system with fix, replace or review and why, the deadlines that apply, the target date's phase and schedule, and the TLS 1.3 verdict from scanned services; a `pqc_support` CMDB column. Mapping documented with the caveat that dates follow public summaries of the memo. Tested in Go and in the browser (9 systems for the sample company). Still to do: review by someone who files the plan |
| B10 Connect Jira or ServiceNow in the browser | A settings form on the Plan page: address, project or table, credentials stored encrypted, Test connection, sync schedule | A browser test connects a fake Jira, refuses a wrong token, syncs, and never shows the token in the page, the API or the audit log | 🟡 | Built: Plan → Tickets → Connect Jira or ServiceNow, with Test connection and Disconnect. Tokens are encrypted with AES-256-GCM under a key derived from the audit key, never returned or audited, and not reused for a changed address; a tracker in the configuration file still wins. Still to do: a partner connects their real tracker this way |
| B11 Database connection TLS | Check whether PostgreSQL and MySQL servers offer TLS, which versions and ciphers, and post-quantum key exchange (both protocols start TLS inside their own handshake, so `tls://` scans can't reach them today) | Tests against PostgreSQL and MySQL containers with and without TLS; findings appear alongside the database's column scan | 🟡 | `tls+postgres://` and `tls+mysql://` targets (protocol opening, then the full TLS checks); a TLS finding next to every database column scan; tested on PostgreSQL, MySQL and MariaDB with and without TLS |
| B12 Release v0.6.0 | Tag the Phase B release | Release workflow green; fresh installs work | 🟡 | Versions, changelog (with upgrade notes) and Helm chart 0.3.0 updated for v0.6.0. Still to do: publish the release, then check the release workflow and fresh installs |

**Gate B:** a real team fixed something end to end through Rewrap (a
reissued certificate or a migrated file) and a rescan showed their score
rise; the benchmark is published with the new categories.

---

## Phase C (to December 2027): ready for the largest teams

Ships as v1.0.0

**Goal:** a cautious enterprise can run Rewrap at scale and trust it with its
data.

| Step | What gets built | Done when | Status | Result |
| --- | --- | --- | --- | --- |
| C1 Independent audit | The review scoped in [audit.md](audit.md) | Report published; every finding has a fix, a regression test and a CHANGELOG note | 🟡 | v0.7.0: internal [pre-audit review](pre-audit-review.md) found and fixed 23 issues, each with a test; the independent review is not commissioned yet |
| C2 Scale and reliability | Load test with 10 million objects and 1,000 agents; high-availability guide; backup and restore | Results and setup published; restore drill repeated each release | ✅ | v0.7.0: 10 million objects from 1,000 agents with no errors in 149 MB ([results](scale.md)); `rewrap-server backup` and `restore`, drilled in CI and before each release; [high availability](high-availability.md) with a failover test in CI |
| C3 Enterprise access | Permissions per system or business unit, SCIM provisioning, tenants for service providers | Tests for each permission rule; users provisioned through SCIM | 🟡 | v0.7.0: access limited to systems or business units, fail-closed on every route; SCIM 2.0 tested with the request shapes Okta and Entra send; [tenants](msp.md). Still to do: a partner provisioning users from their own identity provider |
| C4 Support tiers | Published support options with response times | Published | ⬜ | |
| C5 Ecosystem | CBOM exchange with CBOMkit, Dependency-Track, SIEM apps (Splunk, Microsoft Sentinel), a cloud marketplace listing | Each has a tested example in the docs | 🟡 | v0.7.0: round trip with cbomkit-theia and upload to a running Dependency-Track in CI; Splunk app and Sentinel template, with their protocols tested against stand-ins ([integrations](integrations.md)). Still to do: a marketplace listing (needs a seller account) and a live Splunk and Sentinel |
| C6 Public proof | Two case studies with real teams and one conference talk | Published | ⬜ | |
| C7 Release v1.0.0 | Compatibility policy for the RWP format, API and CLI | Policy published; v1.0.0 release workflow green | 🟡 | v0.7.0: [policy](compatibility.md) published and enforced in CI (recorded API and CLI surfaces, pinned format vectors, upgrade test). Still to do: v1.0.0, after the audit |

**Gate C:** the audit report is published and v1.0.0 is released.

---

## Scorecard

Updated at each gate with measured numbers. Targets can change after
feedback from the teams using Rewrap.

| Measure | v0.4.0 (Dec 2026) | Gate A target | Gate A actual | Gate B target | Gate B actual | Gate C target | Gate C actual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Teams running Rewrap weekly | 0 | 3 | | 3 to 5 | | 5+ | |
| Minutes from install to first report (new user, by hand) | not yet timed | 15 or less | | 15 or less | | 15 or less | |
| Findings with an owner | no owner support | 90% | | 90% | | 95% | |
| Findings fixed end to end through Rewrap | 0 | 0 | | 1+ team | | routine | |
| Benchmark categories | 9 | 9 | | 12 | | 12+, compared with other tools | |
| Largest scan tested | 100,000 files | 1 million | | 1 million | | 10 million | |
| Scan time, 100,000 files | 6 s | no slower | | no slower | | no slower | |
| Ordinary files wrongly flagged (baseline corpus) | 0 | 0 | | 0 | | 0 | |
