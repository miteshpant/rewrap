# Migration planning

A scan answers "what is at risk". Leadership asks different questions: what
comes first, who owns it, when will it be done, and what have we decided not
to fix yet. Planning turns findings into that answer.

![Migration plan in the control plane](assets/plan.png)

It works the same way in two places:

- **CLI:** `rewrap board` reads saved scans and a planning file
  and writes a board report (HTML), a work list (CSV) or the full plan (JSON).
- **Control plane:** the **Plan** page uses the latest scan of
  every source, keeps the planning file centrally, and adds a trend from the
  scan history.

The board report:

![Board report](assets/board-report.png)

## The planning file

```json
{
  "organization": "Example Corp",
  "systems": [
    {
      "id": "payroll-backups",
      "name": "Payroll backups",
      "owner": "payroll-team@example.com",
      "classification": "restricted",
      "secrecy_years": 25,
      "exposure": "backup",
      "patterns": ["s3://backups/payroll/"],
      "target_date": "2027-06-30"
    },
    {
      "id": "public-web",
      "name": "Public website",
      "owner": "web-team@example.com",
      "classification": "public",
      "exposure": "internet",
      "patterns": ["tls://www.example.com*"],
      "target_date": "2027-03-31"
    }
  ],
  "exceptions": [
    {
      "id": "EX-12",
      "pattern": "s3://backups/payroll/vendor-export/",
      "reason": "Vendor format; replaced by the new payroll provider in Q2",
      "approver": "ciso@example.com",
      "expires": "2027-06-30",
      "ticket": "SEC-4411"
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `patterns` | Location prefixes (a prefix ends at a separator: `/srv/payroll` claims `/srv/payroll/…` but not `/srv/payroll-archive`; use a glob such as `/srv/payroll*` to claim both), globs with `*` and `?`, `host:NAME` or `bucket:NAME`. The most specific pattern wins when systems overlap. `host:db01` claims network findings on that machine (`tls://db01.corp:443`, `ssh://db01`, `postgres://…@db01/…`; a short name also matches the full one) and files an agent scanned on it. `bucket:logs` claims `s3://logs/…`. A pattern that would claim every finding (`*`, `/`, `tls:`) is refused. |
| `owner`, `team` | Who is accountable, and the support group that does the work. A placeholder such as `TBD`, `n/a` or `unknown` is not an owner: it does not count towards owner coverage, and an import leaves it empty. |
| `classification` | `public`, `internal`, `confidential` or `restricted`. Sets the default secrecy horizon (0, 5, 10, 25 years). A system with neither a classification nor `secrecy_years` is assumed to need 10 years, as a finding outside every system is. |
| `secrecy_years` | How long the data must stay confidential; overrides the classification default. |
| `exposure` | `internet`, `third-party`, `backup` or `internal`. |
| `target_date` | The system's migration milestone. A system with work left after this date is **overdue**, and so is one with no evidence it is done (never scanned, or a place not rescanned completely). |
| `min_pq_share` | The post-quantum share of real connections, in percent, this system's services should reach, from traffic logs; overrides the plan's top-level `traffic_min_share`. Below it, the system gets a ticket even with no findings ([Network logs](traffic.md#in-the-web-ui)). |
| Exceptions | Documented risk acceptances. An approver and an expiry date at most one year away are required, and the pattern must name a specific location (`*`, `/`, a bare `s3://` or `tls:`, `host:*`, and a wildcard in a top folder such as `/tmp*` are refused). Patterns work as system patterns do, so `host:NAME` and `bucket:NAME` exceptions match. Expired exceptions are listed and their findings return to the plan. |

Suppliers go in a `vendors` list; see
[The cryptography you don't own](supply-chain.md#vendor-register).

The file is validated strictly: unknown fields, invalid dates and exceptions
without an approver or expiry are rejected with every problem listed.

## Import owners from your CMDB

Most organizations already record which application each server, bucket or
share belongs to, and who owns it, in a CMDB (such as ServiceNow) or a
spreadsheet. Import that export instead of writing systems by hand, and
every finding gets its application and owner automatically:

```bash
rewrap owners import cmdb.csv --plan plan.json        # CSV, or a ServiceNow JSON export
rewrap owners check --plan plan.json scan*.json       # what share of findings has an owner, and the gaps
```

In the control plane, use **Import owners** on the Plan page (administrators).

- **One row per asset**, as most exports are. Rows with the same application
  become one system; its assets become `host:`, `bucket:` or path patterns.
- **Columns are found by name**: application (`Application`, `Business
  service`, `u_application`, …), owner (`Owner`, `owned_by`, `managed_by`,
  …), team (`Support group`, …), assets (`Host name`, `FQDN`, `IP address`,
  `S3 bucket`, `Path`, `URL`, …), plus classification and exposure. A
  ServiceNow configuration-item export works as it comes, including reference
  fields exported with display values. Name columns with `--app`, `--owner`,
  `--team` and `--assets` when yours differ.
- **Re-importing is safe.** Each import has a name (`--source`, or the file
  name). Importing the same name again replaces what it added before, so
  applications removed from the CMDB leave the plan. Systems written by hand
  stay, and a system's target date and notes are kept when the import has
  none. A system written by hand (or by another import) is never
  overwritten: if the export has an application of the same name, the
  import only fills in what the system lacks and adds its hosts; anything
  that differs is reported. An application whose name gives an id already
  used by another system gets an id of its own. A file that shares no
  application with the earlier import of the same name is treated as a
  different export and removes nothing: give each export its own
  `--source` name.
- **Names in any script work.** Applications are told apart by their full
  name: `Платежи` and `Кадры`, or `Café` and `Caf`, become separate systems
  (with plain ASCII ids).
- **Retired assets are left out**: rows whose status (`install_status`,
  `operational_status`, `Status`, …) says retired or decommissioned are not
  imported, so a reused host name does not inherit the old owner.
- **Problems are reported, not guessed**: rows without an application or an
  asset are skipped, conflicting owners and unknown classifications are
  listed, and a value that would match everything (such as `*`) is refused.
- Local paths are matched through the machine that scanned them: agents
  record their host name; for CLI scans add `--host $(hostname)` to
  `rewrap scan`.

`rewrap owners check --min-coverage 90` exits with code 3 below 90%, for CI.

### Shared places

When several applications claim a place equally (two applications on one
server, a bucket or library every service uses), the finding is not
silently given to one of them:

- **One application is accountable** for the fix: the one marked as a
  shared component or platform team (`"platform": true` on the system, or a
  `Platform` column with yes in the CMDB export), else the first by ID.
- **The others see it as shared.** On each of their tickets it is listed
  under "Shared with other applications" with who fixes it; their plan
  status reads "waiting on shared fix" when nothing else is left.
- **Counted once.** Totals and progress count the finding for the
  accountable application only.
- **One rescan closes every ticket.** Each claiming application's ticket
  stays open until a rescan shows the shared finding fixed.
- **Ties without a platform owner are flagged.** The Plan page lists them
  under "Shared between applications" with *confirm owner*, so a person
  decides instead of the alphabet.

A more specific pattern still wins outright: a pattern naming the exact
address beats `host:` for the whole machine.

## Tickets in Jira or ServiceNow

Rewrap can turn the plan into tickets in the tracker your teams already use:
**one ticket per application** with findings at risk, assigned through its
owner and team, listing what to fix with advice, highest priority first.

- **No duplicates.** Each ticket carries a stable key (`rewrap:<application
  id>`): a Jira label, or ServiceNow's `correlation_id`. Every sync finds the
  existing ticket by that key, even if Rewrap's own memory is lost.
- **Updated only when something changed.** If an application's findings are
  the same as last time, its ticket is not touched. When they change, the
  ticket is rewritten and a comment (Jira) or work note (ServiceNow) says so.
- **Closed when fixed.** When a rescan shows an application has nothing left
  at risk, its ticket is resolved with a note saying when that was verified.
  A ticket stays open until **every** place of the application (each host,
  bucket and folder in its patterns) was rescanned by a scan that read
  everything: a host left out of the scans, or one that could not be
  reached, is no evidence that it was fixed.
- **Closed too early?** If someone closes a ticket while findings remain, the
  next sync opens a new one that refers to it.
- **Safe to try.** The CLI only shows what it would do until you add
  `--apply`; the server has a **Preview** button. No more than 25 tickets (set
  with `max_new`) are opened in one sync, so a mistake cannot flood a queue.
- `--unassigned` / `"unassigned": true` also opens one ticket per place no
  application claims (a host or bucket missing from the CMDB), so those reach
  someone too. Such a ticket is closed only when its place was rescanned
  completely and has nothing left at risk. A sync without `--unassigned`
  leaves these tickets as they are.

From the command line, with the planning file from `rewrap owners import`:

```bash
export REWRAP_JIRA_EMAIL=bot@example.com REWRAP_JIRA_TOKEN=...   # an Atlassian API token
rewrap tickets sync --plan plan.json --jira https://acme.atlassian.net --project SEC scan*.json            # preview
rewrap tickets sync --plan plan.json --jira https://acme.atlassian.net --project SEC scan*.json --apply    # make the changes
```

For ServiceNow use `--servicenow https://acme.service-now.com` with
`REWRAP_SERVICENOW_TOKEN` (OAuth) or `REWRAP_SERVICENOW_USER` and
`REWRAP_SERVICENOW_PASSWORD`. Tickets go to the `incident` table by default
(`--table` to change it), with `assignment_group` set to the application's
team and `assigned_to` to its owner, both by name, so ServiceNow resolves
them. `--default-group` catches tickets whose application names no team. The
tracker address must start with `https://` (plain `http://` is accepted only
for `localhost`), so credentials are never sent in the clear. If the state
file (`--state`) cannot be written, the command fails after making its
changes; the next run finds the tickets again by their key.

In the control plane, an administrator connects the tracker on the Plan
page: **Connect Jira or ServiceNow** asks for the address, the project or
table and the credentials, **Test connection** signs in and reads the
project or table without changing anything, and **Save** keeps the
settings. The token or password is stored in the database encrypted with a
key derived from the audit key (which lives outside the database), is never
sent back to the browser, and is never written to the audit log. A changed
address does not inherit the saved token. Plain `http://` addresses are
accepted only for this machine or a private network.

Or add a `tickets` section to the server's configuration file
(`REWRAP_EE_CONFIG`) and set the credentials in the server's environment; a
tracker set in the file takes precedence, and the browser shows it
read-only. The Plan page then has a **Tickets** panel with Preview and
Sync now; `auto_sync` syncs on a schedule. Syncs are recorded in the audit
log.

```json
{
  "tickets": {
    "servicenow": { "url": "https://acme.service-now.com", "default_group": "Security Operations",
                    "fields": { "category": "security" } },
    "unassigned": true,
    "auto_sync": "1h",
    "report_url": "https://rewrap.example.com/#/plan"
  }
}
```

For Jira: `"jira": {"url": "https://acme.atlassian.net", "project": "SEC",
"labels": ["quantum-readiness"], "assignees": {"Priya Shah": "<accountId>"}}`.
Jira needs account IDs to assign issues; without a mapping, the owner and team
are written in the description. Jira Cloud is supported (REST API v3).

## Trends

The **Trends** page shows how exposure changes as findings are fixed, over
the last 30, 90 or 365 days:

- **Findings at risk** per day, with critical findings highlighted.
- **Progress**: the share of findings that are already post-quantum or fixed.
  This line moves with every fix. The exposure score is shown too, but it is
  built to stay low while critical findings remain, so in a large estate it
  only rises near the end.
- **By application**: each application's findings at risk then and now, a
  small trend line, and the change. Applications that are not moving stand
  out at the top.
- **CSV**: one row per day for the organization and for each application,
  for a spreadsheet or a board slide.

Each day is rebuilt from the latest scan of every source as of that day,
using today's applications, owners and exceptions, so lines stay comparable.
Days with no rescans carry the last values forward; an application appears
from the first day one of its places was scanned. The same data is at
`GET /api/v1/ee/trends?days=90` (`&format=csv`).

## How priorities are scored

Every finding gets a score from 0 to 100, and the report shows the reasons
next to it, so anyone can see why one item comes first and challenge it.

| Factor | Points | Reasoning |
| --- | --- | --- |
| Secrecy horizon | 0–35 | Data that must stay secret for 25+ years is the main "harvest now, decrypt later" target. |
| Exposure | 10–20 | Internet-facing or shared with third parties: 20; backups: 15; internal: 10. |
| Cryptographic risk | 0–30 | The finding's risk level (critical 30, high 22, medium 12, low 5). |
| Effort | 3–15 | Quick wins first: RWP upgrades with Rewrap's own keys 15, re-encryption with another tool's key 8, manual changes 3. |

Findings with no cryptographic risk score 0 and count as **ready**.
Progress is ready items out of all items, *including accepted risks*:
accepting a risk is not migrating it, so a system whose only remaining items
are accepted risks is shown as such, not "done", and is still overdue after
its target date. A system that no finding matched shows **no evidence** (its
patterns may be wrong, or it was never scanned), never 100%. A system with
a place that no complete scan covered (a host left out of the scans, or a
scan with read errors) lists it under `unscanned` and stays below 100%;
the totals also stay below 100% while any scan was incomplete. Findings
outside every system are scored with an assumed 10-year horizon and counted as
**at risk without an owner**, so gaps in ownership are visible rather than
hidden.

The weights are a starting point, not a standard. They favour long-lived
secrets and cheap fixes because that is where early effort removes the most
risk.

## CLI

```bash
rewrap scan s3://backups --format json -o backups.json
rewrap scan --targets endpoints.txt --format json -o endpoints.json
rewrap board --config plan.json backups.json endpoints.json -o board.html
rewrap board --config plan.json backups.json endpoints.json -o worklist.csv
```

The CSV lists every finding with its score, system, owner, migration path,
exception and reasons, ready to import into a ticketing tool or spreadsheet.
Values that a spreadsheet would treat as formulas are escaped.

`board`, `owners check` and `tickets sync` count what the scans say now, as
the control plane does: of several scans of the same place (source and
host) only the newest counts, a finding is counted once even if
overlapping scans both report it, and a finding an older scan reported
where a newer complete scan looked is left out. What was left out is said
on standard error. A file that is not a Rewrap scan (one with neither a
source nor findings, such as `{}`) is refused.

## Control plane

| Route | Role | |
| --- | --- | --- |
| `GET /api/v1/ee/plan` | viewer | The plan as JSON; `?format=html` for the board report, `?format=csv` for the work list |
| `GET /api/v1/ee/traffic/applications` | viewer | The post-quantum share of real connections per application, from traffic logs ([Network logs](traffic.md#in-the-web-ui)); the plan's JSON and board report carry it as `traffic` |
| `GET /api/v1/ee/plan/config` | viewer | The planning file |
| `PUT /api/v1/ee/plan/config` | admin | Replace the planning file (validated; audited as `plan.config.update`) |
| `POST /api/v1/ee/plan/cbom?vendor=<id>` | operator | Import a supplier's CycloneDX CBOM (audited as `scan.import`) |

The trend counts quantum-vulnerable findings over the last year: for each day,
the latest scan of every source known by then. Progress therefore updates
itself as scans and migrations run; nobody edits percentages by hand.
