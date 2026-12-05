# Migration planning

A scan answers "what is at risk". Leadership asks different questions: what
comes first, who owns it, when will it be done, and what have we decided not
to fix yet. Planning turns findings into that answer.

![Migration plan in the control plane](assets/plan.png)

It works the same way in two places:

- **CLI (open source):** `rewrap board` reads saved scans and a planning file
  and writes a board report (HTML), a work list (CSV) or the full plan (JSON).
- **Control plane (Enterprise):** the **Plan** page uses the latest scan of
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
| `patterns` | Location prefixes, or globs with `*` and `?`. The most specific pattern wins when systems overlap. |
| `classification` | `public`, `internal`, `confidential` or `restricted`. Sets the default secrecy horizon (0, 5, 10, 25 years). |
| `secrecy_years` | How long the data must stay confidential; overrides the classification default. |
| `exposure` | `internet`, `third-party`, `backup` or `internal`. |
| `target_date` | The system's migration milestone. A system with work left after this date is **overdue**. |
| Exceptions | Documented risk acceptances. An approver and an expiry date at most one year away are required, and the pattern must name a specific location (`*`, `/` or a bare `s3://` are refused). Expired exceptions are listed and their findings return to the plan. |

Suppliers go in a `vendors` list; see
[The cryptography you don't own](supply-chain.md#vendor-register).

The file is validated strictly: unknown fields, invalid dates and exceptions
without an approver or expiry are rejected with every problem listed.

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
patterns may be wrong, or it was never scanned), never 100%. Findings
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

## Control plane (Enterprise)

| Route | Role | |
| --- | --- | --- |
| `GET /api/v1/ee/plan` | viewer | The plan as JSON; `?format=html` for the board report, `?format=csv` for the work list |
| `GET /api/v1/ee/plan/config` | viewer | The planning file |
| `PUT /api/v1/ee/plan/config` | admin | Replace the planning file (validated; audited as `plan.config.update`) |
| `POST /api/v1/ee/plan/cbom?vendor=<id>` | operator | Import a supplier's CycloneDX CBOM (audited as `scan.import`) |

The trend counts quantum-vulnerable findings over the last year: for each day,
the latest scan of every source known by then. Progress therefore updates
itself as scans and migrations run; nobody edits percentages by hand.
