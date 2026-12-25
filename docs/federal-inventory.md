# Federal inventory of quantum-vulnerable cryptography

US federal civilian agencies report each year which of their systems use
cryptography that a cryptographically relevant quantum computer (CRQC) could
break. OMB Memorandum
[M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf)
(November 2022) set up that inventory: a prioritized list, focused on High
Value Assets and high-impact systems, sent to the Office of the National Cyber
Director and CISA every year through 2035. National security systems are
excluded. OMB M-26-15 (June 2026), which implements Executive Order 14412,
adds dated migration plans and a cryptographic bill of materials, and builds
on that inventory.

Rewrap produces the inventory from its scans and your CMDB:

```bash
rewrap board --config plan.json --format federal scan*.json > inventory.csv
```

In the control plane: **Plan → Federal inventory** shows what is still
missing, then downloads the CSV. Both are recorded in the audit log.

## What is in it

One row per **system, quantum-vulnerable algorithm and cryptographic
function**, prioritized: High Value Assets first, then FIPS 199 high,
moderate and low, then data that must stay protected longest, then the
number of instances. Places no system claims are listed last, so they can be
assigned before you submit.

| Column | Where it comes from | Basis |
| --- | --- | --- |
| Agency system ID (FISMA) | CMDB column `FISMA ID`, `fisma_id`, `eMASS ID`, … | the system the inventory is about |
| System name | CMDB application (see [owner import](planning.md#import-owners-from-your-cmdb)) | memo: inventory by information system |
| FIPS 199 impact | CMDB column `FIPS 199`, `security categorization`, `impact level` | memo: FIPS 199 categorization of each system |
| High Value Asset | CMDB column `HVA`, `high value asset` | memo: focus on HVAs and high-impact systems |
| Cryptographic algorithm | scans | memo: each CRQC-vulnerable cryptographic system in use |
| Key length (bits) | scans (from the algorithm, e.g. RSA-2048, P-256) | reporting instructions as described in public summaries |
| Cryptographic function | scans: key establishment, digital signature, or both | memo: cryptographic systems are defined by the service they provide |
| Protocol or format | scans (TLS endpoint, X.509 certificate, OpenPGP message, …) | supporting detail |
| Instances, example locations | scans | supporting detail |
| Data must stay protected (years) | the system's classification or `secrecy_years`, else the scan's horizon (10) | reporting instructions as described in public summaries |
| Hosting environment, operating system | CMDB columns `hosting environment`, `operating system` | reporting instructions as described in public summaries |
| Vendor or product | the [vendor register](supply-chain.md#vendor-register), when a vendor's patterns match | reporting instructions as described in public summaries |
| System owner, support team, migration target date | CMDB and planning file | for the agency's own follow-up |
| Instances under accepted risk | documented exceptions | still reported: an accepted risk is not migrated |

Only quantum-vulnerable algorithms are listed (RSA, elliptic-curve key
exchange and signatures, finite-field Diffie-Hellman and DSA). Symmetric
algorithms such as AES-256 and post-quantum or hybrid algorithms such as
ML-KEM are left out.

**Read this before you submit.** The memo names the inventory's purpose and
its core items (systems, their FIPS 199 categorization, HVAs, and each
quantum-vulnerable cryptographic system in use). The detailed field list and
template come from separate ONCD and CISA reporting instructions, which are
not public; the columns marked "as described in public summaries" follow how
those instructions are described in industry coverage. Match the columns to
the template your agency receives (the order and names may differ) and have
the person who files the report review a sample before relying on it.

## What it tells you is missing

The export reports, by name, the systems with no FISMA ID, no FIPS 199 level
or no HVA flag, and the instances in no system at all, so the gaps can be
fixed in the CMDB rather than by hand in the spreadsheet. Scans cannot know
these values; they come from your system records.

## The migration plan (OMB M-26-15)

M-26-15 (June 2026) builds on the inventory: agencies submit a dated plan
for moving their systems to post-quantum cryptography. Rewrap writes it as
one row per system:

```bash
rewrap board --config plan.json --format federal-plan scan*.json > migration-plan.csv
```

In the control plane: **Plan → Federal migration plan (OMB M-26-15)** shows what still
needs a person, then downloads the CSV. Both are recorded in the audit log.

| Column | Where it comes from |
| --- | --- |
| Agency system ID, system name, FIPS 199, HVA | Your CMDB, as in the inventory |
| Quantum-vulnerable, key establishment and signature instances | The scans |
| Fix or replace, Why | See below |
| Key establishment / signatures required by | High Value Assets and FIPS 199 high systems: key establishment by the end of 2030, signatures by the end of 2031; every other system: by the end of 2035 |
| Migration target date | The system's target date |
| Target date phase | Which of the memo's phases that date falls in: 1 discovery and inventory (2026–27), 2 pilots (2028), 3 key establishment for the highest-risk systems (by 2030), 4 signatures (by 2031), 5 remaining systems (by 2035) |
| Schedule | on schedule, late (target after the deadline that applies), or no target date |
| TLS services, with TLS 1.3, TLS 1.3 requirement | The system's scanned TLS services and whether each negotiates TLS 1.3, which the memo requires by 2 January 2030 |
| Vendors or products, owner, team | Your vendor register and CMDB |

**Fix or replace** follows the memo's instruction to flag systems that
cannot support post-quantum or hybrid cryptography for replacement:

- **Replace** when your CMDB says the system cannot support it (a
  `pqc_support` column with no; also read as `pqc_capable`), or when it
  depends on a vendor whose post-quantum status is *no plan* (replace it,
  or get a dated plan from the vendor).
- **Fix** when the CMDB says it can, or when every finding is in files
  Rewrap upgrades in place (OpenPGP, age, RWP) or on TLS 1.3 services,
  where hybrid post-quantum key exchange is a configuration change.
- **Review** otherwise: there is no evidence either way. Record
  `pqc_support` in the CMDB, or in the system's settings, to decide it.

Systems that no CMDB application claims are left out of the plan (the
inventory lists them): a plan needs an owner.

**Check the dates.** The deadlines and phases above are as public summaries
of M-26-15 and Executive Order 14412 report them, not taken from the memo's
text. Confirm them against the memo your agency received, and against any
later guidance, before submitting.
