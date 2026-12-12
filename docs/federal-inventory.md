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
