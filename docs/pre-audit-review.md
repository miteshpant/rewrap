# Pre-audit review (v0.7.0)

Before asking an independent firm to review Rewrap, we reviewed it
ourselves against the [scope of the independent review](audit.md), in
three parts: the RWP format and its cryptography, the migration engine,
and the server and agent. This page lists every finding, what we changed
and the test that now guards it.

**This review was internal, not independent.** Its reviewers knew the
code and wrote it. It is no substitute for the independent review, and
Rewrap stays unaudited until that review is published
([threat model](threat-model.md#known-limitations)).

Findings are rated by what an attacker or an accident could do:
**high** (data or access exposed, or evidence silently changed),
**medium** (a narrower exposure, or one needing more access first) and
**low** (hardening).

## Format and cryptography

| # | Finding | Rating | Change | Test |
|---|---|---|---|---|
| K1 | An X25519 public key could be given in a non-canonical form (a value at or above the field prime), so two encodings named one key. | Medium | Non-canonical X25519 keys are refused when encapsulating, and keyring keys are checked with a trial encapsulation when loaded. | `pkg/kem` `TestNonCanonicalX25519Refused` |
| K2 | An RWP header with a duplicated JSON key was read with the last value winning, so two readers could disagree on what a header says. | Medium | Headers with duplicate keys are refused before they are parsed. | `pkg/rwp` `TestHeaderDuplicateKeysRefused` |
| K3 | Header size was limited but not its recipient and metadata counts. | Low | At most 1,024 recipients and 256 metadata entries. | `pkg/rwp` `TestHeaderLimits` |
| K4 | The specification did not say that recipients can forge files for each other, that header-only rewrap cannot revoke, or that decryption streams. | Medium | New *Authenticity* and *Limits* sections in the [RWP spec](spec.md), and the [threat model](threat-model.md#known-limitations). | Documentation |

## Migration engine

| # | Finding | Rating | Change | Test |
|---|---|---|---|---|
| M1 | Replacing a file could lose a write made at the same moment by another program: the check and the rename were separate steps. | High | On Linux the new file is swapped in atomically (`renameat2` exchange) and swapped back if the original changed in between; elsewhere the check is repeated just before the rename. | `pkg/store` `TestPutIfKeepsAConcurrentWrite`, `pkg/migrate` `TestConcurrentWriteIsNotLost` |
| M2 | A new file could overwrite one that appeared at the target path after the check. | Medium | New files are created only if absent (`PutNew`: no-replace rename on Linux, `If-None-Match` on S3); an existing file is reported, not overwritten. | `pkg/store` `TestPutNewAndDeleteIf` |
| M3 | Deleting the original after migrating could delete a newer version written meanwhile. | Medium | Originals are deleted only if unchanged (`DeleteIf`: version check, `If-Match` on S3). | `pkg/store` `TestPutNewAndDeleteIf` |
| M4 | A replaced file could be a symlink pointing elsewhere, and setuid, setgid and sticky bits were dropped. | Medium | Symlinks are refused; special mode bits are kept. Local files are opened with `O_NOFOLLOW`. | `pkg/store` `TestPutIfRefusesSymlink` |
| M5 | An upgrade could encrypt an OpenPGP, age or CMS file to fewer recipients than it had, locking people out. | High | Such files are refused unless `--allow-fewer-recipients` is given. | `pkg/migrate` `TestUpgradeKeepsEveryRecipient` |
| M6 | S3 errors other than "not found" were treated as "no object", and a failed tag read was ignored. | Medium | Both are now errors. | No dedicated test yet (the S3 test server cannot inject these errors) |
| M7 | A CMS file with extra PEM blocks was read as its first block only. | Low | Extra blocks are refused. | `pkg/cmsx` `TestParseRefusesExtraPEM` |
| M8 | The journal skipped any location already done, even when migrating to a different target. | Low | Entries record their target and are skipped only for the same one. | No dedicated test yet; `TestJournalResume` covers resuming |

## Server and agent

| # | Finding | Rating | Change | Test |
|---|---|---|---|---|
| S1 | Scope checks compared locations as text, so `/srv/./payroll` or `/srv//payroll` could pass as another place. | High | Job locations must be in normal form (no `.`, `..` or empty parts); the scope checks refuse other spellings too. | `ee` `TestScopedAccessHardening`, `server` `TestCleanLocation` |
| S2 | The audit log verified when its sealed head was missing and no sealed entries remained, so deleting the newest entries and the head went unnoticed. | High | Every server seals the log when it starts (a log from before sealing is adopted once, with an entry saying so); a missing head now fails verification. | `server` `TestAuditHeadRequired` |
| S3 | Backups were protected by a plain SHA-256, which anyone can recompute after editing a backup, and restore committed before checking the audit log. | High | Backups carry an HMAC under the audit key; restore checks it, then checks the restored audit log, before committing; a restore is recorded in the audit log. | `server` `TestRestoreRejectsDamage`, `TestRestoreRefusesBadAuditLog`; backup drill in CI |
| S4 | A person limited to some applications saw every source of an agent, organization-wide totals on the setup page, the counts of broad jobs, and the agent's sources in an error message. | Medium | Each is limited to what is in their scope. | `ee` `TestScopedAccessHardening` |
| S5 | A scoped person could cancel any job that touched their applications, including a broad one an administrator started. | Medium | They can cancel their own jobs and jobs wholly on their applications. Jobs now record who started them by account, not display name. | `ee` `TestScopedAccessHardening` |
| S6 | When SCIM provisioned someone who already had an account from single sign-on, a second account was made, and SCIM's deprovisioning did not reach the first. | High | SCIM takes over the existing account (disabled until SCIM grants access, sessions and tokens ended). | `ee` `TestSCIMAdoptsExistingAccount` |
| S7 | A sign-in whose claims mapped to no role disabled a SCIM-provisioned account, though SCIM decides its access. | Medium | SCIM accounts are left to SCIM. | `ee` `TestSCIMAdoptsExistingAccount` |
| S8 | The single sign-on `default_role` gave organization-wide access even to people whose groups limited them to some applications. | High | The default role applies only to people no group grant matches. | `ee/access` `TestDefaultRoleDoesNotWidenScope` |
| S9 | Tenants could share a database or audit key written two ways, a team configuration (and so a SCIM token), or an admin token, and the MSP token could be a tenant's. | Medium | Paths and database URLs are compared in normal form, and shared team configurations and tokens are refused. | `server/tenants` `TestTenantConfigChecks` |
| S10 | A malformed database location's error repeated it whole, password included, and agents send errors to the server. | Medium | The error no longer quotes the location. | `pkg/store` `TestOpenSQLErrorHidesPassword` |
| S11 | A source written as `file:///data` could be escaped with `..`. | Low | Closed by S1. | `server` `TestCleanLocation` |

Two servers starting on one PostgreSQL database could deadlock while
updating the schema; we found this while testing these fixes. Schema
changes and the search index are now built under one lock, which waiting
servers poll for instead of blocking on (`server` `TestSharedDatabase`,
repeated in CI).

## Accepted, and documented

| # | Finding | Why it stays | Where it is documented |
|---|---|---|---|
| A1 | Someone holding both the database and the audit key can rewrite the audit log, and restoring an older copy of the whole database (a rollback) verifies. | Only a copy kept elsewhere can show this. | [Threat model](threat-model.md#known-limitations); forward the log to a SIEM ([integrations](integrations.md)). |
| A2 | A SCIM account is linked to its first single sign-on by verified email. Someone the identity provider lets sign in with that email gets the account. | Identity providers do not share one identifier between SCIM and sign-in. Emails must be verified and can be limited to your domains. | [Team features](team-features.md) |
| A3 | The server can ask an agent for a header-only rewrap, which keeps the data key. | It is an explicit option on a job, recorded in the audit log, and migrations re-encrypt by default. | [Threat model](threat-model.md#known-limitations) |
| A4 | Migration edge cases: temporary files left after a crash, OpenPGP armor headers and text flag, CMS attributes that are not carried over, ZIP encryption extra fields, extended attributes the migrating user may not set (dropped without a report), and programs holding a file open while it is replaced. | Each is a limit of rewriting a file in a new format, or needs privileges the migration may not have. Reporting dropped extended attributes is a candidate for the next release. | [Migrating](migrating.md#limits) |

## What the independent review should still look at

The [audit scope](audit.md#scope-in-priority-order) stands. These fixes
are new code, so the reviewers should include them: the atomic file
replacement on Linux and the S3 conditional writes (M1 to M3), the
location checks (S1), and the audit head and backup authentication (S2,
S3).
