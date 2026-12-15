# Compatibility policy

What Rewrap keeps working from one release to the next, so you can depend
on it: files it encrypted, the API and agents, scripts that call the CLI,
and reports other tools read. CI checks each promise below on every change.

## Versions

Releases are numbered `MAJOR.MINOR.PATCH`. From 1.0.0, nothing this page
covers breaks within a major version. Before 1.0.0, a minor release may
change something covered here only when its CHANGELOG has a **Breaking
changes** section with upgrade steps; a patch release never does. Until
then, the same deprecation steps below apply.

## What is covered

| | Promise | Checked by |
| --- | --- | --- |
| **Encrypted files (RWP)** | Every release reads every file any earlier release wrote, forever. RWP v1 is frozen; a change is a new format version, read alongside v1 | The shared test vectors (`spec/vectors/rwp-v1.json`) decrypt in every build and SDK, and their checksum is pinned |
| **Files migrated to other formats** | OpenPGP, age, CMS and ZIP output stays readable by the readers named for each format in [Migrating](migrating.md) | CMS output is decrypted by OpenSSL 3.6 and ZIP output by 7-Zip in CI; age output by age's reference implementation (the `filippo.io/age` library). Post-quantum OpenPGP output is checked only with Proton's go-crypto, the library that writes it: GnuPG cannot read it (see [Migrating](migrating.md#upgrading-openpgp-archives-in-place)) |
| **REST API `/api/v1`** | Routes and JSON fields are not removed or renamed. New fields and routes may appear: clients must ignore fields they do not know. A breaking change becomes `/api/v2`, with `/api/v1` kept for at least 12 months | A recorded surface of every route and field (`cmd/rewrap-server/testdata/api-surface.txt`) |
| **Agents** | A server works with agents one minor release older, so you can upgrade servers first and agents after | The agent API is part of the recorded surface |
| **CLI** | Commands and flags keep their names and meaning, and exit codes keep theirs (0 ok, 1 error, 2 usage, 3 findings at or above `--fail-on`). Text meant for people may change | A recorded surface of every command and flag (`cmd/rewrap/testdata/cli-surface.txt`) |
| **Report formats** | JSON reports keep their fields; SARIF, CycloneDX 1.6 and CSV stay valid for their consumers | The recorded surface (scan, finding and plan fields); CycloneDX output validated against the official schema |
| **Configuration files** | Keys in agent configs and the team configuration keep working. Unknown keys are refused, so a typo is never ignored | Agent and team configurations refuse unknown keys; a test loads a team configuration with a key retired in v0.2.0 |
| **The database** | A newer server starts on an older server's database and updates it in place, and runs beside servers of the previous release during a rolling upgrade. Going back to an older server is not supported: take a backup first | An upgrade test from the previous release, on SQLite and PostgreSQL (`scripts/test-upgrade.sh`), and a rolling upgrade test on PostgreSQL (`scripts/test-rolling-upgrade.sh`) |
| **Backups** | A backup restores into the same release or any later one, SQLite or PostgreSQL | The restore drill (`scripts/test-backup-restore.sh`) |

**Not covered:** the web UI's layout, log lines, the text of messages, Go
packages other than the module's root package `github.com/miteshpant/rewrap`
and `server/api` (importable, but they may change in a minor release), and
anything marked experimental in its documentation.

## How things are retired

1. The CHANGELOG announces the deprecation, and the docs say what to use
   instead. Deprecated API fields and CLI flags keep working meanwhile.
2. They are removed no sooner than the next minor release before 1.0.0, and
   the next major release after it (and at least 6 months after the
   announcement).
3. The removal is listed under **Breaking changes**, with upgrade steps.

## Upgrades

Upgrade servers first, then agents. Back up the database first
(`rewrap-server backup`). From the previous release you can upgrade servers
one at a time while the others serve (a rolling upgrade, tested in CI with
`scripts/test-rolling-upgrade.sh`); when skipping releases, stop every
server, upgrade and start them. The first new server to start updates the
database ([High availability](high-availability.md#upgrades)).

## For contributors

The surface tests fail when a route, JSON field, command or flag is
removed or renamed. When a change is intended (an addition, or a removal
that followed the steps above), record the new surface and say why in the
pull request:

```bash
go test ./cmd/rewrap ./cmd/rewrap-server -run Surface -update-surface
```

Never edit `spec/vectors/rwp-v1.json`: a format change needs a new format
version and new vectors.
