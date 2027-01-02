# For security reviewers: what the finder and scanner touch

`rewrap-finder` and `rewrap-scanner` are the two programs meant to run near
sensitive data. This page lists what each reads, what it connects to, what
it sends and what it writes. The program that changes things,
`rewrap-remediator`, is separate and holds the keys ([binaries.md](binaries.md)).

## rewrap-finder: lists what to scan

| | |
| --- | --- |
| **Reads** | The folders named with `--path` (names and types, to list them); traffic logs named with `--traffic`; CMDB or spreadsheet exports named with `--cmdb`; a scan report named with `--from-scan`; your kubeconfig for `--kubernetes`; cloud credentials from the usual places (environment, profiles, managed identity) for `--aws`, `--azure`, `--gcp`. |
| **Connects to** | Only what you ask for: the AWS, Azure or Google Cloud APIs, read-only (the permissions are listed in `rewrap-finder discover --help`); the Kubernetes API servers of the contexts named; `crt.sh` for `--ct-domain`, sending the domain names you give it; and, only with `--range`, TCP connections to the addresses in that range. Never the servers it lists. |
| **Sends** | The API requests above. Nothing else: no telemetry, no update check. |
| **Writes** | Its source list (`-o`), nothing else. |
| **Holds** | No keys. Cloud tokens stay in memory and are never written to the source list. |

## rewrap-scanner: finds and rates cryptography

| | |
| --- | --- |
| **Reads** | The files, folders, archives and buckets in its source list or arguments (archives are read in memory, never unpacked to disk); traffic logs; cloud and Kubernetes configuration through read-only APIs. |
| **Connects to** | The endpoints in its source list or arguments: TLS and SSH handshakes to `tls://` and `ssh://` endpoints (no application data is sent), database endpoints named in the list, S3 and cloud read APIs, Kubernetes API servers. |
| **Sends** | Handshakes and read requests to those endpoints. Nothing else: no telemetry, no update check. |
| **Writes** | Its report (`-o`, or standard output), nothing else. |
| **Holds** | No keys, and no command that changes data, reissues certificates, manages keys or files tickets: the scanner is built without that code. |

**`rewrap-scanner mcp`**, the MCP server for AI agents, runs these same
read-only commands. It reads only inside one folder (`--root`, symbolic links
resolved), makes no network connection unless started with `--network`, and
refuses flag-like targets and unknown arguments, so a call cannot make a
command write a file ([MCP server](mcp.md)).

## How this is checked

- **No writes outside the output.** `scripts/test-writes-nothing.sh` runs in
  CI: both programs scan a planted folder (keys, an archive, a compressed
  file, a symlink out of the folder, a named pipe, unreadable and read-only
  files) under `strace -y`, with `HOME` and `TMPDIR` in a sandbox. No file
  is opened for writing, created, renamed, linked, removed, truncated or
  given a new mode, owner, time or extended attribute outside the output
  folder (every path a call names, resolved: `out/../x` is outside), no
  network connection is made, and nothing else in the sandbox changes.
  Six planted writers, one per kind of write, prove the test sees each.
- **No change code in the scanner.** `make split` (`scripts/check-split.sh`)
  fails CI if the scanner links code that changes data, manages keys or
  files tickets.
- **Network.** The only network code each program links is listed by
  `go list -deps -tags rewrap_finder ./cmd/rewrap` and
  `go list -deps -tags rewrap_scanner ./cmd/rewrap`: cloud and Kubernetes
  clients, TLS and SSH handshakes, and (finder) the certificate
  transparency search.

To run the write test yourself:

```bash
make build && scripts/test-writes-nothing.sh bin
```

See also the [threat model](threat-model.md) and the
[vendor questionnaire](vendor-questionnaire.md).
