# Source lists v1: what to scan

Status: **draft 1** (2026-12). License: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

A source list says what should be scanned for cryptography. Rewrap's finder
writes one and `rewrap-scanner scan --sources` reads one, but any inventory
can produce one: a CMDB export, an attack-surface tool, a script, or a
person with a text editor. The Go implementation is `pkg/sources`.

## Goals

1. **A handoff, not a database.** One file, written by whatever knows where
   things are, read by whatever scans them.
2. **No secrets.** A list can be copied, mailed, committed and reviewed. A
   source that needs a password names where it is kept.
3. **Routable.** Labels say where a source can be reached from, so a
   control plane can give it to an agent that can reach it.

## Document

A UTF-8 JSON object. Readers MUST reject unknown members, a second JSON
value after the first, and documents over 64 MiB. Member names are
case-sensitive and matched exactly: `LOCATION` is an unknown member, not
`location`. Readers MUST reject an object (the document, a source, its
labels) that has the same member name twice.

| Member | Type | Meaning |
| --- | --- | --- |
| `version` | number | `1`. Readers MUST reject other versions. |
| `generator` | string, optional | The tool that wrote the list. At most 256 printable characters. |
| `generated` | string, optional | When it was written, RFC 3339. |
| `sources` | array, optional | The sources, at most 1,000,000. Absent means none. |

## Source

| Member | Type | Meaning |
| --- | --- | --- |
| `id` | string, optional | Unique within the list: letters, digits and `._:/@-`, starting with a letter or digit, at most 128. Copied onto findings as the `source_id` label. |
| `type` | string | One of the types below. |
| `location` | string | Where it is, in the form its type requires. At most 4,096 printable characters. |
| `system` | string, optional | The application or system it belongs to, at most 256 printable characters. Copied onto findings as the `system` label. |
| `owner` | string, optional | A person or team, at most 256 printable characters. |
| `labels` | object, optional | Up to 32 string values of at most 256 printable characters, keyed by lower-case letters, digits and `._/-` (at most 63). Conventional keys: `zone`, `account`, `region`, `cluster`. |
| `credential` | string, optional | A **reference** to a secret: `env:NAME` (an environment variable) or `file:/absolute/path`. Never the secret itself. |
| `found_by` | string, optional | How the source was discovered, for example `cmdb`, `dns`, `ct-log`, `traffic`, `aws-organizations`. |

### Types and locations

| Type | Location | Scanned by `scan --sources` today |
| --- | --- | --- |
| `path` | a local file or directory | yes |
| `repo` | a local source-code checkout | yes |
| `s3` | `s3://bucket/prefix` | yes |
| `postgres` | `postgres://user@host:port/db` | yes |
| `mysql` | `mysql://user@host:port/db` | yes |
| `tls` | `tls://host:port`, `https://host` or `host:port` | yes |
| `ssh` | `ssh://host:port` | yes |
| `aws` | `aws://account/region` (the `role-arn` label names a read-only role to assume in another account) | yes |
| `azure` | `azure://subscription` | yes |
| `gcp` | `gcp://project` | yes |
| `k8s` | `k8s://<kubeconfig context>` (the name as written, `:` and `/` included; the `kubeconfig` label names the file) | yes |
| `logs` | a local file or folder of Zeek or firewall TLS logs | yes |
| `image` | a `docker save` archive or root filesystem | no: `libs` |
| `windows` | `windows://host` | no: `windows` |

A scanner MUST report every source it does not scan, with the reason, and
MUST NOT present the result as complete. Rewrap lists such sources in the
result's `errors`, which makes the assessment partial.

## Secrets

- A location MUST NOT hold a password (`user:password@`) or a secret query
  parameter (`password`, `pass`, `pwd`, `sslpassword`, `token`, `secret`,
  `sig`, `x-amz-signature`, matched without regard to case). Readers MUST
  reject such a list.
- `credential` MUST be `env:NAME` (`NAME` matching `[A-Za-z_][A-Za-z0-9_]*`,
  at most 128) or `file:` followed by an absolute path. Readers MUST reject
  anything else, so a secret pasted into the field is refused, not used.
- A scanner resolves a reference only on the machine that scans, uses the
  secret only to connect, and MUST keep it out of results, logs and error
  messages. Rewrap uses references for `postgres` and `mysql` sources (the
  password); other types use their platform's own credentials.

## Example

```json
{
  "version": 1,
  "generator": "rewrap-finder",
  "generated": "2026-12-19T10:00:00Z",
  "sources": [
    {"id": "payroll-backups", "type": "s3", "location": "s3://corp-backups/payroll/",
     "system": "payroll", "labels": {"zone": "aws-prod", "account": "123456789012"}},
    {"id": "payroll-db", "type": "postgres", "location": "postgres://scanner@db.internal:5432/payroll",
     "system": "payroll", "credential": "env:PAYROLL_DB_PASSWORD", "labels": {"zone": "dc-east"}},
    {"type": "tls", "location": "api.example.com:443", "found_by": "ct-log"},
    {"type": "aws", "location": "aws://123456789012/eu-west-1", "found_by": "aws-organizations"}
  ]
}
```

## Test vectors

[`vectors/sources-v1.json`](vectors/sources-v1.json) holds documents a
reader must accept (with the number of sources each holds) and documents it
must reject: wrong versions, unknown members, members in another case or
given twice, a second JSON value, unknown types, passwords and every secret
query parameter in locations, secrets pasted as credentials, bad IDs and
labels, duplicate IDs, every length limit, and control characters. The reference reader passes all of them
(`go test ./pkg/sources`).

## Writing

Writers SHOULD sort sources by type, then location, so that two runs over
the same estate produce the same file and a diff shows what changed.
