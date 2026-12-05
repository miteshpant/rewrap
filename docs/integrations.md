# Integrations

Rewrap fits into tools security teams already run. Each integration below
has a test in CI (`scripts/test-integrations.sh`, `scripts/validate-cbom.sh`
and `pkg/cbom`), and the page says what that test covers. The GitHub Action
is on its own page: [CI integration](ci.md).

The hooks and the GitLab template first ship in the release after v0.2.0.
The examples below use `v0.3.0` for that release: use the latest release tag.

## pre-commit

[pre-commit](https://pre-commit.com) runs Rewrap before every commit. Add
to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/miteshpant/rewrap
    rev: v0.3.0           # a release tag; pre-commit builds it with Go
    hooks:
      - id: rewrap-scan     # private keys, certificates, encrypted files, crypto API calls
        args: ["--fail-on", "critical"]
      - id: rewrap-misuse   # Go only: crypto misuse such as disabled TLS verification
        args: ["--fail-on", "high"]
```

`rewrap-scan` scans the whole working tree, not only the changed files,
and fails when a finding reaches `--fail-on`. Tune it with any
`rewrap scan` flag, for example `--secrecy-years 25` or `--no-code`.
`rewrap-misuse` runs when Go files change. The hooks need Go on the
machine, because pre-commit builds them from source.

**Tested:** a clean repository passes. An RSA private key fails
`rewrap-scan`, and the output names the file. `InsecureSkipVerify: true`
fails `rewrap-misuse`.

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/miteshpant/rewrap/v0.3.0/ci/gitlab/rewrap.gitlab-ci.yml

rewrap-scan:
  variables:
    REWRAP_FAIL_ON: high          # critical (default), high, medium, low, or "" to never fail
    REWRAP_SECRECY_YEARS: "25"
    # REWRAP_PATH: s3://bucket/prefix   (default ".")
    # REWRAP_ARGS: "--no-code"
```

The job installs Rewrap with the [install script](getting-started.md),
which checks the release's signature first. It writes `rewrap.html`,
`rewrap.sarif`, `rewrap.cdx.json` (CBOM) and `rewrap.json` as artifacts,
even when the job fails, and links the HTML report from merge requests.
Pin the include to a release tag rather than a branch.

**Tested:** the job's scan script fails on critical findings and still writes
all four reports. It passes with `REWRAP_FAIL_ON: ""` and fails on a missing
path. Not tested in CI: a real GitLab runner.

## Dependency-Track

[Dependency-Track](https://dependencytrack.org) accepts CycloneDX documents.
Upload Rewrap's CBOM to a project:

```bash
rewrap scan /srv/app --format cyclonedx -o rewrap.cdx.json

curl -fsS -X POST "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: $DTRACK_API_KEY" \
  -F autoCreate=true -F projectName=payments-api -F projectVersion=2026.12 \
  -F bom=@rewrap.cdx.json
```

The API key needs the `BOM_UPLOAD` permission (and `PROJECT_CREATION_UPLOAD`
for `autoCreate`). How cryptographic assets are shown depends on your
Dependency-Track version: CycloneDX 1.6 cryptographic-asset components need a
version that supports 1.6.

**Tested:** Rewrap's CBOMs (demo data, this repository's source, and
re-exported third-party CBOMs) validate against the official CycloneDX 1.6
JSON schema with the CycloneDX project's own validator. Not tested in CI:
an upload to a running Dependency-Track server.

## CBOMkit and other CBOM tools

Rewrap reads and writes CycloneDX 1.6 CBOMs, the format of the
[Post-Quantum Cryptography Alliance](https://pqca.org)'s CBOMkit and other
CBOM tools.

- **Into Rewrap:** `rewrap import-cbom --vendor <name> cbom.json -o scan.json`
  turns another tool's CBOM into Rewrap findings, rated like Rewrap's own.
  Then use `rewrap report`, the [control plane](control-plane.md) or
  [planning](planning.md) as for any scan.
- **Out of Rewrap:** `rewrap scan <location> --format cyclonedx` writes a
  CBOM that any CycloneDX 1.6 consumer can read.

**Tested:** the five CBOM examples published by the CycloneDX project import
with the right verdicts. For example, RSA, ECDH and X25519 are
quantum-vulnerable, and ML-KEM and AES are not. Re-exported, they validate
against the 1.6 schema. Not tested in CI: a round trip through CBOMkit
itself.

## Kubernetes (Helm)

The chart in `deploy/helm/rewrap` runs the control plane and, optionally,
an agent inside the cluster.

```bash
helm install rewrap ./deploy/helm/rewrap -n rewrap --create-namespace
kubectl -n rewrap port-forward svc/rewrap-server 8080:8080
```

The install notes print the command that reads the admin token. Defaults:
one server with SQLite on a 5 GiB volume and a generated admin token, kept
across upgrades. Pods run as non-root with a read-only root filesystem, and
no Kubernetes API token is mounted.

**PostgreSQL and several replicas**

```yaml
server:
  replicas: 3
  database:
    url: postgres://rewrap@db.internal:5432/rewrap?sslmode=verify-full
    passwordSecret: {name: rewrap-db, key: password}
  auditKey:
    secretName: rewrap-audit-key   # kubectl create secret generic rewrap-audit-key --from-file=audit-key=<(openssl rand 32)
  ingress:
    enabled: true
    hosts: [{host: rewrap.example.com, paths: [{path: /, pathType: Prefix}]}]
    tls: [{secretName: rewrap-tls, hosts: [rewrap.example.com]}]
```

**An agent in the cluster.** Agents usually run next to the data. To run one
in the cluster, register it on the server's Agents page, store its token,
and list what it may touch:

```bash
kubectl -n rewrap create secret generic rewrap-agent-token --from-literal=token=rwa_...
```

```yaml
agent:
  enabled: true
  config:
    server: https://rewrap.example.com    # https; plain http is refused
    sources: ["s3://legacy-archive/prod", "/data/backups"]
  serviceAccount:
    annotations:                          # read S3 and KMS without stored keys
      eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/rewrap-agent
  extraVolumes: [{name: backups, persistentVolumeClaim: {claimName: backups}}]
  extraVolumeMounts: [{name: backups, mountPath: /data/backups, readOnly: true}]
```

The chart refuses configurations that would lose data or weaken the audit
log: PostgreSQL without a shared audit key, more than one SQLite replica,
SQLite without a persistent volume, and an agent without sources.

**Tested:** `helm lint`. The default and full configurations render.
Every pod runs as non-root with a read-only root filesystem and no privilege
escalation. The agent's config holds exactly the configured sources. Each of
the refused configurations above is refused. Not tested in CI: an install
on a running cluster.
