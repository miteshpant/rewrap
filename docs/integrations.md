# Integrations

Rewrap fits into tools security teams already run. Each integration below
has a test in CI (`scripts/test-integrations.sh`, `scripts/validate-cbom.sh`
and `pkg/cbom`), and the page says what that test covers. The GitHub Action
is on its own page: [CI integration](ci.md).

The hooks and the GitLab template ship from v0.3.0. The examples below pin
`v0.7.0`: use the latest release tag.

## pre-commit

[pre-commit](https://pre-commit.com) runs Rewrap before every commit. Add
to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/miteshpant/rewrap
    rev: v0.7.0           # a release tag; pre-commit builds it with Go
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
  - remote: https://raw.githubusercontent.com/miteshpant/rewrap/v0.7.0/ci/gitlab/rewrap.gitlab-ci.yml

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

[Dependency-Track](https://dependencytrack.org) 4 cannot read CycloneDX
cryptographic-asset components: it rejects a whole BOM that contains one
(`No enum constant Classifier.CRYPTOGRAPHIC_ASSET`). Send it the
`cyclonedx-files` variant instead: one component per file with
cryptography, each carrying its algorithms, risk, whether it is
quantum-vulnerable and its lowest NIST quantum security level as
properties (group `rewrap`).

```bash
rewrap scan /srv/app --format cyclonedx-files -o rewrap.cdx.json

curl -fsS -X POST "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: $DTRACK_API_KEY" \
  -F autoCreate=true -F projectName=payments-api -F projectVersion=2026.12 \
  -F bom=@rewrap.cdx.json
```

The API key needs the `BOM_UPLOAD` permission (and `PROJECT_CREATION_UPLOAD`
for `autoCreate`). In Dependency-Track each file shows as a component with
its `rewrap` properties; filter or report on them with Dependency-Track's
API. The control plane serves the same variant for any scan:
`GET /api/v1/scans/{id}/report?format=cyclonedx-files`.

**Tested in CI** (`scripts/test-dependency-track.sh`): Rewrap's BOM of the
demo data is uploaded to a running Dependency-Track 4.13.6, every file
arrives as a component, and an OpenPGP file carries `rewrap:risk=critical`,
`rewrap:quantumVulnerable=true` and its algorithm.

## CBOMkit and other CBOM tools

Rewrap reads and writes CycloneDX 1.6 CBOMs, the format of the
[Post-Quantum Cryptography Alliance](https://pqca.org)'s CBOMkit and other
CBOM tools.

- **Into Rewrap:** `rewrap import-cbom --vendor <name> cbom.json -o scan.json`
  turns another tool's CBOM into Rewrap findings, rated like Rewrap's own.
  Keys and certificates are rated through the algorithms they refer to
  (`algorithmRef`, `signatureAlgorithmRef`, or CycloneDX 1.6's
  `relatedCryptographicAssets`), else by name or OID. Then use
  `rewrap report`, the [control plane](control-plane.md) or
  [planning](planning.md) as for any scan.
- **Out of Rewrap:** `rewrap scan <location> --format cyclonedx` writes a
  CBOM that any CycloneDX 1.6 consumer can read.

**Tested in CI** (`scripts/test-cbomkit.sh`): CBOMkit's scanner,
cbomkit-theia v1.3.0, scans RSA, ECDSA and Ed25519 keys and a certificate
made by openssl; Rewrap imports its CBOM and rates every key and the
certificate quantum-vulnerable, and Rewrap's own CBOM of the same files
names the same algorithms. The five CBOM examples published by the
CycloneDX project also import with the right verdicts, and every CBOM
Rewrap writes validates against the 1.6 schema. Not tested: the CBOMkit
web service.

## SIEM: Splunk and Microsoft Sentinel

The control plane forwards its audit log (sign-ins, access changes,
policies, jobs, migrations) to your SIEM as it happens, with ready-made
dashboards and alerts.

**Splunk.** Create an HTTP Event Collector token, install the app in
[`integrations/splunk/rewrap`](https://github.com/miteshpant/rewrap/tree/main/integrations/splunk/rewrap)
(sourcetype `rewrap:audit`, a "Rewrap: who did what" dashboard and four
alerts), and add to the team configuration:

```json
"audit_forward": {"url": "https://splunk.example.com:8088/services/collector/event", "format": "splunk-hec", "token_env": "SPLUNK_HEC_TOKEN"}
```

**Microsoft Sentinel.** Deploy
[`integrations/sentinel/azuredeploy.json`](https://github.com/miteshpant/rewrap/tree/main/integrations/sentinel)
to the Sentinel workspace's resource group: it creates the
`RewrapAudit_CL` table, a data collection endpoint and rule, and outputs
the ingestion URL. Give an app registration the *Monitoring Metrics
Publisher* role on the rule, import the analytics rules in
`integrations/sentinel/analytics/`, and configure:

```json
"audit_forward": {"url": "<ingestionUrl from the deployment>", "format": "azure-monitor",
  "azure_tenant_id": "<tenant>", "azure_client_id": "<app>", "client_secret_env": "AZURE_CLIENT_SECRET"}
```

Other collectors take `jsonl` or `cef` lines over HTTPS (`format`, with a
bearer token in `token_env`). One server forwards at a time when several
share a database, and an entry is sent again only if the collector did not
accept it.

**Tested in CI:** the Splunk HEC and Azure Monitor protocols against
stand-ins that check what those services require (HEC's event envelope and
`Splunk` token; Azure's client-credentials sign-in, token reuse and JSON
rows), and that the Splunk app and Sentinel rules search only for actions
the server records and that the Sentinel table's columns match the rows
sent. Not tested in CI: a live Splunk or Sentinel workspace.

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
    secretName: rewrap-audit-key   # kubectl create secret generic rewrap-audit-key --from-file=audit-key=<(openssl rand -hex 32)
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
