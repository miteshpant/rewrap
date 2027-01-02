//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

// The all-in-one binary: every command.
// canWrite is false only in rewrap-scanner, which never changes what it reads.
const canWrite = true

const progName = "rewrap"

func init() {
	register("up", cmdUp)
	register("owners", cmdOwners)
	register("tickets", cmdTickets)
}

const usage = `Usage: rewrap <command> [flags] [args]

Find encryption that will break, and upgrade it.

Inventory
  discover --kubernetes -o sources.json   List what to scan, as a source list (spec/SOURCES-v1.md)
  reconcile --cmdb <export> sources.json  Compare discovery with the CMDB: shadow IT, gaps, coverage
  assign --agents a.json --dir out sources.json   One source list per agent, by labels and types
  scan <path|s3://bucket/prefix>   Find cryptographic material and score its exposure
  scan tls://host[:port] ssh://host   Check endpoints for post-quantum key exchange (or --targets file)
  report <scan.json> -o <file>     Convert a saved scan to html, json, sarif or csv
  import-cbom --vendor V [--config plan.json] <cbom.json> -o scan.json   Import a supplier's CycloneDX CBOM as a scan
  owners import <cmdb.csv|json> --plan plan.json   Import applications and owners (CSV, ServiceNow JSON)
  owners check --plan plan.json <scan.json>...      Share of findings with an owner, and the gaps
  tickets sync --plan plan.json --jira URL --project KEY | --servicenow URL [--apply] <scan.json>...
                                   One ticket per application at risk; updated on change, closed when fixed
  agents [--home USER=PATH]        AI agents on this machine: who has them, which run, their MCP servers
  enforce --policy policy.json     Each AI agent's own deny settings for the policy's protected paths
  board --config plan.json <scan.json>...   Prioritized migration plan and board report
                                   (html, json or csv): systems, owners, target dates, exceptions
  drill --scenario quantum --config plan.json <scan.json>...   Crypto-agility drill: what would have
                                   to change if an algorithm broke, who owns it, in what order, how long
  mcp [--root DIR] [--network]     MCP server for AI agents: read-only scan, libs, misuse, drill and explain, over stdio
  inspect <file>                   Show the header of an RWP file (no key needed)
  misuse <dir> [--fix]             Find crypto misuse in Go, Python and Java code (static nonces, math/rand keys, disabled
                                   TLS verification, hardcoded keys, weak KDFs, ECB); --fix the safe ones
  libs <dir|image.tar|file>        Find cryptographic libraries (OpenSSL, Go, Java, Bouncy Castle) in
                                   binaries, root filesystems and docker save images; --matrix lists versions

Rollout
  pqcheck tls://host[:port]...     Test that the network path tolerates a post-quantum handshake
  remediate [platform]             Configuration to enable X25519MLKEM768 (nginx, apache, haproxy, …)
  fix <folder> [--write]           Fix server configs, dependency files and code: rules first, a model if you
                                   set one (--model, --model-url); every change re-scanned, built and tested
  aws --region R [--region R2]     Read-only inventory of KMS keys, ACM certificates, load balancers, API Gateway, CloudFront
  azure --subscription S | --vault URL   Read-only inventory of Key Vault keys and certificates, Application Gateway TLS
  gcp --project P                  Read-only inventory of Cloud KMS keys, load balancer SSL policies and certificates
  k8s [--context C]                Read-only inventory of a Kubernetes cluster: keys and certificates in Secrets, Ingress TLS, cert-manager, Istio mTLS
  traffic <logs>                   What real traffic negotiates, from Zeek ssl/ssh logs and firewall TLS logs (no connections made)
  windows [--store S] [--templates f.ldf] [--ad]   Windows certificate stores and AD CS certificate templates (read-only)

Upgrade
  plan <location>                  Show what migrate would change (dry run)
  migrate <location>               Upgrade RWP files and import OpenPGP archives
  rehearsal --staging PATH <scan.json>...   Crypto-agility drill for real, in staging: post-quantum-only
                                   handshakes, stored data migrated in a sandbox; nothing in use changes

Encryption
  encrypt [-p policy] [-o out] [file]   Encrypt a file or stdin by policy
  decrypt [-o out] [file]               Decrypt a file or stdin

OpenPGP
  pgp keygen --name N --email E -o key.asc --public pub.asc   Create a post-quantum OpenPGP key
  migrate <location> --policy openpgp-pq --pgp-key old.asc --pgp-key key.asc --pgp-recipient pub.asc
                                   Upgrade PGP archives in place, keeping the OpenPGP format

age
  age keygen -o id.txt             Create a post-quantum age identity (prints its age1pq1 recipient)
  migrate <location> --policy age-pq --age-identity old.txt --age-identity id.txt --age-recipient age1pq1…
                                   Upgrade age files in place, keeping the age format

Certificates
  cert renew --cert site.crt --key site.key [--acme-directory URL] [--http-listen :80 | --webroot DIR] [--acm-arn ARN]
                                   Reissue a certificate over ACME with a new key, keep a backup, optionally re-import into ACM
  cert acm-request --domain d [--key-type ecdsa-p256]   Request a new ACM certificate with a stronger key (DNS validation)
  cert k8s-renew --namespace N --name C [--algorithm ECDSA --size 384]   Reissue a cert-manager Certificate with a new key

CMS / S/MIME and ZIP
  cms keygen [--kem ML-KEM-1024] -o name   Create an ML-KEM key pair (name.key, name.pub) for CMS recipients
  migrate <location> --policy cms-pq --cms-key old.key --cms-key name.key --cms-recipient name.pub
                                   Re-encrypt CMS / S/MIME messages to ML-KEM recipients (opens in OpenSSL 3.6+)
  migrate <location> --policy zip-aes256 --zip-password-file pw.txt [--zip-new-password-file new.txt]
                                   Re-encrypt ZipCrypto and AES-128 ZIP archives with AES-256

Signatures
  sign [--anchor old.sig] <file>   Hybrid Ed25519 + ML-DSA-65 detached signature (<file>.rws);
                                   --anchor countersigns existing classical signatures
  verify [--require-pq] <file.rws> [file]   Verify a signature and its anchors (says if it is classical-only)

Keys and policies
  keygen [--scheme S] [--label L] [--rotate]   Create a key (X25519MLKEM768, P256MLKEM768, MLKEM1024,
                                   Ed25519MLDSA65; X25519, Ed25519 legacy)
  keys                             List keys; keys export <key ID> / keys import <file>
                                   share public keys
  policies                         List policies

Control plane
  up [--scan <folder>]             Start the server, PostgreSQL and an agent with Docker, and run a first scan

Other
  index --list sites.txt --out dir   Build the Quantum Readiness Index dashboard for a list of sites
  demo [dir]                       Create sample data with legacy cryptography
  version                          Print the version

Common flags: --keyring <file>     (default $REWRAP_KEYRING or ~/.rewrap/keyring.json)
              --policies <file>    (JSON policy file merged over the built-ins)
              --kms-config <file>  (KMS providers: vault, aws, gcp, azure; or $REWRAP_KMS_CONFIG)
Run 'rewrap <command> -h' for the flags of one command.

The same commands are split into rewrap-finder (lists what to scan),
rewrap-scanner (read-only) and rewrap-remediator (keys and fixes): see
docs/binaries.md.
`
