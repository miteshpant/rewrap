//go:build rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

// rewrap-scanner: read-only. It finds and rates cryptography and writes
// reports; it holds no keys and changes nothing it reads. CI checks that it
// links no migration, certificate-reissue or key-management code
// (scripts/check-split.sh).
// canWrite is false only in rewrap-scanner, which never changes what it reads.
const canWrite = false

const progName = "rewrap-scanner"

const usage = `Usage: rewrap-scanner <command> [flags] [args]

Find quantum-vulnerable cryptography and rate it. Read-only: holds no keys
and changes nothing it reads.

Data and code
  scan <path|s3://bucket/prefix|postgres://…|mysql://…>   Find cryptographic material and score its exposure
  scan tls://host[:port] ssh://host   Check endpoints for post-quantum key exchange (or --targets file)
  scan --sources sources.json      Scan every source in a source list (spec/SOURCES-v1.md)
  misuse <dir>                     Find crypto misuse in Go, Python and Java code (report only)
  libs <dir|image.tar|file>        Find cryptographic libraries in binaries, root filesystems and images
  inspect <file>                   Show the header of an RWP file (no key needed)
  verify [--require-pq] <file.rws> [file]   Verify a signature and say if it is classical-only

Platforms (read-only APIs)
  aws --region R [--region R2]     KMS keys, ACM certificates, load balancers, API Gateway, CloudFront
  azure --subscription S | --vault URL   Key Vault keys and certificates, Application Gateway TLS
  gcp --project P                  Cloud KMS keys, load balancer SSL policies and certificates
  k8s [--context C]                Secrets, Ingress TLS, cert-manager, Istio mTLS
  windows [--store S] [--templates f.ldf] [--ad]   Certificate stores and AD CS templates
  traffic <logs>                   What real traffic negotiates, from Zeek and firewall TLS logs (no connections made)
  pqcheck tls://host[:port]...     Test that the network path tolerates a post-quantum handshake

Reports
  report <scan.json> -o <file>     Convert a saved scan to html, json, sarif, csv or cyclonedx
  import-cbom --vendor V [--config plan.json] <cbom.json> -o scan.json   Import a supplier's CycloneDX CBOM as a scan
  drill --scenario quantum <scan.json>...   Crypto-agility drill: what would have to change if an
                                   algorithm broke, who owns it, in what order, how long (--list)
  mcp [--root DIR] [--network]     MCP server for AI agents: the read-only tools above, over stdio
  policies                         List policies
  version                          Print the version

Fixes are in rewrap-remediator; the all-in-one rewrap has every command.
Run 'rewrap-scanner <command> -h' for the flags of one command.
`
