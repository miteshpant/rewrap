//go:build rewrap_remediator && !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

// rewrap-remediator: the only binary that takes keys or changes data,
// certificates or files. Deploy it apart from the scanner, to fewer
// machines.
// canWrite is false only in rewrap-scanner, which never changes what it reads.
const canWrite = true

const progName = "rewrap-remediator"

const usage = `Usage: rewrap-remediator <command> [flags] [args]

Upgrade quantum-vulnerable cryptography. Every change is shown first
(plan), verified before it replaces anything, and journaled.

Data
  plan <location>                  Show what migrate would change (dry run)
  migrate <location>               Upgrade RWP, OpenPGP, age, CMS and ZIP files (see -h for the policies)
  rehearsal --staging PATH <scan.json>...   Crypto-agility drill for real, in staging: post-quantum-only
                                   handshakes, stored data migrated in a sandbox; nothing in use changes
  pgp keygen | age keygen | cms keygen   Create post-quantum keys for those formats
  keygen [--scheme S] [--label L] [--rotate]   Create a Rewrap key (X25519MLKEM768, P256MLKEM768, MLKEM1024,
                                   Ed25519MLDSA65; X25519, Ed25519 legacy)
  keys | policies                  List keys and policies; keys export <key ID> / keys import
                                   <file> share public keys
  encrypt [-p policy] [-o out] [file]   Encrypt a file or stdin by policy
  decrypt [-o out] [file]               Decrypt a file or stdin
  demo [dir]                       Make sample data to scan and fix, with its keys

Certificates
  cert renew | acm-request | k8s-renew   Reissue a certificate with a new key (ACME, AWS ACM, cert-manager)

Servers
  remediate [platform]             Configuration to enable X25519MLKEM768 (nginx, apache, haproxy, …)
  fix <folder> [--write]           Fix server configs, dependency files and code: rules first, a model if you
                                   set one (--model, --model-url); every change re-scanned, built and tested
  pqcheck tls://host[:port]...     Test that the network path tolerates a post-quantum handshake

Signatures
  sign [--anchor old.sig] <file>   Hybrid Ed25519 + ML-DSA-65 detached signature
  verify [--require-pq] <file.rws> [file]   Verify a signature and its anchors

Other
  inspect <file>                   Show the header of an RWP file
  version                          Print the version

Scanning is in rewrap-scanner; the all-in-one rewrap has every command.
Run 'rewrap-remediator <command> -h' for the flags of one command.
`
