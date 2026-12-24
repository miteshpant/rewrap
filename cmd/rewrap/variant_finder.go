//go:build rewrap_finder && !rewrap_scanner && !rewrap_remediator && !rewrap_agentwatch

package main

// rewrap-finder lists what should be scanned, as a source list
// (spec/SOURCES-v1.md). It only reads the records it is pointed at
// (kubeconfig files, logs, CMDB exports, cloud APIs) and connects to
// nothing it lists, except the addresses of a --range it is asked to probe.
const canWrite = false

const progName = "rewrap-finder"

const usage = `Usage: rewrap-finder <command> [flags] [args]

List what should be scanned, as a source list for rewrap-scanner
(spec/SOURCES-v1.md). Read-only: connects to nothing it lists, except
the addresses of a --range you ask it to probe.

  discover --path DIR                                    A local folder or file share
           --kubernetes [--kubeconfig f] [--context C]   Every Kubernetes context
           --traffic <logs>                              Every TLS and SSH server in Zeek or firewall logs
           --cmdb <export> [--host-ports tls:443,ssh:22] Hosts, buckets and databases in a CMDB export
           --aws [--aws-organization] [--aws-region R] [--dns]   AWS accounts, regions, buckets,
                                                         databases, TLS endpoints and DNS names
           --azure [--azure-management-group G]          Azure subscriptions, databases and web apps
           --gcp [--gcp-parent organizations/ID]         Google Cloud projects and Cloud SQL
           --range CIDR [--range-ports tls:443,ssh:22] [--rate 100]   TLS and SSH services in an IP
                                                         range (the only option that connects)
           --ct-domain example.com                       Names in public certificate transparency logs
           --from-scan scan.json                         Host names of certificates an earlier scan found
           -o sources.json                               Write the list (default stdout)
  reconcile --cmdb <export> sources.json [-o out.json]   What discovery found that the CMDB lacks,
                                                         what it names that nothing found, and coverage
  assign --agents agents.json --dir out [--all] sources.json   One source list per agent, by labels
                                                         and types (--all: to every agent that reaches it)
  version                          Print the version

Then: rewrap-scanner scan --sources sources.json
Run 'rewrap-finder <command> -h' for the flags of one command.
`
