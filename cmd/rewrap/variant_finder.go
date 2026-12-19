//go:build rewrap_finder && !rewrap_scanner && !rewrap_remediator

package main

// rewrap-finder lists what should be scanned, as a source list
// (spec/SOURCES-v1.md). It only reads the records it is pointed at
// (kubeconfig files, logs, CMDB exports) and connects to nothing it lists.
const canWrite = false

const progName = "rewrap-finder"

const usage = `Usage: rewrap-finder <command> [flags] [args]

List what should be scanned, as a source list for rewrap-scanner
(spec/SOURCES-v1.md). Read-only: connects to nothing it lists.

  discover --kubernetes [--kubeconfig f] [--context C]   Every Kubernetes context
           --traffic <logs>                              Every TLS and SSH server in Zeek or firewall logs
           --cmdb <export> [--host-ports tls:443,ssh:22] Hosts, buckets and databases in a CMDB export
           --aws [--aws-organization] [--aws-region R] [--dns]   AWS accounts, regions, buckets,
                                                         databases, TLS endpoints and DNS names
           --azure [--azure-management-group G]          Azure subscriptions, databases and web apps
           --gcp [--gcp-parent organizations/ID]         Google Cloud projects and Cloud SQL
           -o sources.json                               Write the list (default stdout)
  version                          Print the version

Then: rewrap-scanner scan --sources sources.json
Run 'rewrap-finder <command> -h' for the flags of one command.
`
