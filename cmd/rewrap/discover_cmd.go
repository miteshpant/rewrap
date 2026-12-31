//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_agentwatch

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/finder"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// discover is in rewrap-finder and rewrap: it writes a source list for
// rewrap-scanner (spec/SOURCES-v1.md). It only reads what it is pointed at.

func init() {
	register("discover", cmdDiscover)
	register("reconcile", cmdReconcile)
	register("assign", cmdAssign)
}

func cmdDiscover(e *env, args []string) error {
	fs := newFlags(e, "discover")
	kube := fs.Bool("kubernetes", false, "add every context of the kubeconfig (or those named with --context)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file (default: kubectl's; a JSON kubeconfig needs no kubectl)")
	var contexts multiFlag
	fs.Var(&contexts, "context", "kubeconfig context to add (repeatable; implies --kubernetes)")
	var traffic multiFlag
	fs.Var(&traffic, "traffic", "Zeek or firewall TLS log file or folder: add every TLS and SSH server it shows (repeatable)")
	var cmdb multiFlag
	fs.Var(&cmdb, "cmdb", "CMDB or spreadsheet export (CSV, or ServiceNow JSON): add its hosts, buckets and databases with their application and owner (repeatable)")
	hostPorts := fs.String("host-ports", "tls:443", "services to list for each CMDB host, as tls:PORT and ssh:PORT, comma-separated")
	awsOn := fs.Bool("aws", false, "add the AWS account the credentials belong to: regions, buckets, databases and TLS endpoints (read-only; permissions: "+finder.AWSPermissions+")")
	awsOrg := fs.Bool("aws-organization", false, "add every active account of the AWS Organization, assuming --aws-role in each (implies --aws)")
	awsRole := fs.String("aws-role", finder.DefaultAWSRole, "read-only role to assume in member accounts")
	var awsAccounts, awsRegions multiFlag
	fs.Var(&awsAccounts, "aws-account", "AWS account ID to add (repeatable; default: all)")
	fs.Var(&awsRegions, "aws-region", "AWS region to cover (repeatable; default: every enabled region)")
	dns := fs.Bool("dns", false, "also add every Route 53 record name as a TLS endpoint (with --aws)")
	azureOn := fs.Bool("azure", false, "add every Azure subscription the identity can read, with its databases and web apps (read-only; token from AZURE_MANAGEMENT_TOKEN or managed identity; access: "+finder.AzurePermissions+")")
	azureMG := fs.String("azure-management-group", "", "only the subscriptions under this management group (implies --azure)")
	var azureSubs multiFlag
	fs.Var(&azureSubs, "azure-subscription", "Azure subscription ID to add (repeatable; implies --azure)")
	gcpOn := fs.Bool("gcp", false, "add every Google Cloud project the identity can read, with its Cloud SQL instances (read-only; token from GOOGLE_OAUTH_ACCESS_TOKEN or the metadata server; access: "+finder.GCPPermissions+")")
	gcpParent := fs.String("gcp-parent", "", "only the projects under organizations/ID or folders/ID (implies --gcp)")
	var gcpProjects multiFlag
	fs.Var(&gcpProjects, "gcp-project", "Google Cloud project ID to add (repeatable; implies --gcp)")
	var ranges multiFlag
	fs.Var(&ranges, "range", "IP range (CIDR) to probe for TLS and SSH services nobody listed (repeatable; the only discovery that connects: one TCP connection per address and port, nothing sent)")
	rangePorts := fs.String("range-ports", "tls:443,ssh:22", "what to try on each address in --range, as tls:PORT and ssh:PORT")
	rate := fs.Int("rate", 100, "--range connection attempts per second, at most")
	maxHosts := fs.Int("max-hosts", 65536, "refuse --range sets larger than this many addresses")
	var ctDomains, fromScan multiFlag
	fs.Var(&ctDomains, "ct-domain", "search public certificate transparency logs (crt.sh) for every certificate issued under this domain (repeatable)")
	fs.Var(&fromScan, "from-scan", "add the host names certificates in this scan result (JSON) were issued for (repeatable)")
	var paths multiFlag
	fs.Var(&paths, "path", "local folder or file share to scan (repeatable)")
	out := fs.String("o", "", "write the source list to this file (default stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return exitError{exitUsage, "discover takes no arguments: say where to look with --path, --kubernetes, --traffic, --cmdb, --aws, --azure, --gcp, --range, --ct-domain or --from-scan"}
	}
	f := finder.New()
	ran := false
	for _, p := range paths {
		ran = true
		if err := f.Path(p); err != nil {
			return err
		}
	}
	if *kube || len(contexts) > 0 {
		ran = true
		if err := f.Kubernetes(e.ctx, *kubeconfig, contexts); err != nil {
			return err
		}
	}
	if len(traffic) > 0 {
		ran = true
		if err := f.Traffic(traffic); err != nil {
			return err
		}
	}
	if len(cmdb) > 0 {
		ran = true
		hp, err := finder.ParseHostPorts(*hostPorts)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		for _, p := range cmdb {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := f.CMDB(b, filepath.Base(p), hp); err != nil {
				return err
			}
		}
	}
	if *awsOn || *awsOrg || len(awsAccounts) > 0 {
		ran = true
		access, err := finder.NewAWSAccess(e.ctx)
		if err != nil {
			return err
		}
		if err := f.AWS(e.ctx, access, finder.AWSOptions{Organization: *awsOrg, RoleName: *awsRole, Accounts: awsAccounts, Regions: awsRegions, DNS: *dns}); err != nil {
			return err
		}
	}
	if *azureOn || *azureMG != "" || len(azureSubs) > 0 {
		ran = true
		if err := f.Azure(e.ctx, finder.AzureOptions{ManagementGroup: *azureMG, Subscriptions: azureSubs}); err != nil {
			return err
		}
	}
	if *gcpOn || *gcpParent != "" || len(gcpProjects) > 0 {
		ran = true
		if err := f.GCP(e.ctx, finder.GCPOptions{Parent: *gcpParent, Projects: gcpProjects}); err != nil {
			return err
		}
	}
	if len(ranges) > 0 {
		ran = true
		hp, err := finder.ParseHostPorts(*rangePorts)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		if err := f.Ranges(e.ctx, ranges, finder.RangeOptions{Ports: hp, Rate: *rate, MaxHosts: *maxHosts}); err != nil {
			return exitError{exitUsage, err.Error()}
		}
	}
	if len(ctDomains) > 0 {
		ran = true
		if err := f.CTLog(e.ctx, ctDomains, finder.CTOptions{}); err != nil {
			return exitError{exitUsage, err.Error()}
		}
	}
	for _, p := range fromScan {
		ran = true
		if err := f.FromScan(p); err != nil {
			return err
		}
	}
	if !ran {
		return exitError{exitUsage, "discover needs somewhere to look: --path, --kubernetes, --traffic, --cmdb, --aws, --azure, --gcp, --range, --ct-domain or --from-scan"}
	}
	return writeSources(e, f, *out)
}

func writeSources(e *env, f *finder.Finder, out string) error {
	l := f.List(progName + " " + rewrap.Version)
	w, done, err := openOut(e, out)
	if err != nil {
		return err
	}
	if err := sources.Write(w, l); err != nil {
		done(false)
		return err
	}
	if err := done(true); err != nil {
		return err
	}
	counts := f.Counts()
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, fmt.Sprintf("%s %d", t, counts[t]))
	}
	sort.Strings(types)
	fmt.Fprintf(e.stderr, "Found %s: %s\n", plural(len(l.Sources), "source"), strings.Join(types, ", "))
	for _, s := range f.Skipped() {
		fmt.Fprintf(e.stderr, "  skipped: %s\n", s)
	}
	for _, s := range f.Notes() {
		fmt.Fprintf(e.stderr, "  note: %s\n", s)
	}
	if len(l.Sources) == 0 {
		// Nothing found is almost always a mistake (a wrong folder, a log
		// in another format, a CMDB export with no usable rows): a script
		// must not take it for an empty estate.
		return fmt.Errorf("found no sources: check what discover was pointed at (the skipped and note lines above say what was left out)")
	}
	if out != "" {
		// This binary scans them itself if it has the scan command
		// (rewrap); rewrap-finder hands them to rewrap-scanner.
		scanner := "rewrap-scanner"
		if _, ok := commands["scan"]; ok {
			scanner = progName
		}
		fmt.Fprintf(e.stderr, "Scan them with: %s scan --sources %s\n", scanner, out)
	}
	return nil
}

// cmdReconcile compares a source list with a CMDB export: what discovery
// found that the CMDB does not name, what the CMDB names that nothing
// found, and the CMDB's coverage.
func cmdReconcile(e *env, args []string) error {
	fs := newFlags(e, "reconcile")
	cmdb := fs.String("cmdb", "", "CMDB or spreadsheet export (CSV, or ServiceNow JSON)")
	out := fs.String("o", "", "also write the full comparison as JSON to this file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *cmdb == "" || len(pos) != 1 {
		return exitError{exitUsage, "reconcile needs --cmdb <export> and one source list"}
	}
	l, err := sources.ReadFile(pos[0])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*cmdb)
	if err != nil {
		return err
	}
	r, err := finder.Reconcile(b, filepath.Base(*cmdb), l)
	if err != nil {
		return err
	}
	fmt.Fprint(e.stdout, r.String(50))
	if *out == "" {
		return nil
	}
	w, done, err := openOut(e, *out)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		done(false)
		return err
	}
	return done(true)
}

// cmdAssign splits a source list into one list per agent, by the labels
// and types each agent reaches. An administrator installs each list on its
// agent (source_lists in agent.json): the server never widens what an
// agent touches.
func cmdAssign(e *env, args []string) error {
	fs := newFlags(e, "assign")
	agentsFile := fs.String("agents", "", `JSON file {"agents": [{"name": "dc-east", "labels": {"zone": "dc-east"}, "types": ["path", "postgres"]}]}`)
	dir := fs.String("dir", "", "folder to write <agent>.json and unassigned.json to")
	all := fs.Bool("all", false, "give a source to every agent that reaches it, not only the first")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *agentsFile == "" || *dir == "" || len(pos) != 1 {
		return exitError{exitUsage, "assign needs --agents <file>, --dir <folder> and one source list"}
	}
	agents, err := finder.ReadAgents(*agentsFile)
	if err != nil {
		return exitError{exitUsage, err.Error()}
	}
	l, err := sources.ReadFile(pos[0])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	lists, unassigned := finder.Assign(l, agents, *all)
	write := func(name string, sl *sources.List) error {
		w, done, err := openOut(e, filepath.Join(*dir, name+".json"))
		if err != nil {
			return err
		}
		if err := sources.Write(w, sl); err != nil {
			done(false)
			return err
		}
		return done(true)
	}
	for _, a := range agents {
		if err := write(a.Name, lists[a.Name]); err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "%s: %s\n", a.Name, plural(len(lists[a.Name].Sources), "source"))
	}
	if err := write(finder.Unassigned, unassigned); err != nil {
		return err
	}
	// TR-20: one sentence that reads right for one source or several.
	switch n := len(unassigned.Sources); n {
	case 0:
		fmt.Fprintln(e.stderr, "unassigned: none")
	case 1:
		fmt.Fprintln(e.stderr, "unassigned: 1 source that no agent reaches, or of a type agents do not scan: scan it with rewrap-scanner")
	default:
		fmt.Fprintf(e.stderr, "unassigned: %d sources that no agent reaches, or of types agents do not scan: scan them with rewrap-scanner\n", n)
	}
	fmt.Fprintf(e.stderr, "Install each list on its agent: \"source_lists\": [\"<agent>.json\"] in agent.json\n")
	return nil
}
