//go:build !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

// Commands that read and report: in rewrap and rewrap-scanner. Nothing here
// changes the systems it reads.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/miteshpant/rewrap"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/cloudauth"
	"github.com/miteshpant/rewrap/pkg/cloudscan"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/libscan"
	"github.com/miteshpant/rewrap/pkg/misuse"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/report"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/pkg/winstore"
)

func init() {
	register("scan", cmdScan)
	register("report", cmdReport)
	register("import-cbom", cmdImportCBOM)
	register("aws", cmdAWS)
	register("azure", cmdAzure)
	register("gcp", cmdGCP)
	register("k8s", cmdK8s)
	register("traffic", cmdTraffic)
	register("windows", cmdWindows)
	register("misuse", cmdMisuse)
	register("libs", cmdLibs)
}

func cmdScan(e *env, args []string) error {
	fs := newFlags(e, "scan")
	c := addCommon(fs)
	format := fs.String("format", "", "output format: html, json, sarif, csv, cyclonedx (default: from -o extension, else a text summary)")
	out := fs.String("o", "", "write the report to this file")
	secrecy := secrecyFlag(fs, 10, "how long the data must stay confidential (10+ makes quantum-vulnerable findings critical)")
	shallow := fs.Bool("shallow", false, "read only the first 256 KiB of each object: faster, but misses archive members and keys further into text files")
	minRisk := fs.String("min-risk", "none", "only list findings at or above this risk")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	target := fs.String("target", "", "an RWP policy name: flag RWP files that do not meet it (also --rwp-policy; for network endpoints see --targets)")
	fs.StringVar(target, "rwp-policy", "", "same as --target")
	maxObjects := fs.Int("max-objects", 0, "stop after this many objects")
	workers := fs.Int("workers", 8, "concurrent readers")
	noCode := fs.Bool("no-code", false, "do not scan source code for cryptographic API calls")
	targets := fs.String("targets", "", "a file listing network endpoints to scan (tls://host:port, ssh://host), one per line")
	host := fs.String("host", "", "record this machine name in the result, so host: owner patterns match its local paths (rewrap owners)")
	sourceList := fs.String("sources", "", "scan every source in this source list (JSON, spec/SOURCES-v1.md) instead of one location")
	netTimeout := fs.Duration("timeout", netscan.DefaultTimeout, "per-connection timeout for network endpoints (tls://, ssh://)")
	sni := fs.String("sni", "", "server name to send to TLS endpoints (for probing a virtual host by IP address); a target's own ?sni= wins")
	allDirs := fs.Bool("all-dirs", false, "also scan directories skipped by default (.git, node_modules, vendor, .venv, __pycache__, .hg, .svn)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *netTimeout <= 0 {
		return exitError{exitUsage, "--timeout must be positive"}
	}
	netscan.Timeout = *netTimeout
	if *sourceList != "" && (len(pos) > 0 || *targets != "") {
		return exitError{exitUsage, "scan --sources takes no location and no --targets"}
	}
	var endpoints []string
	if *targets != "" {
		b, err := os.ReadFile(*targets)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l, ok := netscan.TargetLine(l); ok {
				endpoints = append(endpoints, l)
			}
		}
	}
	for _, p := range pos {
		if netscan.IsTarget(p) {
			endpoints = append(endpoints, p)
		}
	}
	for i := range endpoints {
		endpoints[i] = netscan.WithSNI(endpoints[i], *sni)
	}
	if len(endpoints) == 0 && len(pos) != 1 && *sourceList == "" {
		return exitError{exitUsage, "scan needs one location (a path, s3://bucket/prefix, tls://host:port or ssh://host), --targets or --sources"}
	}
	mr, err := algo.ParseRisk(*minRisk)
	if err != nil {
		return err
	}
	ps, err := c.policySet()
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	opts := scan.Options{SecrecyYears: *secrecy, Policies: ps, Target: *target, NoCode: *noCode, Shallow: *shallow}
	var res *scan.Result
	if *sourceList != "" {
		if res, err = scanSources(e.ctx, *sourceList, opts, *workers, *maxObjects, mr); err != nil {
			return err
		}
	} else if len(endpoints) > 0 {
		res = netscan.Scan(e.ctx, endpoints, opts, *workers)
	} else {
		st, err := store.Open(e.ctx, pos[0])
		if err != nil {
			return err
		}
		if fsys, ok := st.(*store.FS); ok && *allDirs {
			fsys.Excludes = nil
		}
		res, err = scan.Run(e.ctx, st, scan.RunOptions{Options: opts, Workers: *workers, MaxObjects: *maxObjects, MinRisk: mr})
		if err != nil {
			return err
		}
		if store.IsDatabase(pos[0]) {
			// The connection's TLS, next to the columns.
			netscan.AddDatabaseTLS(e.ctx, res, pos[0], opts)
		}
	}
	if res != nil && *host != "" {
		res.Host = *host
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if err := applyGate(e, res, *failOn); err != nil {
		return err
	}
	return nil
}

func cmdReport(e *env, args []string) error {
	fs := newFlags(e, "report")
	format := fs.String("format", "", "html, json, sarif or csv (default: from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "report needs a saved scan (rewrap scan <location> --format json -o scan.json)"}
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var res scan.Result
	if err := json.Unmarshal(b, &res); err != nil {
		return fmt.Errorf("%s is not a rewrap JSON scan: %w", pos[0], err)
	}
	f := *format
	if f == "" {
		f = report.FormatForPath(*out)
	}
	return emitAs(e, &res, f, *out, "Converted the scan of")
}

func cmdImportCBOM(e *env, args []string) error {
	fs := newFlags(e, "import-cbom")
	vendor := fs.String("vendor", "", "supplier name (used in locations and to match vendors in the planning file)")
	cfgPath := fs.String("config", "", "planning file: the vendor must be one of its vendors (checked when given)")
	format := fs.String("format", "", "json (default with -o), html, sarif, csv or cyclonedx")
	out := fs.String("o", "", "output file (default: summary on stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "import-cbom needs one CycloneDX file"}
	}
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return err
		}
		cfg, err := plan.ParseConfig(b)
		if err != nil {
			return fmt.Errorf("%s: %w", *cfgPath, err)
		}
		var ids []string
		known := false
		for _, v := range cfg.Vendors {
			known = known || v.ID == *vendor
			ids = append(ids, v.ID)
		}
		if !known {
			return exitError{exitUsage, fmt.Sprintf("vendor %q is not in %s (vendors: %s): the findings would belong to no vendor", *vendor, *cfgPath, strings.Join(ids, ", "))}
		}
	} else if *vendor == "" {
		fmt.Fprintln(e.stderr, "note: no --vendor given; the findings will belong to no vendor in the plan")
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	scan.ToolVersion = rewrap.Version
	res, err := cbom.Read(f, cbom.ReadOptions{Vendor: *vendor})
	if err != nil {
		return fmt.Errorf("%s: %w", pos[0], err)
	}
	return emitAs(e, res, *format, *out, "Imported")
}

func cmdAWS(e *env, args []string) error {
	fs := newFlags(e, "aws")
	var regions multiFlag
	fs.Var(&regions, "region", "AWS region to inventory (repeatable)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(regions) == 0 {
		return exitError{exitUsage, "aws needs at least one --region (read-only; permissions: " + cloudscan.AWSPermissionsDoc + ")"}
	}
	clients, err := cloudscan.NewAWS(e.ctx, regions)
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	return emitCloud(e, cloudscan.ScanAWS(e.ctx, clients, scan.Options{SecrecyYears: *secrecy}), *format, *out, *failOn)
}

func cmdAzure(e *env, args []string) error {
	fs := newFlags(e, "azure")
	var subs, vaults multiFlag
	fs.Var(&subs, "subscription", "subscription ID: inventory its key vaults and application gateways (repeatable)")
	fs.Var(&vaults, "vault", "key vault URL, https://NAME.vault.azure.net (repeatable)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(subs)+len(vaults) == 0 {
		return exitError{exitUsage, "azure needs --subscription or --vault (read-only; tokens from AZURE_MANAGEMENT_TOKEN and AZURE_ACCESS_TOKEN, or managed identity; access: " + cloudscan.AzurePermissionsDoc + ")"}
	}
	scan.ToolVersion = rewrap.Version
	res := cloudscan.ScanAzure(e.ctx, cloudscan.AzureConfig{Subscriptions: subs, Vaults: vaults,
		ARMToken: cloudauth.AzureManagementToken, VaultToken: cloudauth.AzureDefaultToken}, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

func cmdGCP(e *env, args []string) error {
	fs := newFlags(e, "gcp")
	var projects, locations multiFlag
	fs.Var(&projects, "project", "project ID (repeatable)")
	fs.Var(&locations, "location", "Cloud KMS location to list (repeatable; default: all)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(projects) == 0 {
		return exitError{exitUsage, "gcp needs at least one --project (read-only; token from GOOGLE_OAUTH_ACCESS_TOKEN or the metadata server; permissions: " + cloudscan.GCPPermissionsDoc + ")"}
	}
	scan.ToolVersion = rewrap.Version
	res := cloudscan.ScanGCP(e.ctx, cloudscan.GCPConfig{Projects: projects, Locations: locations, Token: cloudauth.GCPDefaultToken}, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

func cmdK8s(e *env, args []string) error {
	fs := newFlags(e, "k8s")
	var namespaces multiFlag
	kctx := fs.String("context", "", "kubeconfig context (default: the current context)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file (default: kubectl's; a JSON kubeconfig needs no kubectl)")
	inCluster := fs.Bool("in-cluster", false, "use the pod's service account (when running inside the cluster)")
	fs.Var(&namespaces, "namespace", "namespace to scan (repeatable; default: all)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return exitError{exitUsage, "k8s takes no arguments (read-only; access: " + k8sscan.PermissionsDoc + ")"}
	}
	cfg, err := loadK8s(e.ctx, *inCluster, *kubeconfig, *kctx)
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	res := k8sscan.Scan(e.ctx, cfg, k8sscan.Options{Options: scan.Options{SecrecyYears: *secrecy}, Namespaces: namespaces})
	return emitCloud(e, res, *format, *out, *failOn)
}

// cmdTraffic reads network sensor and firewall logs: passive discovery of
// the TLS and SSH endpoints in use and what they negotiate.
func cmdTraffic(e *env, args []string) error {
	fs := newFlags(e, "traffic")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	coverage := fs.Bool("coverage", false, "report the post-quantum share of the connections instead of findings: overall, per service, per client network and per day (--format text, json or csv)")
	since := fs.String("since", "", "with --coverage: an earlier JSON report (rewrap traffic --format json, or --coverage --format json) to show the change in share since")
	top := fs.Int("top", 10, "with --coverage: services and client networks listed in text (0: all)")
	minShare := fs.Float64("min-share", -1, "exit with code 3 if under this percent of connections used a post-quantum key exchange, or if no connection says which key exchange it used (for CI)")
	fieldsFile := fs.String("fields", "", "JSON file naming the fields a log calls something else, for example {\"group\": [\"tls_grp\"], \"sni\": [\"vhost\"]} (fields: server, port, client, sni, version, group, kex, cipher, enc, error, time, resumed)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "traffic needs log files or folders: Zeek ssl.log, ssh.log and x509.log (TSV or JSON, .gz too), a firewall TLS/decryption log exported as CSV with a header row, or a proxy access log (JSON or key=value lines, such as nginx with $ssl_curve)"}
	}
	var fields map[string][]string
	if *fieldsFile != "" {
		if fields, err = readFieldFile(*fieldsFile); err != nil {
			return exitError{exitUsage, err.Error()}
		}
	}
	scan.ToolVersion = rewrap.Version
	if *minShare != -1 && !(*minShare >= 0 && *minShare <= 100) { // NaN fails too (review HR-12)
		return exitError{exitUsage, "--min-share is a percent from 0 to 100"}
	}
	res, err := netscan.ImportLogsWith(pos, scan.Options{SecrecyYears: *secrecy}, fields)
	if err != nil {
		return err
	}
	// gate applies --min-share after the report is written: missing
	// evidence fails it, as with --fail-on.
	gate := func(err error) error {
		if err != nil || *minShare < 0 {
			return err
		}
		var c scan.CoverageCounts
		if res.TrafficCoverage != nil {
			c = res.TrafficCoverage.Total
		}
		share, ok := c.Share()
		switch {
		case !ok:
			return exitError{exitGate, fmt.Sprintf("--min-share %g: no connection in the logs says which key exchange it used, so the share is not known (exit %d)", *minShare, exitGate)}
		case share < *minShare:
			return exitError{exitGate, fmt.Sprintf("--min-share %g: %.1f%% of connections used a post-quantum key exchange (%d of %d) (exit %d)", *minShare, share, c.PQ, c.PQ+c.Classical, exitGate)}
		}
		return nil
	}
	if !*coverage {
		if *since != "" {
			return exitError{exitUsage, "--since goes with --coverage"}
		}
		return gate(emitCloud(e, res, *format, *out, *failOn))
	}
	if *failOn != "" {
		return exitError{exitUsage, "--fail-on rates findings; it does not go with --coverage"}
	}
	f := *format
	if f == "" && *out != "" {
		switch strings.ToLower(filepath.Ext(*out)) {
		case ".json":
			f = "json"
		case ".csv":
			f = "csv"
		}
	}
	if f != "" && f != "text" && f != "json" && f != "csv" {
		return exitError{exitUsage, "--coverage writes text, json or csv"}
	}
	var prev *scan.TrafficCoverage
	if *since != "" {
		pf, err := os.Open(*since)
		if err != nil {
			return err
		}
		prev, err = netscan.ReadCoverage(pf)
		pf.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", *since, err)
		}
	}
	cov := res.TrafficCoverage
	if cov == nil {
		cov = &scan.TrafficCoverage{}
	}
	w := e.stdout
	if *out != "" {
		of, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer of.Close()
		w = of
	}
	for i := range cov.SuspectPaths {
		cov.SuspectPaths[i].Check = hint(cov.SuspectPaths[i].Check)
	}
	return gate(netscan.WriteCoverage(w, netscan.NewCoverageReport(cov, prev), f, *top))
}

// cmdWindows inventories Windows certificate stores (on Windows) and AD CS
// certificate templates (from an ldifde export anywhere, or from Active
// Directory on a domain-joined machine).
func cmdWindows(e *env, args []string) error {
	fs := newFlags(e, "windows")
	var stores, templates multiFlag
	fs.Var(&stores, "store", `certificate store to read, LocalMachine\My or CurrentUser\My (repeatable; default: the personal, web hosting and Remote Desktop stores)`)
	fs.Var(&templates, "templates", "AD CS templates exported with ldifde (repeatable; any system)")
	ad := fs.Bool("ad", false, "also read the forest's AD CS templates from Active Directory (domain-joined Windows)")
	noStores := fs.Bool("no-stores", false, "do not read certificate stores (templates only)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return exitError{exitUsage, "windows takes no arguments; name stores with --store and template exports with --templates"}
	}
	readStores := !*noStores && (winstore.Supported() || len(stores) > 0)
	if !readStores && len(templates) == 0 && !*ad {
		return exitError{exitUsage, "nothing to read: certificate stores can only be read on Windows; pass --templates templates.ldf (export with: ldifde -f templates.ldf -d \"CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=...\" -p onelevel)"}
	}
	var entries []winstore.Entry
	var ts []winstore.Template
	var errs []string
	if readStores {
		list := []string(stores)
		if len(list) == 0 {
			list = winstore.DefaultStores
		}
		for _, s := range list {
			es, err := winstore.ReadStore(s)
			if err != nil {
				if errors.Is(err, winstore.ErrNotWindows) {
					return err
				}
				errs = append(errs, err.Error())
			}
			entries = append(entries, es...)
		}
	}
	for _, p := range templates {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		got, err := winstore.ParseLDIF(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if len(got) == 0 {
			errs = append(errs, p+": no certificate templates in this export")
		}
		ts = append(ts, got...)
	}
	if *ad {
		got, err := winstore.ReadAD(e.ctx)
		if err != nil {
			return err
		}
		ts = append(ts, got...)
	}
	host, _ := os.Hostname()
	scan.ToolVersion = rewrap.Version
	// Name what was read: stores, templates from a file, templates from AD.
	var read []string
	if readStores {
		read = append(read, "Windows certificate stores")
	}
	if len(templates) > 0 || *ad {
		read = append(read, "AD CS templates")
	}
	res := winstore.Combined(host, strings.Join(read, " and "), entries, ts, errs, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

func cmdMisuse(e *env, args []string) error {
	fs := newFlags(e, "misuse")
	format := fs.String("format", "", "html, json, sarif or csv (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	fix := new(bool)
	if canWrite { // rewrap-scanner never edits the code it reads
		fix = fs.Bool("fix", false, "rewrite the findings that have a safe mechanical fix (math/rand.Read, old TLS versions)")
	}
	tests := fs.Bool("include-tests", false, "also check _test.go files and test helper packages")
	rules := fs.Bool("rules", false, "list the rules and exit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *rules {
		tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tRISK\tTITLE\tAUTOFIX")
		for _, r := range misuse.Rules() {
			_, auto := misuse.Fixable[r.ID]
			fmt.Fprintf(tw, "%s\t%s\t%s\t%v\n", r.ID, r.Risk, r.Title, auto)
		}
		return tw.Flush()
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "misuse needs one directory of Go code"}
	}
	scan.ToolVersion = rewrap.Version
	if *fix {
		// Only the files the check reads: the project's own Go files, not
		// vendored, hidden or generated ones, not test code unless
		// --include-tests, and never through a symbolic link.
		n, err := misuse.FixDir(e.ctx, pos[0], misuse.Options{IncludeTests: *tests}, func(f misuse.Finding) {
			fmt.Fprintf(e.stderr, "fixed %s:%d %s\n", printable(f.File), f.Line, f.Rule)
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "fixed %d finding(s); review the changes and run your tests\n", n)
	}
	res, err := misuse.CheckDir(e.ctx, pos[0], misuse.Options{IncludeTests: *tests})
	if err != nil {
		return err
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if err := applyGate(e, res, *failOn); err != nil {
		return err
	}
	return nil
}

func cmdLibs(e *env, args []string) error {
	fs := newFlags(e, "libs")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	matrix := fs.Bool("matrix", false, "print the capability matrix and exit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *matrix {
		tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "LIBRARY\tSINCE\tCAPABILITY\tSOURCE")
		for _, m := range libscan.Matrix() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Library, m.Since, m.Capability, m.Source)
		}
		tw.Flush()
		fmt.Fprintf(e.stdout, "\nLast verified %s. Details: docs/capabilities.md\n", libscan.MatrixVerified)
		return nil
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "libs needs one directory, image tarball (docker save) or file"}
	}
	scan.ToolVersion = rewrap.Version
	res, err := libscan.Scan(e.ctx, pos[0], libscan.Options{})
	if err != nil {
		return err
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if err := applyGate(e, res, *failOn); err != nil {
		return err
	}
	return nil
}

// readFieldFile reads a traffic field file: per field, one name or a list
// of names the logs use for it.
func readFieldFile(path string) (map[string][]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	out := map[string][]string{}
	for k, v := range raw {
		if !netscan.LogField(k) {
			return nil, fmt.Errorf("%s: unknown field %q (fields: %s)", path, k, strings.Join(netscan.LogFields(), ", "))
		}
		var one string
		if json.Unmarshal(v, &one) == nil {
			out[k] = []string{one}
			continue
		}
		var list []string
		if err := json.Unmarshal(v, &list); err != nil {
			return nil, fmt.Errorf("%s: %q must be a name or a list of names", path, k)
		}
		out[k] = list
	}
	return out, nil
}
