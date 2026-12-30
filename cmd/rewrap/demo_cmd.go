//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

// demo makes sample data, with the keys to fix it: in rewrap and
// rewrap-remediator, the binaries allowed to hold keys.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/store"
)

func init() { register("demo", cmdDemo) }

func cmdDemo(e *env, args []string) error {
	fs := newFlags(e, "demo")
	upload := fs.String("upload", "", "also upload the demo data to this S3 location (creates the bucket)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	dir := "rewrap-demo"
	if len(pos) > 0 {
		dir = pos[0]
	}
	l, err := demo.Generate(dir)
	if err != nil {
		return err
	}
	if *upload != "" {
		if err := uploadDemo(e, l, *upload); err != nil {
			return err
		}
		l.Data = *upload
	}
	// The remediator has no scan command: point at the scanner for those.
	scanner := progName
	if progName == "rewrap-remediator" {
		scanner = "rewrap-scanner"
	}
	fmt.Fprintf(e.stdout, `Created %d demo files in %s

Try:
  %[3]s scan %[2]s                                   # what is at risk?
  %[3]s scan %[2]s -o report.html                    # shareable report
  %[4]s plan %[2]s --keyring %[5]s --pgp-key %[6]s
  %[4]s migrate %[2]s --keyring %[5]s --pgp-key %[6]s --yes
  %[3]s scan %[2]s                                   # score after the upgrade

Server settings and dependency files, in %[7]s:
  %[3]s scan %[7]s
  %[4]s fix %[7]s                                    # shows each change and its checks
  %[4]s fix %[7]s --write                            # writes them

Three days of network logs, in %[8]s:
  %[3]s traffic --coverage %[8]s                      # how much real traffic is post-quantum?
`, len(l.Files), l.Data, scanner, progName, l.Keyring, l.PGPKey, l.Services, l.Logs)
	return nil
}

func uploadDemo(e *env, l *demo.Layout, location string) error {
	dst, err := store.OpenS3(e.ctx, location)
	if err != nil {
		return err
	}
	if err := dst.CreateBucket(e.ctx); err != nil && !strings.Contains(err.Error(), "BucketAlready") {
		return fmt.Errorf("create bucket: %w", err)
	}
	for _, rel := range l.Files {
		f, err := os.Open(filepath.Join(l.Data, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		st, _ := f.Stat()
		err = dst.Put(e.ctx, rel, f, st.Size())
		f.Close()
		if err != nil {
			return fmt.Errorf("upload %s: %w", rel, err)
		}
	}
	fmt.Fprintf(e.stdout, "Uploaded %d demo files to %s\n", len(l.Files), location)
	return nil
}
