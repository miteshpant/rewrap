// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// A sandbox runs a model's code (its change, and the tests that exercise
// it) with no network and with the users' home folders hidden, so it can
// neither read credentials such as ~/.aws nor send anything anywhere. It
// uses Linux user and mount namespaces (unshare -rmn); where they are not
// available, model code is not run at all and the change is reported as
// unverified.
type sandbox struct {
	ok   bool
	hide []string // folders replaced by an empty tmpfs
	keep []string // folders inside them that builds need, put back
}

var (
	sbOnce sync.Once
	sb     sandbox
)

func theSandbox() sandbox {
	sbOnce.Do(func() {
		if runtime.GOOS != "linux" || os.Getenv("REWRAP_NO_SANDBOX") != "" {
			return
		}
		if exec.Command("unshare", "-rmn", "true").Run() != nil {
			return
		}
		seen := map[string]bool{}
		for _, h := range []string{"/root", "/home", os.Getenv("HOME")} {
			if h == "" || seen[h] {
				continue
			}
			if fi, err := os.Stat(h); err == nil && fi.IsDir() {
				seen[h] = true
				sb.hide = append(sb.hide, h)
			}
		}
		// What builds and test runners read: the Go toolchain and caches,
		// the language runtimes and their packages.
		var cands []string
		if out, err := exec.Command("go", "env", "GOROOT", "GOMODCACHE", "GOCACHE").Output(); err == nil {
			cands = append(cands, strings.Fields(string(out))...)
		}
		for _, bin := range []string{"go", "python3", "node", "npm", "java", "javac", "mvn", "gradle", os.Getenv("REWRAP_NODE"), os.Getenv("REWRAP_PYTHON")} {
			if bin == "" {
				continue
			}
			if p, err := exec.LookPath(bin); err == nil {
				if r, err := filepath.EvalSymlinks(p); err == nil {
					cands = append(cands, filepath.Dir(filepath.Dir(r)))
				}
			}
		}
		if out, err := exec.Command("python3", "-I", "-c", "import site; print('\\n'.join(site.getsitepackages()+[site.getusersitepackages()]))").Output(); err == nil {
			cands = append(cands, strings.Fields(string(out))...)
		}
		if h, err := os.UserHomeDir(); err == nil {
			cands = append(cands, filepath.Join(h, ".m2"), filepath.Join(h, ".gradle"), filepath.Join(h, ".npm"))
		}
		for _, c := range cands {
			c = filepath.Clean(c)
			fi, err := os.Stat(c)
			if err != nil || !fi.IsDir() {
				continue
			}
			for _, h := range sb.hide {
				if c != h && strings.HasPrefix(c, h+string(filepath.Separator)) && !seen["keep:"+c] {
					seen["keep:"+c] = true
					sb.keep = append(sb.keep, c)
				}
			}
		}
		sb.ok = true
	})
	return sb
}

// command builds argv to run inside the sandbox; stash is an empty folder
// outside the hidden ones (the run's temporary folder).
func (s sandbox) command(ctx context.Context, stash string, argv []string) *exec.Cmd {
	var b strings.Builder
	b.WriteString("set -e\n")
	for i, k := range s.keep {
		d := filepath.Join(stash, "keep", itoa(i))
		b.WriteString("mkdir -p " + shellQuote(d) + " && mount --bind " + shellQuote(k) + " " + shellQuote(d) + "\n")
	}
	for _, h := range s.hide {
		b.WriteString("mount -t tmpfs tmpfs " + shellQuote(h) + "\n")
	}
	for i, k := range s.keep {
		d := filepath.Join(stash, "keep", itoa(i))
		b.WriteString("mkdir -p " + shellQuote(k) + " && mount --bind " + shellQuote(d) + " " + shellQuote(k) + "\n")
	}
	b.WriteString("exec \"$@\"\n")
	args := append([]string{"-rmn", "sh", "-c", b.String(), "sandbox"}, argv...)
	return exec.CommandContext(ctx, "unshare", args...)
}

func itoa(i int) string {
	const d = "0123456789"
	if i < 10 {
		return d[i : i+1]
	}
	return itoa(i/10) + d[i%10:i%10+1]
}

// resetSandbox makes the next run look for a sandbox again (tests).
func resetSandbox() { sbOnce = sync.Once{}; sb = sandbox{} }
