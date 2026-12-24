// SPDX-License-Identifier: FSL-1.1-ALv2

// Package prwriter opens the migration agent's verified changes as pull
// requests (GitHub) or merge requests (GitLab), one per set of owners in
// CODEOWNERS. It works in a temporary git worktree, so the checkout it is
// run in is never touched; it pushes only new rewrap/ branches, never
// forces, and never merges. docs/migration-agent.md.
package prwriter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
)

// Options for opening requests.
type Options struct {
	Root   string // the folder rewrap fix ran on, inside a git checkout
	Remote string // default origin
	Base   string // target branch; default the remote's default branch
	Draft  bool
	Forge  Forge
	// OnePR puts every change in one request; by default there is one per
	// set of CODEOWNERS owners.
	OnePR bool
}

// Opened is one request, or why a group of changes got none.
type Opened struct {
	Branch  string   `json:"branch,omitempty"`
	URL     string   `json:"url,omitempty"`
	Existed bool     `json:"existed,omitempty"` // already open: nothing new pushed
	Owners  []string `json:"owners,omitempty"`
	Files   []string `json:"files"`
	Error   string   `json:"error,omitempty"`
}

type git struct{ dir string }

func (g git) run(ctx context.Context, args ...string) (string, error) {
	b, err := g.raw(ctx, args...)
	return strings.TrimSpace(string(b)), err
}

func (g git) raw(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = g.dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// RemoteURL returns a remote's URL, for FromRemote.
func RemoteURL(ctx context.Context, root, remote string) (string, error) {
	if remote == "" {
		remote = "origin"
	}
	return git{root}.run(ctx, "remote", "get-url", remote)
}

// Write opens requests for the fixed results.
func Write(ctx context.Context, o Options, results []migrateagent.Result) ([]Opened, error) {
	if o.Forge == nil {
		return nil, errors.New("no forge")
	}
	if o.Remote == "" {
		o.Remote = "origin"
	}
	g := git{o.Root}
	top, err := g.run(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("%s is not in a git checkout: %w", o.Root, err)
	}
	absRoot, _ := filepath.Abs(o.Root)
	absRoot, _ = filepath.EvalSymlinks(absRoot)
	top, _ = filepath.EvalSymlinks(top)
	prefix, err := filepath.Rel(top, absRoot)
	if err != nil || strings.HasPrefix(prefix, "..") {
		return nil, fmt.Errorf("%s is outside its checkout %s", o.Root, top)
	}
	prefix = filepath.ToSlash(prefix)
	inRepo := func(p string) string { return path.Clean(path.Join(prefix, p)) }
	g = git{top}

	if o.Base == "" {
		ref, err := g.run(ctx, "symbolic-ref", "--short", "refs/remotes/"+o.Remote+"/HEAD")
		if err != nil {
			return nil, fmt.Errorf("the default branch of %s is not known here: pass --base, or run git remote set-head %s --auto", o.Remote, o.Remote)
		}
		o.Base = strings.TrimPrefix(ref, o.Remote+"/")
	}
	baseRef := "refs/remotes/" + o.Remote + "/" + o.Base
	baseCommit, err := g.run(ctx, "rev-parse", "--verify", baseRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("%s/%s is not here: git fetch %s %s first", o.Remote, o.Base, o.Remote, o.Base)
	}

	owners := LoadOwners(top)
	type group struct {
		owners  []string
		results []migrateagent.Result
	}
	groups := map[string]*group{}
	var out []Opened
	for _, r := range results {
		if r.Status != migrateagent.Fixed {
			continue
		}
		p := inRepo(r.Path)
		// The change must apply to the base branch as it is: a file the
		// checkout changed, or a base that moved, would mix other work in.
		at, err := g.raw(ctx, "cat-file", "blob", baseCommit+":"+p)
		if err != nil || !bytes.Equal(at, r.Before) {
			out = append(out, Opened{Files: []string{p}, Error: fmt.Sprintf("%s differs from %s/%s: run rewrap fix on an up-to-date, clean checkout of %s", p, o.Remote, o.Base, o.Base)})
			continue
		}
		var own []string
		if !o.OnePR {
			own = owners.For(p)
		}
		key := strings.Join(own, " ")
		if groups[key] == nil {
			groups[key] = &group{owners: own}
		}
		groups[key].results = append(groups[key].results, r)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		gr := groups[k]
		op := open(ctx, g, o, baseCommit, inRepo, gr.owners, gr.results)
		out = append(out, op)
	}
	return out, nil
}

func open(ctx context.Context, g git, o Options, base string, inRepo func(string) string, owners []string, rs []migrateagent.Result) Opened {
	op := Opened{Owners: owners}
	h := sha256.New()
	h.Write([]byte(base))
	for _, r := range rs {
		op.Files = append(op.Files, inRepo(r.Path))
		h.Write([]byte(r.Diff))
		for _, p := range r.NewTests {
			op.Files = append(op.Files, inRepo(p))
		}
	}
	op.Branch = "rewrap/pq-fix-" + hex.EncodeToString(h.Sum(nil))[:12]
	if op.Branch == o.Base {
		op.Error = "refusing to push to the base branch"
		return op
	}
	fail := func(err error) Opened { op.Error = err.Error(); return op }

	exists, err := g.run(ctx, "ls-remote", "--heads", o.Remote, "refs/heads/"+op.Branch)
	if err != nil {
		return fail(err)
	}
	if exists == "" {
		tmp, err := os.MkdirTemp("", "rewrap-pr-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(tmp)
		wt := filepath.Join(tmp, "wt")
		if _, err := g.run(ctx, "worktree", "add", "--detach", wt, base); err != nil {
			return fail(err)
		}
		defer g.run(context.Background(), "worktree", "remove", "--force", wt)
		w := git{wt}
		var paths []string
		for _, r := range rs {
			p := inRepo(r.Path)
			if err := writeFile(wt, p, r.After, false); err != nil {
				return fail(err)
			}
			paths = append(paths, p)
			for np, b := range r.NewFiles {
				if err := writeFile(wt, inRepo(np), b, true); err != nil {
					return fail(err)
				}
				paths = append(paths, inRepo(np))
			}
		}
		if _, err := w.run(ctx, append([]string{"add", "--"}, paths...)...); err != nil {
			return fail(err)
		}
		args := []string{}
		if name, _ := w.run(ctx, "config", "user.email"); name == "" {
			args = append(args, "-c", "user.name=Rewrap", "-c", "user.email=rewrap@localhost.invalid")
		}
		args = append(args, "commit", "-q", "-m", commitMessage(rs))
		if _, err := w.run(ctx, args...); err != nil {
			return fail(err)
		}
		// A new branch only: no force, and the refspec names it in full.
		if _, err := w.run(ctx, "push", "-q", o.Remote, "HEAD:refs/heads/"+op.Branch); err != nil {
			return fail(err)
		}
	}
	url, existed, err := o.Forge.Open(ctx, Request{Head: op.Branch, Base: o.Base, Title: title(rs), Body: Body(rs, inRepo, owners), Draft: o.Draft, Reviewers: owners})
	if err != nil {
		return fail(fmt.Errorf("branch %s pushed, but the request was not opened: %w", op.Branch, err))
	}
	op.URL, op.Existed = url, existed
	return op
}

func writeFile(wt, rel string, b []byte, mustBeNew bool) error {
	p := filepath.Join(wt, filepath.FromSlash(rel))
	if !strings.HasPrefix(p, filepath.Clean(wt)+string(filepath.Separator)) {
		return fmt.Errorf("%s: outside the repository", rel)
	}
	fi, err := os.Lstat(p)
	switch {
	case err == nil && mustBeNew:
		return fmt.Errorf("%s already exists on the base branch", rel)
	case err == nil && !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", rel)
	case err != nil && !mustBeNew:
		return err
	}
	mode := os.FileMode(0o644)
	if err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, mode)
}

func title(rs []migrateagent.Result) string {
	if len(rs) == 1 {
		return "Post-quantum: " + path.Base(rs[0].Path) + " (" + strings.ToLower(rs[0].Format) + ")"
	}
	return fmt.Sprintf("Post-quantum: %d fixes from rewrap fix", len(rs))
}

func commitMessage(rs []migrateagent.Result) string {
	var b strings.Builder
	b.WriteString(title(rs) + "\n\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "- %s: %s (by %s)\n", r.Path, firstLine(r.Detail), r.By)
	}
	b.WriteString("\nMade and checked by rewrap fix; review before merging.\n")
	return b.String()
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, ';'); i > 0 {
		return s[:i]
	}
	return s
}

// Body is the request's description: what was fixed, by what, why, and
// every gate check, skipped ones called out.
func Body(rs []migrateagent.Result, inRepo func(string) string, owners []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rewrap found quantum-vulnerable cryptography and `rewrap fix` made the change%s below. ", plural(len(rs)))
	b.WriteString("Each one passed Rewrap's checks before this request was opened. **Rewrap never merges: review and merge it yourself.**\n\n")
	if len(owners) > 0 {
		fmt.Fprintf(&b, "Owners (CODEOWNERS): %s\n\n", strings.Join(owners, ", "))
	}
	model := false
	for _, r := range rs {
		fmt.Fprintf(&b, "### `%s`\n\n", inRepo(r.Path))
		fmt.Fprintf(&b, "- **Finding** (%s, risk %s): %s\n", r.Format, r.Risk, r.Detail)
		fmt.Fprintf(&b, "- **Fixed by:** %s", r.By)
		if strings.HasPrefix(r.By, "model:") {
			model = true
			fmt.Fprintf(&b, " (%d attempt%s", r.Attempts, plural(r.Attempts))
			if r.Redacted > 0 {
				fmt.Fprintf(&b, "; %d secret value%s withheld from the model", r.Redacted, plural(r.Redacted))
			}
			b.WriteString(")")
		}
		b.WriteString("\n")
		if r.Explanation != "" {
			fmt.Fprintf(&b, "- **Why:** %s\n", strings.ReplaceAll(r.Explanation, "\n", " "))
		}
		for _, t := range r.NewTests {
			fmt.Fprintf(&b, "- **New test:** `%s`\n", inRepo(t))
		}
		b.WriteString("\n| Check | Result | Detail |\n|---|---|---|\n")
		var skipped []string
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Name, c.Status, strings.ReplaceAll(c.Detail, "|", "\\|"))
			if c.Status == migrateagent.Skipped {
				skipped = append(skipped, c.Name)
			}
		}
		if len(skipped) > 0 {
			fmt.Fprintf(&b, "\n> Not checked where this ran: %s. Check %s before merging.\n", strings.Join(skipped, ", "), map[bool]string{true: "it", false: "them"}[len(skipped) == 1])
		}
		b.WriteString("\n")
	}
	if model {
		b.WriteString("**Code changed by a model.** A changed key or ciphertext format cannot read what the old code wrote: plan how existing data and peers move before you deploy. The checks prove the finding is gone and the tests pass, not that the tests cover every use.\n\n")
	}
	b.WriteString("---\nOpened by `rewrap fix --pr`. Rewrap pushed only this branch and will not merge it.\n")
	return b.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
