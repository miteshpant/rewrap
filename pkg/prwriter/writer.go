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
	"crypto/rand"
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

// raw runs git with the repository's hooks switched off (they are code
// from the repository, which may come from anyone who can open a pull
// request) and without Rewrap's own secrets in its environment: the forge
// token and the model key are not git's to see. Your own git setup
// (credential helpers, SSH agent, signing) is kept.
func (g git) raw(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Dir = g.dir
	cmd.Env = append(gitEnv(os.Environ()), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// gitEnv drops Rewrap's own settings and secrets (REWRAP_…, such as
// REWRAP_GITHUB_TOKEN and REWRAP_MODEL_API_KEY), and git variables that
// would point git at another repository than the one it runs in.
func gitEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch u := strings.ToUpper(k); {
		case strings.HasPrefix(u, "REWRAP_"),
			u == "GIT_DIR", u == "GIT_WORK_TREE", u == "GIT_INDEX_FILE", u == "GIT_OBJECT_DIRECTORY", u == "GIT_COMMON_DIR":
			continue
		}
		out = append(out, kv)
	}
	return out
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

	// The change is always made and committed first, so a branch that
	// already has the predictable name can be compared with it.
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
	tree, err := w.run(ctx, "rev-parse", "HEAD^{tree}")
	if err != nil {
		return fail(err)
	}

	push := true
	for try := 0; ; try++ {
		exists, err := g.run(ctx, "ls-remote", "--heads", o.Remote, "refs/heads/"+op.Branch)
		if err != nil {
			return fail(err)
		}
		if exists == "" {
			break
		}
		// The name is predictable: anyone who can push could have made
		// it first with other content. It is used only if it holds
		// exactly this change, as one commit on the base; otherwise the
		// change goes to a new branch with a random suffix.
		if same, err := sameChange(ctx, w, o.Remote, op.Branch, base, tree); err != nil {
			return fail(err)
		} else if same {
			push = false
			break
		}
		if try == 3 {
			return fail(fmt.Errorf("branches named %s already exist with other content", op.Branch))
		}
		suffix := make([]byte, 4)
		if _, err := rand.Read(suffix); err != nil {
			return fail(err)
		}
		op.Branch = trimSuffixed(op.Branch) + "-" + hex.EncodeToString(suffix)
	}
	if push {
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

// sameChange: the remote branch is one commit on base whose tree is tree.
func sameChange(ctx context.Context, w git, remote, branch, base, tree string) (bool, error) {
	if _, err := w.run(ctx, "fetch", "-q", "--no-tags", remote, "refs/heads/"+branch); err != nil {
		return false, err
	}
	line, err := w.run(ctx, "rev-list", "--parents", "-n", "1", "FETCH_HEAD")
	if err != nil {
		return false, err
	}
	f := strings.Fields(line)
	if len(f) != 2 || f[1] != base {
		return false, nil
	}
	got, err := w.run(ctx, "rev-parse", "FETCH_HEAD^{tree}")
	return err == nil && got == tree, err
}

// trimSuffixed removes a random suffix added by an earlier try.
func trimSuffixed(b string) string {
	const n = len("rewrap/pq-fix-") + 12
	if len(b) > n {
		return b[:n]
	}
	return b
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
		return oneLine("Post-quantum: " + path.Base(rs[0].Path) + " (" + strings.ToLower(rs[0].Format) + ")")
	}
	return fmt.Sprintf("Post-quantum: %d fixes from rewrap fix", len(rs))
}

func commitMessage(rs []migrateagent.Result) string {
	var b strings.Builder
	b.WriteString(title(rs) + "\n\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "- %s: %s (by %s)\n", oneLine(r.Path), oneLine(firstLine(r.Detail)), oneLine(r.By))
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
		var own []string
		for _, o := range owners {
			own = append(own, mdOwner(o))
		}
		fmt.Fprintf(&b, "Owners (CODEOWNERS): %s\n\n", strings.Join(own, ", "))
	}
	model := false
	for _, r := range rs {
		// Text from the repository or a model is escaped: it cannot fake
		// a check, a heading or a link.
		fmt.Fprintf(&b, "### %s\n\n", mdCode(inRepo(r.Path)))
		fmt.Fprintf(&b, "- **Finding** (%s, risk %s): %s\n", mdText(r.Format), mdText(r.Risk), mdText(r.Detail))
		fmt.Fprintf(&b, "- **Fixed by:** %s", mdText(r.By))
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
			fmt.Fprintf(&b, "- **Why:** %s\n", mdText(r.Explanation))
		}
		for _, t := range r.NewTests {
			fmt.Fprintf(&b, "- **New test:** %s\n", mdCode(inRepo(t)))
		}
		b.WriteString("\n| Check | Result | Detail |\n|---|---|---|\n")
		var skipped []string
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", mdText(c.Name), mdText(c.Status), mdText(c.Detail))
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
