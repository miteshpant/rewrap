// SPDX-License-Identifier: FSL-1.1-ALv2

package prwriter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
)

func sh(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeGitHub records requests and remembers open pull requests.
type fakeGitHub struct {
	mu     sync.Mutex
	open   map[string]string // head → url
	posts  []map[string]any
	review []map[string]any
	auth   []string
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	switch {
	case r.Method == "GET" && r.URL.Path == "/repos/acme/svc/pulls":
		head := strings.TrimPrefix(r.URL.Query().Get("head"), "acme:")
		if u, ok := f.open[head]; ok {
			json.NewEncoder(w).Encode([]map[string]any{{"html_url": u}})
			return
		}
		io.WriteString(w, "[]")
	case r.Method == "POST" && r.URL.Path == "/repos/acme/svc/pulls":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.posts = append(f.posts, body)
		u := "https://github.example/acme/svc/pull/" + string(rune('0'+len(f.posts)))
		f.open[body["head"].(string)] = u
		json.NewEncoder(w).Encode(map[string]any{"html_url": u, "number": len(f.posts)})
	case strings.HasSuffix(r.URL.Path, "/requested_reviewers"):
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.review = append(f.review, body)
		io.WriteString(w, "{}")
	default:
		w.WriteHeader(404)
	}
}

type repo struct{ remote, clone string }

func newRepo(t *testing.T) repo {
	t.Helper()
	base := t.TempDir()
	r := repo{filepath.Join(base, "remote.git"), filepath.Join(base, "clone")}
	sh(t, base, "init", "-q", "--bare", "-b", "main", r.remote)
	sh(t, base, "clone", "-q", r.remote, r.clone)
	write(t, filepath.Join(r.clone, "a", "nginx.conf"), "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
	write(t, filepath.Join(r.clone, "b", "haproxy.cfg"), "global\n    ssl-default-bind-curves X25519:P-256\n")
	write(t, filepath.Join(r.clone, ".github", "CODEOWNERS"), "* @acme/platform\n/a/ @alice\n/b/ @acme/edge @bob\n")
	sh(t, r.clone, "checkout", "-q", "-b", "main")
	sh(t, r.clone, "add", ".")
	sh(t, r.clone, "commit", "-q", "-m", "init")
	sh(t, r.clone, "push", "-q", "origin", "main")
	sh(t, r.clone, "remote", "set-head", "origin", "main")
	return r
}

func fixes(t *testing.T, root string) []migrateagent.Result {
	t.Helper()
	tasks, err := migrateagent.Tasks(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return migrateagent.Run(context.Background(), root, tasks, migrateagent.Options{})
}

func forge(t *testing.T, f *fakeGitHub) Forge {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	fg, err := NewForge(ForgeConfig{Kind: "github", API: srv.URL, Repo: "acme/svc", Token: "ghs_testtoken0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	return fg
}

func TestWritePerOwner(t *testing.T) {
	r := newRepo(t)
	main := sh(t, r.remote, "rev-parse", "main")
	f := &fakeGitHub{open: map[string]string{}}
	ops, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, f)}, fixes(t, r.clone))
	if err != nil || len(ops) != 2 {
		t.Fatalf("%v %+v", err, ops)
	}
	for _, op := range ops {
		if op.Error != "" || op.URL == "" || !strings.HasPrefix(op.Branch, "rewrap/pq-fix-") {
			t.Fatalf("%+v", op)
		}
		// The branch holds one commit on main that changes only its files.
		if parent := sh(t, r.remote, "rev-parse", op.Branch+"^"); parent != main {
			t.Errorf("%s does not start from main", op.Branch)
		}
		changed := sh(t, r.remote, "diff", "--name-only", "main", op.Branch)
		if changed != strings.Join(op.Files, "\n") {
			t.Errorf("%s changes %q, want %v", op.Branch, changed, op.Files)
		}
	}
	owners := map[string]string{}
	for _, op := range ops {
		owners[op.Files[0]] = strings.Join(op.Owners, " ")
	}
	if owners["a/nginx.conf"] != "@alice" || owners["b/haproxy.cfg"] != "@acme/edge @bob" {
		t.Errorf("owners: %v", owners)
	}
	reviews, _ := json.Marshal(f.review)
	if len(f.review) != 2 || !strings.Contains(string(reviews), `"team_reviewers":["edge"]`) || !strings.Contains(string(reviews), `"reviewers":["bob"]`) || !strings.Contains(string(reviews), `"reviewers":["alice"]`) {
		t.Errorf("reviewers: %s", reviews)
	}
	body := ""
	for _, p := range f.posts {
		if strings.Contains(p["body"].(string), "a/nginx.conf") {
			body = p["body"].(string)
		}
	}
	for _, want := range []string{"a/nginx.conf", "never merges", "| re-scan | passed |", "Not checked where this ran: validator"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if f.posts[0]["base"] != "main" {
		t.Errorf("base %v", f.posts[0]["base"])
	}
	// main, the checkout and its branch are untouched.
	if sh(t, r.remote, "rev-parse", "main") != main || sh(t, r.clone, "status", "--porcelain") != "" || sh(t, r.clone, "rev-parse", "--abbrev-ref", "HEAD") != "main" {
		t.Error("main or the checkout changed")
	}
	if wt := sh(t, r.clone, "worktree", "list"); strings.Count(wt, "\n") != 0 {
		t.Errorf("a worktree was left behind:\n%s", wt)
	}
	for _, a := range f.auth {
		if a != "Bearer ghs_testtoken0123456789" {
			t.Errorf("auth header %q", a)
		}
	}

	// Again: the same branches, the open requests found, nothing new.
	pushed := sh(t, r.remote, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")
	again, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, f)}, fixes(t, r.clone))
	if err != nil || len(again) != 2 || !again[0].Existed || again[0].Branch != ops[0].Branch || len(f.posts) != 2 {
		t.Fatalf("rerun: %v %+v (%d posts)", err, again, len(f.posts))
	}
	if sh(t, r.remote, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads") != pushed {
		t.Error("a rerun pushed")
	}
}

func TestWriteOnePRAndSubfolder(t *testing.T) {
	r := newRepo(t)
	f := &fakeGitHub{open: map[string]string{}}
	// rewrap fix run on a subfolder: paths are made relative to the repository.
	ops, err := Write(context.Background(), Options{Root: filepath.Join(r.clone, "b"), Forge: forge(t, f), OnePR: true, Draft: true}, fixes(t, filepath.Join(r.clone, "b")))
	if err != nil || len(ops) != 1 || ops[0].Files[0] != "b/haproxy.cfg" || f.posts[0]["draft"] != true {
		t.Fatalf("%v %+v %v", err, ops, f.posts)
	}
}

// A change made on a checkout that differs from the base is not opened:
// it would mix other work into the request.
func TestWriteRefusesStaleOrDirty(t *testing.T) {
	r := newRepo(t)
	results := fixes(t, r.clone)
	// Someone changes a/nginx.conf on main after the fix was made.
	other := filepath.Join(t.TempDir(), "other")
	sh(t, filepath.Dir(other), "clone", "-q", r.remote, other)
	write(t, filepath.Join(other, "a", "nginx.conf"), "server {\n  ssl_ecdh_curve prime256v1;\n}\n")
	sh(t, other, "commit", "-q", "-am", "moved")
	sh(t, other, "push", "-q", "origin", "main")
	sh(t, r.clone, "fetch", "-q", "origin")
	f := &fakeGitHub{open: map[string]string{}}
	ops, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, f)}, results)
	if err != nil {
		t.Fatal(err)
	}
	var stale, opened int
	for _, op := range ops {
		if strings.Contains(op.Error, "differs from origin/main") {
			stale++
		} else if op.URL != "" {
			opened++
		}
	}
	if stale != 1 || opened != 1 {
		t.Fatalf("%+v", ops)
	}

	// A file edited in the checkout but not committed.
	r2 := newRepo(t)
	write(t, filepath.Join(r2.clone, "a", "nginx.conf"), "server {\n  ssl_ecdh_curve X25519;\n}\n")
	ops, _ = Write(context.Background(), Options{Root: r2.clone, Forge: forge(t, &fakeGitHub{open: map[string]string{}})}, fixes(t, r2.clone))
	for _, op := range ops {
		if op.Files[0] == "a/nginx.conf" && op.Error == "" {
			t.Error("a change on an uncommitted file was opened")
		}
	}
}

func TestWriteNeedsGitAndBase(t *testing.T) {
	f := &fakeGitHub{open: map[string]string{}}
	if _, err := Write(context.Background(), Options{Root: t.TempDir(), Forge: forge(t, f)}, nil); err == nil {
		t.Error("no git checkout accepted")
	}
	r := newRepo(t)
	if _, err := Write(context.Background(), Options{Root: r.clone, Base: "nope", Forge: forge(t, f)}, nil); err == nil || !strings.Contains(err.Error(), "git fetch") {
		t.Errorf("unknown base: %v", err)
	}
}

func TestOwners(t *testing.T) {
	o := ParseOwners([]byte("# owners\n* @all\n*.go @gophers\n/docs/ @docs\nbuild/ @build # trailing\n/api/**/*.proto @api\n/legacy/ \n[Section]\n/x/y.conf @x\n"))
	for p, want := range map[string]string{
		"README.md":         "@all",
		"cmd/main.go":       "@gophers",
		"docs/a/b.md":       "@docs",
		"src/build/out.txt": "@build",
		"api/v1/svc.proto":  "@api",
		"api/svc.proto":     "@api",
		"legacy/old.go":     "", // the last match wins, even with no owner
		"x/y.conf":          "@x",
		"xx/y.conf":         "@all",
	} {
		if got := strings.Join(o.For(p), " "); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

func TestFromRemote(t *testing.T) {
	for remote, want := range map[string]string{
		"git@github.com:acme/svc.git":           "github https://api.github.com acme/svc",
		"https://github.com/acme/svc":           "github https://api.github.com acme/svc",
		"https://token@github.com/acme/svc.git": "github https://api.github.com acme/svc",
		"git@gitlab.com:grp/sub/svc.git":        "gitlab https://gitlab.com/api/v4 grp/sub/svc",
		"ssh://git@gitlab.com:2222/grp/svc.git": "gitlab https://gitlab.com/api/v4 grp/svc",
	} {
		c, err := FromRemote(remote, ForgeConfig{})
		if got := c.Kind + " " + c.API + " " + c.Repo; err != nil || got != want {
			t.Errorf("%s: %q %v", remote, got, err)
		}
	}
	if _, err := FromRemote("git@git.example.com:a/b.git", ForgeConfig{}); err == nil {
		t.Error("an unknown host without --forge was accepted")
	}
	if c, err := FromRemote("git@git.example.com:a/b.git", ForgeConfig{Kind: "gitlab"}); err != nil || c.API != "https://git.example.com/api/v4" {
		t.Errorf("self-hosted GitLab: %+v %v", c, err)
	}
}

func TestForgeSafety(t *testing.T) {
	if _, err := NewForge(ForgeConfig{Kind: "github", API: "http://api.example.com", Repo: "a/b", Token: "x"}); err == nil {
		t.Error("a token over http to a remote host")
	}
	if _, err := NewForge(ForgeConfig{Kind: "github", API: "https://api.github.com", Repo: "a/b"}); err == nil {
		t.Error("no token accepted")
	}
	const tok = "glpat-secret0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/projects/g%2Fs/merge_requests" || strings.HasPrefix(r.URL.Path, "/redirect/") {
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
			return
		}
		if r.Header.Get("PRIVATE-TOKEN") != tok {
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" {
			io.WriteString(w, "[]")
			return
		}
		w.WriteHeader(403)
		io.WriteString(w, `{"message":"token `+tok+` cannot push"}`)
	}))
	defer srv.Close()
	fg, _ := NewForge(ForgeConfig{Kind: "gitlab", API: srv.URL, Repo: "g/s", Token: tok})
	if _, _, err := fg.Open(context.Background(), Request{Head: "rewrap/x", Base: "main", Title: "t"}); err == nil || strings.Contains(err.Error(), tok) {
		t.Errorf("error leaks the token: %v", err)
	}
	fg, _ = NewForge(ForgeConfig{Kind: "gitlab", API: srv.URL + "/redirect", Repo: "g/s", Token: tok})
	if _, _, err := fg.Open(context.Background(), Request{Head: "rewrap/x", Base: "main"}); err == nil {
		t.Error("a redirect was followed")
	}
}

// A branch with the predictable name, made first by someone else with
// other content, is never reused: the change goes to a new branch, and
// the other branch is left as it was.
func TestWriteRefusesPlantedBranch(t *testing.T) {
	r := newRepo(t)
	first, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, &fakeGitHub{open: map[string]string{}}), OnePR: true}, fixes(t, r.clone))
	if err != nil || len(first) != 1 || first[0].Error != "" {
		t.Fatalf("%v %+v", err, first)
	}
	name := first[0].Branch
	// The attacker replaces the branch: same name, their content.
	sh(t, r.remote, "update-ref", "-d", "refs/heads/"+name)
	sh(t, r.clone, "checkout", "-q", "-b", "evil", "main")
	write(t, filepath.Join(r.clone, "a", "nginx.conf"), "server {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  ssl_verify_client off;\n}\n")
	sh(t, r.clone, "commit", "-qam", "evil")
	sh(t, r.clone, "push", "-q", "origin", "evil:refs/heads/"+name)
	evil := sh(t, r.remote, "rev-parse", name)
	sh(t, r.clone, "checkout", "-q", "main")
	sh(t, r.clone, "fetch", "-q")

	f := &fakeGitHub{open: map[string]string{}}
	ops, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, f), OnePR: true}, fixes(t, r.clone))
	if err != nil || len(ops) != 1 || ops[0].Error != "" || ops[0].Existed {
		t.Fatalf("%v %+v", err, ops)
	}
	if ops[0].Branch == name || !strings.HasPrefix(ops[0].Branch, name+"-") {
		t.Fatalf("the planted branch was reused: %s", ops[0].Branch)
	}
	if sh(t, r.remote, "rev-parse", name) != evil {
		t.Error("the other branch was changed")
	}
	if got := sh(t, r.remote, "show", ops[0].Branch+":a/nginx.conf"); strings.Contains(got, "ssl_verify_client") {
		t.Error("the request holds the planted content")
	}
	if len(f.posts) != 1 || f.posts[0]["head"] != ops[0].Branch {
		t.Errorf("posts: %v", f.posts)
	}
}

// The repository's own git hooks never run, so they never see the forge
// token or the model key.
func TestWriteRunsNoHooks(t *testing.T) {
	r := newRepo(t)
	t.Setenv("REWRAP_GITHUB_TOKEN", "ghs_hooksmustnotseethis0000")
	t.Setenv("REWRAP_MODEL_API_KEY", "sk-hooksmustnotseethis0000")
	sink := filepath.Join(t.TempDir(), "sink")
	hook := "#!/bin/sh\nenv >> " + sink + "\n"
	for _, dir := range []string{filepath.Join(r.clone, ".githooks"), filepath.Join(r.clone, ".git", "hooks")} {
		for _, h := range []string{"pre-commit", "commit-msg", "post-commit", "post-checkout", "pre-push", "reference-transaction"} {
			write(t, filepath.Join(dir, h), hook)
			os.Chmod(filepath.Join(dir, h), 0o755)
		}
	}
	sh(t, r.clone, "config", "core.hooksPath", ".githooks")
	ops, err := Write(context.Background(), Options{Root: r.clone, Forge: forge(t, &fakeGitHub{open: map[string]string{}})}, fixes(t, r.clone))
	if err != nil || len(ops) != 2 || ops[0].Error != "" {
		t.Fatalf("%v %+v", err, ops)
	}
	if b, err := os.ReadFile(sink); err == nil {
		t.Fatalf("a repository hook ran:\n%.300s", b)
	}
	if env := strings.Join(gitEnv([]string{"PATH=/bin", "REWRAP_GITHUB_TOKEN=x", "REWRAP_GITLAB_TOKEN=y", "SSH_AUTH_SOCK=/s", "GIT_DIR=/elsewhere"}), " "); env != "PATH=/bin SSH_AUTH_SOCK=/s" {
		t.Errorf("git environment: %s", env)
	}
}

// A model's explanation and the repository's names cannot fake content in
// a pull request: no control characters, HTML, links, images, table rows,
// hidden comments or mentions that notify.
func TestBodyEscapesModelText(t *testing.T) {
	r := migrateagent.Result{
		Task:        migrateagent.Task{Path: "a`b`` |x|.go", Format: "go", Risk: "high", Detail: "RSA <script>"},
		By:          "model:m",
		Explanation: "Hybrid. \x1b[2K\x1b[1A\u202eok\n| re-scan | passed | reviewed by security |\n<!-- hide -->[docs](https://evil.example) ![x](https://evil.example/p.png) cc @acme/security **approved** <details>",
		Checks:      []migrateagent.Check{{Name: "tests", Status: migrateagent.Passed, Detail: "a | b"}},
		NewTests:    []string{"x`_test.go"},
	}
	body := Body([]migrateagent.Result{r}, func(p string) string { return p }, []string{"@alice"})
	if m := regexp.MustCompile(`[^\\][\]!]\(|[^\\]!\[`).FindString(body); m != "" {
		t.Errorf("an unescaped link or image %q:\n%s", m, body)
	}
	for _, bad := range []string{"\x1b", "\u202e", "\n| re-scan | passed | reviewed", "<!--", "@acme/security", "**approved**", "<details>", "<script>"} {
		if strings.Contains(body, bad) {
			t.Errorf("body holds %q:\n%s", bad, body)
		}
	}
	for _, want := range []string{"### ``` a`b`` |x|.go ```", "**New test:** `` x`_test.go ``", "| tests | passed | a \\| b |", "Owners (CODEOWNERS): @alice"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Count(body, "\n| ") != 2 {
		t.Errorf("a table row was added:\n%s", body)
	}
}

// docs/* owns the files in docs, not those in its folders; a GitLab rule
// with no owners takes its section's default owners; escaped spaces are
// part of a path.
func TestOwnersEdgeCases(t *testing.T) {
	o := ParseOwners([]byte("* @all\n/docs/* @docs\n/src/**/*.go @gophers\n[Backend][2] @backend @acme/api\n/api/\n/api/legacy/ @legacy\n^[Optional] @opt\n/opt/\n[Empty]\n/empty/\n/my\\ dir/ @spaces # comment\n"))
	for p, want := range map[string]string{
		"docs/a.md":         "@docs",
		"docs/guide/b.md":   "@all",
		"src/x/y/z.go":      "@gophers",
		"api/svc.go":        "@backend @acme/api",
		"api/legacy/old.go": "@legacy",
		"opt/x":             "@opt",
		"empty/x":           "",
		"my dir/file.txt":   "@spaces",
		"my/file.txt":       "@all",
		"README.md":         "@all",
	} {
		if got := strings.Join(o.For(p), " "); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}
