// SPDX-License-Identifier: FSL-1.1-ALv2

package prwriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Forge opens pull requests (GitHub) or merge requests (GitLab). It never
// merges, approves or changes branch protection: Rewrap asks for none of
// that and the code has no call that does it.
type Forge interface {
	// Open opens a request from head into base, or returns the one already
	// open for head.
	Open(ctx context.Context, r Request) (url string, existed bool, err error)
	Kind() string
}

// Request is one pull or merge request.
type Request struct {
	Head, Base  string
	Title, Body string
	Draft       bool
	Reviewers   []string // owners from CODEOWNERS, as @name or @org/team
}

// ForgeConfig names a forge. Kind and Repo are worked out from the git
// remote when empty.
type ForgeConfig struct {
	Kind   string // github or gitlab
	API    string // e.g. https://api.github.com, https://gitlab.example.com/api/v4
	Repo   string // owner/name, or group/subgroup/name on GitLab
	Token  string // from the environment only
	Client *http.Client
}

var reRemote = regexp.MustCompile(`^(?:(?:https?|ssh|git)://(?:[^@/]+@)?([^/:]+)(?::\d+)?/|[^@/]+@([^:/]+):)(.+?)(?:\.git)?/?$`)

// FromRemote fills in a configuration from a git remote URL.
func FromRemote(remote string, c ForgeConfig) (ForgeConfig, error) {
	m := reRemote.FindStringSubmatch(strings.TrimSpace(remote))
	host, repo := "", ""
	if m != nil {
		host, repo = m[1]+m[2], m[3]
	}
	if c.Repo == "" {
		c.Repo = repo
	}
	if c.Kind == "" {
		switch {
		case host == "github.com":
			c.Kind = "github"
		case host == "gitlab.com":
			c.Kind = "gitlab"
		default:
			return c, fmt.Errorf("remote %q: not github.com or gitlab.com; set --forge github|gitlab and --forge-api", remote)
		}
	}
	if c.API == "" {
		switch {
		case c.Kind == "github" && host == "github.com":
			c.API = "https://api.github.com"
		case c.Kind == "github" && host != "":
			c.API = "https://" + host + "/api/v3" // GitHub Enterprise Server
		case c.Kind == "gitlab" && host != "":
			c.API = "https://" + host + "/api/v4"
		default:
			return c, fmt.Errorf("set --forge-api for %s", remote)
		}
	}
	if c.Repo == "" || strings.Contains(c.Repo, "..") {
		return c, fmt.Errorf("remote %q: no repository path; set --forge-repo", remote)
	}
	return c, nil
}

// NewForge returns the forge a configuration names.
func NewForge(c ForgeConfig) (Forge, error) {
	u, err := url.Parse(c.API)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLocal(u.Hostname()))) {
		return nil, fmt.Errorf("forge API %q: https only (http only to this machine), so the token never crosses the network in the clear", c.API)
	}
	if c.Token == "" {
		return nil, errors.New("no token: set REWRAP_GITHUB_TOKEN or REWRAP_GITLAB_TOKEN (a token that can push branches and open requests, nothing more)")
	}
	if c.Client == nil {
		c.Client = &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the forge API redirected: not followed, so the token stays with the configured host")
		}}
	}
	switch c.Kind {
	case "github":
		return &github{c}, nil
	case "gitlab":
		return &gitlab{c}, nil
	}
	return nil, fmt.Errorf("forge %q: github or gitlab", c.Kind)
}

func isLocal(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func call(ctx context.Context, c ForgeConfig, method, p string, hdr map[string]string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.API, "/")+p, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		msg := strings.ReplaceAll(string(raw), c.Token, "[token]")
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, p, resp.StatusCode, msg)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

type github struct{ c ForgeConfig }

func (g *github) Kind() string { return "github" }

func (g *github) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + g.c.Token, "X-GitHub-Api-Version": "2022-11-28"}
}

func (g *github) Open(ctx context.Context, r Request) (string, bool, error) {
	owner := strings.SplitN(g.c.Repo, "/", 2)[0]
	var open []struct {
		HTMLURL string `json:"html_url"`
	}
	q := "/repos/" + g.c.Repo + "/pulls?state=open&head=" + url.QueryEscape(owner+":"+r.Head)
	if _, err := call(ctx, g.c, "GET", q, g.hdr(), nil, &open); err != nil {
		return "", false, err
	}
	if len(open) > 0 {
		return open[0].HTMLURL, true, nil
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
		Number  int    `json:"number"`
	}
	if _, err := call(ctx, g.c, "POST", "/repos/"+g.c.Repo+"/pulls", g.hdr(), map[string]any{
		"title": r.Title, "head": r.Head, "base": r.Base, "body": r.Body, "draft": r.Draft, "maintainer_can_modify": true,
	}, &pr); err != nil {
		return "", false, err
	}
	// Ask the owners to review. CODEOWNERS usually does this already; a
	// failure here (a team the token cannot see) does not undo the request.
	var users, teams []string
	for _, o := range r.Reviewers {
		o = strings.TrimPrefix(o, "@")
		if i := strings.Index(o, "/"); i > 0 {
			teams = append(teams, o[i+1:])
		} else if !strings.Contains(o, "@") {
			users = append(users, o)
		}
	}
	if len(users)+len(teams) > 0 {
		call(ctx, g.c, "POST", fmt.Sprintf("/repos/%s/pulls/%d/requested_reviewers", g.c.Repo, pr.Number), g.hdr(),
			map[string]any{"reviewers": nonNil(users), "team_reviewers": nonNil(teams)}, nil)
	}
	return pr.HTMLURL, false, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type gitlab struct{ c ForgeConfig }

func (g *gitlab) Kind() string { return "gitlab" }

func (g *gitlab) Open(ctx context.Context, r Request) (string, bool, error) {
	hdr := map[string]string{"PRIVATE-TOKEN": g.c.Token}
	project := "/projects/" + url.PathEscape(g.c.Repo)
	var open []struct {
		WebURL string `json:"web_url"`
	}
	if _, err := call(ctx, g.c, "GET", project+"/merge_requests?state=opened&source_branch="+url.QueryEscape(r.Head), hdr, nil, &open); err != nil {
		return "", false, err
	}
	if len(open) > 0 {
		return open[0].WebURL, true, nil
	}
	title := r.Title
	if r.Draft {
		title = "Draft: " + title
	}
	var mr struct {
		WebURL string `json:"web_url"`
	}
	if _, err := call(ctx, g.c, "POST", project+"/merge_requests", hdr, map[string]any{
		"source_branch": r.Head, "target_branch": r.Base, "title": title, "description": r.Body, "remove_source_branch": true,
	}, &mr); err != nil {
		return "", false, err
	}
	return mr.WebURL, false, nil
}
