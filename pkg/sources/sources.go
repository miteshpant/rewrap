// SPDX-License-Identifier: FSL-1.1-ALv2

// Package sources reads and writes source lists (spec/SOURCES-v1.md): the
// file that says what should be scanned. rewrap-finder writes one,
// rewrap-scanner reads one, and any other inventory (a CMDB, an
// attack-surface tool, a hand-written file) can produce one too.
//
// A source list never holds a secret. A source that needs one names where
// it is kept (Credential: "env:NAME" or "file:/path"), and the scanner
// reads it at run time on the machine that scans.
package sources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Version is the format version this package reads and writes.
const Version = 1

// Limits that keep a hostile or corrupt list from exhausting memory.
const (
	MaxBytes       = 64 << 20
	MaxSources     = 1_000_000
	maxLocation    = 4096
	maxLabels      = 32
	maxLabelValue  = 256
	maxFieldLength = 256
)

// Source types. A scanner that meets a type it does not know reports the
// source as not scanned; it never guesses.
const (
	TypePath     = "path"     // a local directory or file
	TypeRepo     = "repo"     // a source-code checkout (a path)
	TypeS3       = "s3"       // s3://bucket/prefix
	TypePostgres = "postgres" // postgres://user@host:port/db
	TypeMySQL    = "mysql"    // mysql://user@host:port/db
	TypeTLS      = "tls"      // tls://host:port
	TypeSSH      = "ssh"      // ssh://host:port
	TypeAWS      = "aws"      // aws://account/region
	TypeAzure    = "azure"    // azure://subscription
	TypeGCP      = "gcp"      // gcp://project
	TypeK8s      = "k8s"      // k8s://<kubeconfig context>, which may hold : and /
	TypeLogs     = "logs"     // a file or folder of Zeek or firewall TLS logs
	TypeImage    = "image"    // a container image saved with docker save, or a root filesystem
	TypeWindows  = "windows"  // windows://host
)

// AgentTypes are the types a Rewrap agent scans: it reads files, buckets
// and databases and probes endpoints. Accounts, clusters, logs and images
// are scanned by rewrap-scanner.
var AgentTypes = []string{TypePath, TypeRepo, TypeS3, TypePostgres, TypeMySQL, TypeTLS, TypeSSH}

// Types lists every type, sorted.
var Types = []string{TypeAWS, TypeAzure, TypeGCP, TypeImage, TypeK8s, TypeLogs, TypeMySQL, TypePath, TypePostgres, TypeRepo, TypeS3, TypeSSH, TypeTLS, TypeWindows}

// List is a source list.
type List struct {
	Version   int       `json:"version"`
	Generator string    `json:"generator,omitempty"` // the tool that wrote the list
	Generated time.Time `json:"generated,omitzero"`
	Sources   []Source  `json:"sources"`
}

// Source is one thing to scan.
type Source struct {
	ID         string            `json:"id,omitempty"`
	Type       string            `json:"type"`
	Location   string            `json:"location"`
	System     string            `json:"system,omitempty"`     // the application or system it belongs to
	Owner      string            `json:"owner,omitempty"`      // a person or team
	Labels     map[string]string `json:"labels,omitempty"`     // where it is reachable from: zone, account, cluster
	Credential string            `json:"credential,omitempty"` // a reference, never a secret: env:NAME or file:/path
	FoundBy    string            `json:"found_by,omitempty"`   // how it was discovered (cmdb, dns, ct-log, traffic, …)
}

var (
	idRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
	labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,62}$`)
	envRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Read parses and validates a source list. Every problem is reported, each
// with the source it is in, so a list can be fixed in one pass.
func Read(r io.Reader) (*List, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("source list is over %d MiB", MaxBytes>>20)
	}
	// Member names are matched exactly and once: Go's decoder would take
	// "LOCATION" for "location", or the last of two "location"s, so the
	// list a reviewer reads could differ from the one scanned (review PF-7).
	if err := checkMembers(b); err != nil {
		return nil, fmt.Errorf("source list: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var l List
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("source list: %w", err)
	}
	if dec.More() {
		return nil, errors.New("source list: more than one JSON value")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &l, nil
}

// ReadFile reads a source list from a file.
func ReadFile(path string) (*List, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Write writes a list as indented JSON, sources sorted by type then
// location so that two runs over the same estate give the same file.
func Write(w io.Writer, l *List) error {
	if l.Version == 0 {
		l.Version = Version
	}
	if err := l.Validate(); err != nil {
		return err
	}
	sort.SliceStable(l.Sources, func(i, j int) bool {
		a, b := l.Sources[i], l.Sources[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Location < b.Location
	})
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(l)
}

// Validate checks the whole list and returns every problem found.
func (l *List) Validate() error {
	var errs []error
	if l.Version != Version {
		errs = append(errs, fmt.Errorf("version %d: this reader understands version %d", l.Version, Version))
	}
	if len(l.Sources) > MaxSources {
		errs = append(errs, fmt.Errorf("%d sources: at most %d", len(l.Sources), MaxSources))
	}
	if !plain(l.Generator, maxFieldLength) {
		errs = append(errs, errors.New("generator: at most 256 printable characters"))
	}
	ids := map[string]int{}
	for i, s := range l.Sources {
		where := fmt.Sprintf("sources[%d]", i)
		if s.ID != "" {
			where += " (" + s.ID + ")"
			if j, dup := ids[s.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: id already used by sources[%d]", where, j))
			}
			ids[s.ID] = i
		}
		for _, err := range s.problems() {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if len(errs) >= 100 {
			errs = append(errs, errors.New("stopping after 100 problems"))
			break
		}
	}
	return errors.Join(errs...)
}

// Validate checks one source.
func (s Source) Validate() error { return errors.Join(s.problems()...) }

func (s Source) problems() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if s.ID != "" && !idRe.MatchString(s.ID) {
		add("id %q: letters, digits and ._:/@- only, at most 128", s.ID)
	}
	if !known(s.Type) {
		add("type %q: one of %s", s.Type, strings.Join(Types, ", "))
	}
	switch {
	case s.Location == "":
		add("location is empty")
	case len(s.Location) > maxLocation || !plain(s.Location, maxLocation):
		add("location: at most %d printable characters", maxLocation)
	default:
		if err := checkLocation(s.Type, s.Location); err != nil {
			errs = append(errs, err)
		}
	}
	for name, v := range map[string]string{"system": s.System, "owner": s.Owner, "found_by": s.FoundBy} {
		if !plain(v, maxFieldLength) {
			add("%s: at most %d printable characters", name, maxFieldLength)
		}
	}
	if len(s.Labels) > maxLabels {
		add("%d labels: at most %d", len(s.Labels), maxLabels)
	}
	for k, v := range s.Labels {
		if !labelRe.MatchString(k) {
			add("label %q: lower-case letters, digits and ._/- only, at most 63", k)
		}
		if !plain(v, maxLabelValue) {
			add("label %q: value of at most %d printable characters", k, maxLabelValue)
		}
	}
	if s.Credential != "" {
		if err := checkCredential(s.Credential); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func known(t string) bool {
	for _, k := range Types {
		if t == k {
			return true
		}
	}
	return false
}

// plain reports whether s is at most n bytes of printable text.
func plain(s string, n int) bool {
	if len(s) > n {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

var schemes = map[string][]string{
	TypeS3:       {"s3"},
	TypePostgres: {"postgres", "postgresql"},
	TypeMySQL:    {"mysql"},
	TypeTLS:      {"tls", "https"},
	TypeSSH:      {"ssh"},
	TypeAWS:      {"aws"},
	TypeAzure:    {"azure"},
	TypeGCP:      {"gcp"},
	TypeK8s:      {"k8s"},
	TypeWindows:  {"windows"},
}

// checkLocation checks that a location fits its type and holds no secret.
func checkLocation(typ, loc string) error {
	want, isURL := schemes[typ]
	if !isURL {
		// path, repo, logs and image are local paths.
		if strings.Contains(loc, "://") {
			return fmt.Errorf("location %q: a %s source is a local path, not a URL", Redact(loc), typ)
		}
		return nil
	}
	if typ == TypeK8s {
		// A context name, which may hold colons and slashes (EKS context
		// names are ARNs), so it is not parsed as a URL.
		if name, ok := strings.CutPrefix(loc, "k8s://"); !ok || name == "" {
			return fmt.Errorf("location %q: a k8s source is k8s://<kubeconfig context>", Redact(loc))
		}
		return nil
	}
	if typ == TypeTLS && !strings.Contains(loc, "://") {
		loc = "tls://" + loc // host:port is accepted for TLS, as the scanner accepts it
	}
	u, err := url.Parse(loc)
	if err != nil {
		// url.Parse's error repeats the URL, password included.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("location %q: %v", Redact(loc), err)
	}
	ok := false
	for _, s := range want {
		if u.Scheme == s {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("location %q: a %s source starts with %s://", Redact(loc), typ, want[0])
	}
	if u.Host == "" {
		return fmt.Errorf("location %q: no host", Redact(loc))
	}
	if _, has := u.User.Password(); has {
		return errors.New("location holds a password: remove it and name where it is kept in credential (env:NAME or file:/path)")
	}
	for k := range u.Query() {
		switch strings.ToLower(k) {
		case "password", "pass", "pwd", "sslpassword", "token", "secret", "x-amz-signature", "sig":
			return fmt.Errorf("location holds a secret in %q: name where it is kept in credential instead", k)
		}
	}
	return nil
}

// Redact hides what a location must not show: the password of its user
// information and secret query parameters. Use it in every message that
// repeats a location.
func Redact(loc string) string {
	scheme, rest, ok := strings.Cut(loc, "://")
	if !ok {
		return loc
	}
	// User information ends at the last @ before the path.
	auth, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		auth, path = rest[:i], rest[i:]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		user := auth[:at]
		if name, _, hasPw := strings.Cut(user, ":"); hasPw {
			auth = name + ":REDACTED" + auth[at:]
		}
	}
	if q, frag, hasQ := strings.Cut(path, "?"); hasQ {
		var parts []string
		params, rest, _ := strings.Cut(frag, "#")
		for _, kv := range strings.Split(params, "&") {
			k, _, _ := strings.Cut(kv, "=")
			switch strings.ToLower(k) {
			case "password", "pass", "pwd", "sslpassword", "token", "secret", "x-amz-signature", "sig":
				kv = k + "=REDACTED"
			}
			parts = append(parts, kv)
		}
		path = q + "?" + strings.Join(parts, "&")
		if rest != "" {
			path += "#" + rest
		}
	}
	return scheme + "://" + auth + path
}

// checkCredential accepts references only: env:NAME or file:/absolute/path.
func checkCredential(c string) error {
	kind, ref, ok := strings.Cut(c, ":")
	switch {
	case ok && kind == "env" && envRe.MatchString(ref):
		return nil
	case ok && kind == "file" && strings.HasPrefix(ref, "/") && plain(ref, maxLocation):
		return nil
	}
	return errors.New("credential: must be a reference, env:NAME or file:/absolute/path, never the secret itself")
}

// Resolve reads the secret a credential reference names. It is called only
// on the machine that scans, and its result must never be written out.
func Resolve(ref string) (string, error) {
	if err := checkCredential(ref); err != nil {
		return "", err
	}
	kind, name, _ := strings.Cut(ref, ":")
	if kind == "env" {
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			return "", fmt.Errorf("credential %s: the environment variable is not set", ref)
		}
		return v, nil
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("credential %s: %w", ref, err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// Open returns the location to connect to for a source: for a postgres or
// mysql source with a credential, its location with the password the
// credential names; otherwise the location as written. The secret is
// returned too, so callers can keep it out of every message. Credentials
// on other types are refused: they use their platform's own.
func Open(s Source) (loc, secret string, err error) {
	if s.Credential == "" {
		return s.Location, "", nil
	}
	if s.Type != TypePostgres && s.Type != TypeMySQL {
		return "", "", fmt.Errorf("credential references are used for postgres and mysql sources only; %s sources use the platform's own credentials", s.Type)
	}
	secret, err = Resolve(s.Credential)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(s.Location)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return "", "", errors.New("a credential needs a user name in the location (postgres://user@host/db)")
	}
	u.User = url.UserPassword(u.User.Username(), secret)
	return u.String(), secret, nil
}

var (
	listMembers   = map[string]bool{"version": true, "generator": true, "generated": true, "sources": true}
	sourceMembers = map[string]bool{"id": true, "type": true, "location": true, "system": true, "owner": true, "labels": true, "credential": true, "found_by": true}
)

// checkMembers walks a document's JSON and rejects a member name that is
// not one of the spec's, exactly as written (case included), and any
// object with the same name twice.
func checkMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var walk func(allowed map[string]bool, where string) error
	// value reads one value; members of the list and its sources are
	// checked, other objects (labels) only for repeated names.
	value := func(allowed map[string]bool, where string) error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			return walk(allowed, where)
		case json.Delim('['):
			for dec.More() {
				if err := walkValue(dec, where, &walk); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}
	walk = func(allowed map[string]bool, where string) error {
		seen := map[string]bool{}
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			k := t.(string)
			if seen[k] {
				return fmt.Errorf("%s: member %q appears twice", where, k)
			}
			seen[k] = true
			if allowed != nil && !allowed[k] {
				return fmt.Errorf("%s: unknown member %q (member names are matched exactly)", where, k)
			}
			var next map[string]bool
			nextWhere := where + "." + k
			if allowed != nil && where == "document" && k == "sources" {
				next = sourceMembers
				nextWhere = "source"
			}
			if err := value(next, nextWhere); err != nil {
				return err
			}
		}
		_, err := dec.Token() // }
		return err
	}
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('{') {
		return errors.New("the document is not a JSON object")
	}
	return walk(listMembers, "document")
}

// walkValue reads one array element: a source object (checked against
// the source members) when the array is the list's sources, else any value.
func walkValue(dec *json.Decoder, where string, walk *func(map[string]bool, string) error) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		var allowed map[string]bool
		if where == "source" {
			allowed = sourceMembers
		}
		return (*walk)(allowed, where)
	case json.Delim('['):
		for dec.More() {
			if err := walkValue(dec, where, walk); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}
