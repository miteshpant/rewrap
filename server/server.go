// Package server is the Rewrap control plane: inventory, scans, jobs,
// policies and an audit log, with a JSON API and a web UI.
//
// The server never sees keys or file contents. Agents run next to the data,
// keep their own keys, and report only metadata (scan findings and
// migration outcomes).
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// Config configures a server.
type Config struct {
	DBPath string // SQLite database file, or a postgres:// URL
	// AuditKeyFile holds the key that seals the audit log's head, so
	// deleting the newest entries is detected. Default: DBPath + ".audit-key"
	// for SQLite; required for PostgreSQL.
	// (created with mode 0600). Keep it off the database's backups.
	AuditKeyFile string
	AdminToken   string // bootstrap admin token; generated (and printed once) if empty
	// DisableAdminToken removes the bootstrap admin token (for example once
	// SSO administrators exist). No new one is generated.
	DisableAdminToken bool
	// KeepScans is how many scans are kept per source (default 100); older
	// ones are deleted when a new one arrives.
	KeepScans int
	// AnalysisMaxStale is how old a cached heavy view (migration plan,
	// compliance report) may be when it is served while a newer one is
	// computed. Views that compute quickly are never served stale. Default
	// 15 minutes.
	AnalysisMaxStale time.Duration
	// HeavyLimit is how many heavy computations run at once (default 2).
	HeavyLimit int
	// UploadLimit is how many scan uploads are stored at once (default 4);
	// others wait their turn.
	UploadLimit int
	// UploadBytes bounds the total size of the uploads being stored at
	// once (default 256 MiB of request bodies; storing takes several times
	// that in memory). A larger upload is stored alone.
	UploadBytes int64
	// PublicOutbound limits requests to addresses entered in the browser
	// (ticket tracker, alert webhooks) to public internet addresses. Set
	// for each organization a multi-tenant server serves.
	PublicOutbound bool
	Logger         *slog.Logger  // default: discard
	OnlineFor      time.Duration // agents seen within this window are online (default 2m)
}

// Server is the control plane.
type Server struct {
	cfg       Config
	db        *DB
	log       *slog.Logger
	mux       *http.ServeMux
	generated string

	mu       sync.Mutex // serializes audit appends
	auditKey []byte
	readMu   sync.Mutex
	reads    map[string]time.Time
	auditErr atomic.Value // last audit write failure (string), surfaced by /healthz
	auths    []Authenticator
	ext      []string // names of loaded extensions

	analyses   map[string]*analysis // cached results of heavy views, by name
	analysisMu sync.Mutex
	heavy      chan struct{} // limits heavy computations running at once
	uploads    chan struct{} // limits uploads stored at once
	upBytes    byteBudget    // limits the bytes of uploads stored at once
	sweptAt    atomic.Int64  // when job leases were last swept (unix nanoseconds)

	scopes         ScopeResolver
	patterns       []string
	refreshPending atomic.Bool // a refresh of slow views is scheduled
	warmers        []func()    // keep views fresh (OnRefresh)
	closed         atomic.Bool
	authFails      failLimiter // failed authentication per client address
}

// Authenticator turns a request into a principal. It returns (nil, nil) when
// the request carries no credentials it understands. An error wrapping
// ErrForbidden rejects the request with 403.
type Authenticator func(r *http.Request) (*api.Principal, error)

// ErrForbidden is returned by authenticators to reject a request (for
// example a cookie-authenticated write without the CSRF header).
var ErrForbidden = errors.New("forbidden")

// Extension adds routes and authenticators (used by enterprise features).
type Extension interface {
	Name() string
	Register(s *Server) error
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash TEXT NOT NULL, created TEXT NOT NULL,
  last_seen TEXT, version TEXT, hostname TEXT, sources TEXT NOT NULL DEFAULT '[]', can_migrate INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, agent_id TEXT NOT NULL, location TEXT NOT NULL, policy TEXT,
  secrecy_years INTEGER, status TEXT NOT NULL, created_by TEXT, created TEXT NOT NULL, started TEXT, finished TEXT,
  error TEXT, scan_id TEXT, result TEXT);
CREATE INDEX IF NOT EXISTS jobs_agent_status ON jobs(agent_id, status, created);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, job_id TEXT, agent_id TEXT NOT NULL, location TEXT NOT NULL, finished TEXT NOT NULL,
  score INTEGER, objects INTEGER, findings INTEGER, qv INTEGER, critical INTEGER, high INTEGER, result TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS scans_source ON scans(agent_id, location, finished);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, details TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
`

// New opens (or creates) the database and prepares the server.
func New(cfg Config) (*Server, error) {
	if cfg.DBPath == "" {
		return nil, errors.New("server: DBPath is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.OnlineFor == 0 {
		cfg.OnlineFor = 2 * time.Minute
	}
	db, err := openDB(cfg.DBPath)
	if err != nil {
		if db != nil {
			db.Close()
		}
		return nil, fmt.Errorf("server: database: %w", err)
	}
	if db.pg && cfg.AuditKeyFile == "" {
		db.Close()
		return nil, errors.New("server: AuditKeyFile is required with PostgreSQL (the audit key must live outside the database)")
	}
	if err := db.ExecSchema(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("server: schema: %w", err)
	}
	if err := migrateSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("server: schema migration: %w", err)
	}
	if cfg.AnalysisMaxStale == 0 {
		cfg.AnalysisMaxStale = 15 * time.Minute
	}
	if cfg.HeavyLimit <= 0 {
		cfg.HeavyLimit = 2
	}
	if cfg.UploadLimit <= 0 {
		cfg.UploadLimit = 4
	}
	if cfg.UploadBytes <= 0 {
		cfg.UploadBytes = 256 << 20
	}
	s := &Server{cfg: cfg, db: db, log: cfg.Logger, mux: http.NewServeMux(), analyses: map[string]*analysis{}, heavy: make(chan struct{}, cfg.HeavyLimit), uploads: make(chan struct{}, cfg.UploadLimit)}
	s.upBytes.cap = cfg.UploadBytes
	var entries int
	db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&entries)
	if s.auditKey, err = loadAuditKey(cfg, entries); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.ensureAuditHead(entries); err != nil {
		db.Close()
		return nil, fmt.Errorf("server: sealing the audit log: %w", err)
	}
	if err := s.bootstrapAdmin(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.backfillFindings(); err != nil {
		db.Close()
		return nil, fmt.Errorf("server: indexing stored scans: %w", err)
	}
	if v, _ := s.setting("findings_index"); v != "latest" {
		if err := s.pruneFindings(); err != nil {
			db.Close()
			return nil, fmt.Errorf("server: tidying the findings index: %w", err)
		}
		s.setSetting("findings_index", "latest")
	}
	s.auths = []Authenticator{s.tokenAuth}
	s.routes()
	if db.pg {
		go s.searchIndex()
	}
	return s, nil
}

// migrations add columns to databases created by earlier versions.
var migrations = []string{
	`ALTER TABLE scans ADD COLUMN errors INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scans ADD COLUMN assessment TEXT NOT NULL DEFAULT 'complete'`,
	`ALTER TABLE audit ADD COLUMN hv INTEGER NOT NULL DEFAULT 1`, // hash format version
	`ALTER TABLE jobs ADD COLUMN header_only INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE jobs ADD COLUMN lease_until TEXT`,
	`ALTER TABLE jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scans ADD COLUMN summary TEXT`, // the scan's Summary, so overviews need not parse full results
	`ALTER TABLE jobs ADD COLUMN counts TEXT`,   // migration outcome counts, so job lists need not parse reports
	`CREATE INDEX IF NOT EXISTS scans_finished ON scans(finished)`,
	// One row per finding of each stored scan, so the inventory is a query
	// instead of a parse of every latest result.
	`CREATE TABLE IF NOT EXISTS findings (scan_id TEXT NOT NULL, risk INTEGER NOT NULL, qv INTEGER NOT NULL,
  format TEXT NOT NULL, location TEXT NOT NULL, search TEXT NOT NULL, data TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id, risk)`,
	`CREATE INDEX IF NOT EXISTS findings_order ON findings(risk DESC, location)`,     // inventory order: stop after the limit
	`CREATE INDEX IF NOT EXISTS findings_location_ci ON findings((LOWER(location)))`, // imports checked against agent evidence (FND-7, PF-2)
	`ALTER TABLE scans ADD COLUMN indexed INTEGER NOT NULL DEFAULT 0`,
	`CREATE INDEX IF NOT EXISTS jobs_lease ON jobs(status, lease_until)`, // sweeping expired leases
	`ALTER TABLE scans ADD COLUMN host TEXT`,                             // the machine that ran the scan, for access limited to some systems
}

// searchIndex speeds up inventory search on PostgreSQL with a trigram
// index, built without blocking writes. It needs the pg_trgm extension
// (shipped with PostgreSQL, and offered by the major managed services);
// without it, search still works by reading every finding.
func (s *Server) searchIndex() {
	// Under the schema lock, so servers starting together build it once and
	// no migration changes the table meanwhile. The first build on a large
	// inventory takes minutes; a server starting meanwhile waits for it.
	s.db.WithSchemaLock(func(func(string) error) error { s.buildSearchIndex(); return nil })
}

func (s *Server) buildSearchIndex() {
	if _, err := s.db.DB.Exec(`CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		s.log.Info("inventory search without a trigram index: the pg_trgm extension is not available", "err", err)
		return
	}
	// A build that was interrupted leaves an invalid index: drop it.
	var valid sql.NullBool
	s.db.DB.QueryRow(`SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'findings_search_trgm'`).Scan(&valid)
	if valid.Valid && valid.Bool {
		return
	}
	if valid.Valid {
		s.db.DB.Exec(`DROP INDEX CONCURRENTLY IF EXISTS findings_search_trgm`)
	}
	if _, err := s.db.DB.Exec(`CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_search_trgm ON findings USING gin (search gin_trgm_ops)`); err != nil {
		s.log.Info("inventory search index not built", "err", err)
	}
}

func migrateSchema(db *DB) error {
	return db.WithSchemaLock(func(exec func(string) error) error {
		for _, m := range migrations {
			if err := exec(db.ddl(m)); err != nil && !strings.Contains(err.Error(), "duplicate column") {
				return err
			}
		}
		return nil
	})
}

// Close closes the database.
func (s *Server) Close() error {
	s.closed.Store(true)
	return s.db.Close()
}

// DB exposes the database to extensions.
func (s *Server) DB() *DB { return s.db }

// ScanResult loads one stored scan result by id.
func (s *Server) ScanResult(id string) (*scan.Result, error) { return s.loadScan(id) }

// GeneratedAdminToken is set only on the first start without a configured
// admin token: show it once, it is stored hashed.
func (s *Server) GeneratedAdminToken() string { return s.generated }

// Use loads extensions.
func (s *Server) Use(exts ...Extension) error {
	for _, e := range exts {
		if err := e.Register(s); err != nil {
			return fmt.Errorf("extension %s: %w", e.Name(), err)
		}
		s.ext = append(s.ext, e.Name())
	}
	s.scheduleRefresh() // compute the extensions' views before anyone asks
	return nil
}

// AddAuthenticator registers an additional way to authenticate users.
func (s *Server) AddAuthenticator(a Authenticator) { s.auths = append(s.auths, a) }

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return securityHeaders(s.mux) }

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/api/v1/scans/") {
			// Reports are self-contained HTML with inline styles/scripts.
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'")
		}
		h.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- tokens

func newID(prefix string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// NewToken returns a random bearer token with a prefix.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// HashToken returns the stored form of a token.
func HashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func (s *Server) setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Server) setSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// MinAdminToken is the shortest admin token the server accepts without a
// warning.
const MinAdminToken = 32

func (s *Server) bootstrapAdmin() error {
	if s.cfg.DisableAdminToken {
		_, err := s.db.Exec(`DELETE FROM settings WHERE key = 'admin_token_hash'`)
		return err
	}
	if s.cfg.AdminToken != "" {
		if len(s.cfg.AdminToken) < MinAdminToken {
			// Not refused, so existing installations keep starting; but a
			// short token can be guessed (review SRV-10).
			s.log.Warn(fmt.Sprintf("the admin token is shorter than %d characters and could be guessed: set a random one (for example: openssl rand -hex 32)", MinAdminToken))
		}
		return s.setSetting("admin_token_hash", HashToken(s.cfg.AdminToken))
	}
	h, err := s.setting("admin_token_hash")
	if err != nil || h != "" {
		return err
	}
	s.generated = NewToken("rwu_")
	return s.setSetting("admin_token_hash", HashToken(s.generated))
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

func (s *Server) tokenAuth(r *http.Request) (*api.Principal, error) {
	tok := bearer(r)
	if tok == "" {
		return nil, nil
	}
	hash := HashToken(tok)
	if stored, err := s.setting("admin_token_hash"); err != nil {
		return nil, err
	} else if stored != "" && subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) == 1 {
		return &api.Principal{ID: "admin-token", Name: "admin (token)", Role: api.RoleAdmin}, nil
	}
	var id, name string
	err := s.db.QueryRow(`SELECT id, name FROM agents WHERE token_hash = ?`, hash).Scan(&id, &name)
	if err == nil {
		return &api.Principal{ID: id, Name: name, Role: api.RoleAgent}, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return nil, err
}

func (s *Server) authenticate(r *http.Request) (*api.Principal, error) {
	for _, a := range s.auths {
		p, err := a(r)
		if err != nil || p != nil {
			return p, err
		}
	}
	return nil, nil
}

// ---------------------------------------------------------------- routing

type ctxHandler func(w http.ResponseWriter, r *http.Request, p *api.Principal)

// Route registers an authenticated route. minRole is a user role, or
// api.RoleAgent for agent-only routes.
func (s *Server) Route(pattern, minRole string, h ctxHandler) {
	s.route(pattern, minRole, false, h)
}

func (s *Server) route(pattern, minRole string, scoped bool, h ctxHandler) {
	s.patterns = append(s.patterns, pattern)
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ip, tok := clientIP(r), r.Header.Get("Authorization")
		if tok != "" && s.authFails.blocked(ip, time.Now()) {
			w.Header().Set("Retry-After", strconv.Itoa(int(AuthFailWindow.Seconds())))
			writeErr(w, http.StatusTooManyRequests, "too many different tokens refused from this address; try again later")
			return
		}
		p, err := s.authenticate(r)
		if p == nil && tok != "" && err == nil {
			s.authFails.fail(ip, HashToken(tok), time.Now())
		}
		if errors.Is(err, ErrForbidden) {
			writeErr(w, 403, err.Error())
			return
		}
		if err != nil {
			s.log.Error("auth", "err", err)
			writeErr(w, 500, "authentication failed")
			return
		}
		if p == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="rewrap"`)
			writeErr(w, 401, "authentication required")
			return
		}
		if minRole == api.RoleAgent {
			if p.Role != api.RoleAgent {
				writeErr(w, 403, "agent token required")
				return
			}
		} else if api.RoleRank(p.Role) < api.RoleRank(minRole) {
			writeErr(w, 403, "requires role "+minRole)
			return
		}
		if p.Scope != nil {
			if !scoped {
				scopedRefused(w)
				return
			}
			if api.RoleRank(p.Role) > api.RoleRank(api.MaxScopedRole) {
				p.Role = api.MaxScopedRole // defence in depth: never a scoped admin
				if api.RoleRank(p.Role) < api.RoleRank(minRole) {
					writeErr(w, 403, "requires role "+minRole)
					return
				}
			}
		}
		h(w, r, p)
	})
}

// Guessing tokens is limited per client address: once AuthFailLimit
// different tokens were refused from an address within AuthFailWindow,
// every request with a token from it is refused (429) until the window
// ends, valid ones too, so guessing learns nothing meanwhile (review
// SRV-10). Different tokens are counted, not attempts: an agent that was
// deleted but keeps running repeats one token, and must not lock out the
// people and agents sharing its address.
var (
	AuthFailLimit  = 50
	AuthFailWindow = 10 * time.Minute
)

type failLimiter struct {
	mu sync.Mutex
	m  map[string]*failCount
}

type failCount struct {
	tokens map[string]bool
	start  time.Time
}

func (l *failLimiter) blocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.m[ip]
	return c != nil && now.Sub(c.start) < AuthFailWindow && len(c.tokens) >= AuthFailLimit
}

func (l *failLimiter) fail(ip, tokenHash string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*failCount{}
	}
	c := l.m[ip]
	if c == nil || now.Sub(c.start) >= AuthFailWindow {
		if len(l.m) >= 10000 {
			for k, v := range l.m {
				if now.Sub(v.start) >= AuthFailWindow {
					delete(l.m, k)
				}
			}
		}
		c = &failCount{tokens: map[string]bool{}, start: now}
		l.m[ip] = c
	}
	if len(c.tokens) < AuthFailLimit {
		c.tokens[tokenHash] = true
	}
}

// clientIP is the address the request came from (the proxy's, behind one).
func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// Handle registers an unauthenticated route (used by login flows).
func (s *Server) Handle(pattern string, h http.Handler) {
	s.patterns = append(s.patterns, pattern)
	s.mux.Handle(pattern, h)
}

// Patterns lists the routes registered, as "METHOD /path" (the API surface
// the compatibility tests record).
func (s *Server) Patterns() []string { return append([]string(nil), s.patterns...) }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any, limit int64) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, limit)).Decode(v)
}

// WriteJSON and WriteError are exported for extensions.
func WriteJSON(w http.ResponseWriter, code int, v any)       { writeJSON(w, code, v) }
func WriteError(w http.ResponseWriter, code int, msg string) { writeErr(w, code, msg) }

// ---------------------------------------------------------------- audit

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

func auditHash(prev string, seq int64, ts, actor, action, target, details string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%d\n%s\n%s\n%s\n%s\n%s", prev, seq, ts, actor, action, target, details)
	return hex.EncodeToString(h.Sum(nil))
}

// auditHashV2 length-prefixes every field, so text cannot move from one
// field to the next without changing the hash.
func auditHashV2(prev string, seq int64, ts, actor, action, target, details string) string {
	h := sha256.New()
	h.Write([]byte("rewrap-audit-v2"))
	for _, f := range []string{prev, strconv.FormatInt(seq, 10), ts, actor, action, target, details} {
		binary.Write(h, binary.BigEndian, uint32(len(f)))
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ReadAuditKey reads an existing audit key: from path, or <dbPath>.audit-key.
func ReadAuditKey(path, dbPath string) ([]byte, error) {
	if path == "" {
		path = dbPath + ".audit-key"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("audit key: %w", err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) < 16 {
		return nil, fmt.Errorf("audit key %s must hold the key in hex", path)
	}
	return k, nil
}

func loadAuditKey(cfg Config, existing int) ([]byte, error) {
	path := cfg.AuditKeyFile
	if path == "" {
		path = cfg.DBPath + ".audit-key"
	}
	if b, err := os.ReadFile(path); err == nil {
		k, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) < 16 {
			return nil, fmt.Errorf("server: audit key %s must hold the key in hex (create one with: openssl rand -hex 32)", path)
		}
		return k, nil
	}
	if existing > 0 {
		// A new key could not verify the log sealed with the old one.
		return nil, fmt.Errorf("server: audit key %s not found, but the audit log has %d entries: point --audit-key at the key it was sealed with (every server sharing a database needs the same key)", path, existing)
	}
	k := make([]byte, 32)
	rand.Read(k)
	if err := os.WriteFile(path, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("server: audit key %s: %w", path, err)
	}
	return k, nil
}

// ensureAuditHead seals the audit log when it has no sealed head: an empty
// log gets a sealed empty head, and a log written by a version before
// sealing is adopted with an entry saying so (which a forwarded copy of the
// log shows). From then on VerifyAudit treats a missing head as tampering.
//
// An empty log without a head in a database that already holds data is
// what erasing the log and its head looks like (QA SRV-2). Sealing cannot
// tell that from a database that never logged anything, so the log is
// sealed again, loudly: a warning, and a first entry, audit.resealed, that
// VerifyAudit reports.
func (s *Server) ensureAuditHead(entries int) error {
	head, err := s.setting("audit_head")
	if err != nil || head != "" {
		return err
	}
	if entries == 0 {
		var data int
		if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM scans) + (SELECT COUNT(*) FROM agents) + (SELECT COUNT(*) FROM jobs) + (SELECT COUNT(*) FROM settings)`).Scan(&data); err != nil {
			return err
		}
		// Another server sharing the database may have just sealed it, and
		// it writes the head before anything else: check again.
		if head, err := s.setting("audit_head"); err != nil || head != "" {
			return err
		}
		if data == 0 {
			_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES('audit_head', ?) ON CONFLICT(key) DO NOTHING`, s.headSeal(0, zeroHash))
			return err
		}
		s.log.Warn("the audit log and its sealed head are missing, but the database holds data: the log may have been erased. It is sealed again from now on; compare with an external copy (SIEM) of the log")
		return s.appendAudit("rewrap-server", ActionAuditResealed, "", "the audit log and its sealed head were missing while the database held data: earlier entries, if there were any, are not here; compare with an external copy of the log")
	}
	// Only versions before sealing wrote unsealed logs, and they wrote
	// format-1 hashes only. Format 2 came with sealing: a log holding a
	// format-2 entry had a sealed head, and the head is gone because
	// someone deleted it, most likely with the newest entries (review
	// SRV-3). Adopting that log silently would hide the deletion.
	var sealedEra int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE hv >= 2`).Scan(&sealedEra); err != nil {
		return err
	}
	if sealedEra > 0 {
		s.log.Warn("the audit log's sealed head is missing, but the log was written while sealed: its newest entries may have been deleted. It is sealed again from now on; compare with an external copy (SIEM) of the log")
		return s.appendAudit("rewrap-server", ActionAuditResealed, "", fmt.Sprintf("the sealed head of the audit log was missing while the log held %d entries written after sealing began: the newest entries before this one may have been deleted; compare with an external copy of the log", entries))
	}
	return s.appendAudit("rewrap-server", "audit.sealed", "", fmt.Sprintf("sealing started; %d earlier entries adopted", entries))
}

// ActionAuditResealed is the audit action recorded when the log had to be
// sealed again because its head was missing, with all of the log or with
// entries written while it was sealed (see ensureAuditHead).
const ActionAuditResealed = "audit.resealed"

// AuditResealed returns when the audit log was last sealed again after it
// and its head were found missing, or "" if it never was. The entry is part
// of the hash chain, so removing it breaks VerifyAudit.
func (s *Server) AuditResealed() (string, error) {
	var ts string
	err := s.db.QueryRow(`SELECT ts FROM audit WHERE action = ? ORDER BY seq DESC LIMIT 1`, ActionAuditResealed).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ts, err
}

// headSeal authenticates the newest audit entry with the audit key.
func (s *Server) headSeal(seq int64, hash string) string {
	m := hmac.New(sha256.New, s.auditKey)
	fmt.Fprintf(m, "%d:%s", seq, hash)
	return fmt.Sprintf("%d:%s:%s", seq, hash, hex.EncodeToString(m.Sum(nil)))
}

// AuditRead records access to evidence (reports, exports) at most once per
// minute per principal, action and target, so viewers cannot flood the log.
func (s *Server) AuditRead(p *api.Principal, action, target string) {
	key := api.Actor(p) + "\x00" + action + "\x00" + target
	now := time.Now()
	s.readMu.Lock()
	if s.reads == nil {
		s.reads = map[string]time.Time{}
	}
	if last, ok := s.reads[key]; ok && now.Sub(last) < time.Minute {
		s.readMu.Unlock()
		return
	}
	s.reads[key] = now
	if len(s.reads) > 10000 {
		for k, t := range s.reads {
			if now.Sub(t) > time.Minute {
				delete(s.reads, k)
			}
		}
	}
	s.readMu.Unlock()
	s.Audit(api.Actor(p), action, target, "")
}

// Audit appends to the hash-chained audit log and seals the new head. A
// failed write is logged and reported by /healthz.
func (s *Server) Audit(actor, action, target, details string) {
	if err := s.appendAudit(actor, action, target, details); err != nil {
		s.log.Error("audit", "err", err)
		s.auditErr.Store(err.Error())
	}
}

// Limits on audit entry fields, in bytes. Fields come partly from clients
// (an agent's error text, an uploaded source name); an entry stays small
// enough for any log collector to take.
const (
	maxAuditActor   = 512
	maxAuditAction  = 128
	maxAuditTarget  = 2048
	maxAuditDetails = 16 << 10
)

// MaxJobError is the longest job error kept, in bytes.
const MaxJobError = 4 << 10

// Clip shortens s to at most n bytes, on a character boundary, marking the
// cut with "…".
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const mark = "… (shortened)"
	cut := max(n-len(mark), 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + mark
}

func (s *Server) appendAudit(actor, action, target, details string) error {
	actor, action = Clip(actor, maxAuditActor), Clip(action, maxAuditAction)
	target, details = Clip(target, maxAuditTarget), Clip(details, maxAuditDetails)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.db.pg {
		// Servers sharing the database append one at a time.
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7271651)`); err != nil {
			return err
		}
	}
	var prev string
	var last int64
	err = tx.QueryRow(`SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&last, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		prev, err = zeroHash, nil
	}
	if err != nil {
		return err
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	seq := last + 1
	h := auditHashV2(prev, seq, ts, actor, action, target, details)
	if _, err := tx.Exec(`INSERT INTO audit(seq, ts, actor, action, target, details, prev_hash, hash, hv) VALUES(?,?,?,?,?,?,?,?,2)`,
		seq, ts, actor, action, target, details, prev, h); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES('audit_head', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, s.headSeal(seq, h)); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyAudit checks the chain and that it ends at the sealed head, so
// edits, deletions in the middle and deletions of the newest entries are
// detected. Someone holding both the database and the audit key can still
// rewrite history: forward the log to a SIEM to keep an external copy.
//
// A missing head fails: every server seals the log when it starts. A copy
// of the whole database from earlier (a rollback) still verifies; only an
// external copy of the log, such as a SIEM's, shows that.
func (s *Server) VerifyAudit() (ok bool, badSeq int64, err error) {
	return s.verifyAudit(s.db)
}

type querier interface {
	Query(q string, a ...any) (*sql.Rows, error)
	QueryRow(q string, a ...any) *sql.Row
}

func (s *Server) verifyAudit(q querier) (ok bool, badSeq int64, err error) {
	rows, err := q.Query(`SELECT seq, ts, actor, action, COALESCE(target,''), COALESCE(details,''), prev_hash, hash, hv FROM audit ORDER BY seq`)
	if err != nil {
		return false, 0, err
	}
	defer rows.Close()
	prev := zeroHash
	var expect int64 = 1
	for rows.Next() {
		var seq int64
		var hv int
		var ts, actor, action, target, details, p, h string
		if err := rows.Scan(&seq, &ts, &actor, &action, &target, &details, &p, &h, &hv); err != nil {
			return false, 0, err
		}
		want := auditHash(prev, seq, ts, actor, action, target, details)
		if hv >= 2 {
			want = auditHashV2(prev, seq, ts, actor, action, target, details)
		}
		if seq != expect || p != prev || want != h {
			return false, seq, nil
		}
		prev, expect = h, expect+1
	}
	if err := rows.Err(); err != nil {
		return false, 0, err
	}
	var head string
	if err := q.QueryRow(`SELECT value FROM settings WHERE key = 'audit_head'`).Scan(&head); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, 0, err
	}
	if !hmac.Equal([]byte(head), []byte(s.headSeal(expect-1, prev))) {
		return false, expect, nil // head missing or forged, or newest entries deleted
	}
	return true, 0, nil
}

// Policies returns the effective policy set.
func (s *Server) Policies() (*policy.Set, error) {
	v, err := s.setting("policies")
	if err != nil || v == "" {
		return policy.Builtin(), err
	}
	return policy.Parse([]byte(v))
}

// AuditSince returns audit entries with seq > after, oldest first.
func (s *Server) AuditSince(after int64, limit int) ([]api.AuditEntry, error) {
	rows, err := s.db.Query(`SELECT seq, ts, actor, action, COALESCE(target,''), COALESCE(details,''), hash FROM audit WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []api.AuditEntry
	for rows.Next() {
		var e api.AuditEntry
		var ts string
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.Action, &e.Target, &e.Details, &e.Hash); err != nil {
			return nil, err
		}
		e.Time, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Setting and SetSetting expose the key/value store to extensions.
func (s *Server) Setting(key string) (string, error) { return s.setting(key) }
func (s *Server) SetSetting(key, value string) error { return s.setSetting(key, value) }
