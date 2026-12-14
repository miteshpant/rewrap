package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/server/api"
	"github.com/miteshpant/rewrap/server/servertest"
)

// keyFile is where a server keeps its audit key.
func keyFile(db, key string) string {
	if key != "" {
		return key
	}
	return db + ".audit-key"
}

// A backup restored into a new database, SQLite or PostgreSQL, serves the
// same inventory, jobs and agents, and its audit log still verifies.
func TestBackupRestore(t *testing.T) {
	h := newHarness(t)
	var ag api.AgentCreated
	h.json("POST", "/api/v1/agents", admin, map[string]string{"name": "edge-1"}, &ag, 201)
	h.json("POST", "/api/v1/agent/heartbeat", ag.Token, api.Heartbeat{Version: "t", Sources: []string{"/data"}}, nil, 200)
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: ag.ID, Location: "/data"}, nil, 201)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskCritical), nil, 201)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskHigh), nil, 201) // replaces /a
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/b", algo.RiskMedium), nil, 201)
	h.json("PUT", "/api/v1/setup", admin, map[string]any{"org_name": "Example Corp"}, nil, 200)
	src, srcKey := h.s.cfg.DBPath, keyFile(h.s.cfg.DBPath, h.s.cfg.AuditKeyFile)

	key, err := ReadAuditKey(srcKey, src)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	st, err := Backup(context.Background(), src, &buf, "test", key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows["scans"] != 3 || st.Rows["agents"] != 1 || st.Rows["audit"] == 0 || st.Rows["findings"] != 0 {
		t.Fatalf("backup rows: %v", st.Rows)
	}
	want := map[string]string{}
	for _, p := range []string{"/api/v1/inventory", "/api/v1/agents", "/api/v1/jobs", "/api/v1/scans", "/api/v1/audit", "/api/v1/setup"} {
		_, b := h.do("GET", p, admin, nil)
		want[p] = string(b)
	}

	targets := map[string]func() string{
		"sqlite": func() string { return filepath.Join(t.TempDir(), "restored.db") },
		"servertest": func() string { // PostgreSQL when REWRAP_TEST_POSTGRES is set
			db, _ := servertest.DB(t)
			return db
		},
	}
	for name, newDB := range targets {
		t.Run(name, func(t *testing.T) {
			dst, err := New(Config{DBPath: newDB(), AuditKeyFile: srcKey, AdminToken: admin})
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			got, err := dst.Restore(context.Background(), bytes.NewReader(buf.Bytes()), RestoreOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Total() != st.Total() {
				t.Fatalf("restored %v, backed up %v", got.Rows, st.Rows)
			}
			if ok, bad, err := dst.VerifyAudit(); !ok || err != nil {
				t.Fatalf("audit log after restore: ok=%v first bad=%d err=%v", ok, bad, err)
			}
			d := &harness{t, dst, nil}
			srv := httptest.NewServer(dst.Handler())
			defer srv.Close()
			d.srv = srv
			for p, w := range want {
				_, b := d.do("GET", p, admin, nil)
				if p == "/api/v1/audit" {
					b = withoutRestoreEntries(t, b)
				}
				if !jsonEqual(string(b), w) {
					t.Errorf("%s differs after restore:\n got %s\nwant %s", p, b, w)
				}
			}
			var n int
			dst.DB().QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&n)
			if n != 4 { // two findings for each of /a's and /b's newest scan
				t.Errorf("findings index has %d rows, want 4", n)
			}
			// A second restore over data is refused unless forced.
			if _, err := dst.Restore(context.Background(), bytes.NewReader(buf.Bytes()), RestoreOptions{}); err == nil || !strings.Contains(err.Error(), "already holds") {
				t.Fatalf("restore over data: %v", err)
			}
			if _, err := dst.Restore(context.Background(), bytes.NewReader(buf.Bytes()), RestoreOptions{Force: true}); err != nil {
				t.Fatalf("forced restore: %v", err)
			}
		})
	}
}

// A damaged or cut-off backup restores nothing.
func TestRestoreRejectsDamage(t *testing.T) {
	h := newHarness(t)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskCritical), nil, 201)
	var buf bytes.Buffer
	if _, err := Backup(context.Background(), h.s.cfg.DBPath, &buf, "test", h.s.auditKey); err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(&buf)
	plain, _ := io.ReadAll(zr)
	recompress := func(b []byte) []byte {
		var out bytes.Buffer
		zw := gzip.NewWriter(&out)
		zw.Write(b)
		zw.Close()
		return out.Bytes()
	}
	tampered := bytes.Replace(plain, []byte(`/a/a.gpg`), []byte(`/a/x.gpg`), 1)
	lines := bytes.Split(bytes.TrimSpace(plain), []byte("\n"))
	cut := bytes.Join(lines[:len(lines)-2], []byte("\n"))
	// A forger without the audit key recomputes the checksum.
	forgedLines := bytes.Split(bytes.TrimSpace(tampered), []byte("\n"))
	body := append(bytes.Join(forgedLines[:len(forgedLines)-1], []byte("\n")), '\n')
	var end backupEnd
	json.Unmarshal(forgedLines[len(forgedLines)-1], &end)
	sum := sha256.Sum256(body)
	end.SHA256 = hex.EncodeToString(sum[:])
	endLine, _ := json.Marshal(end)
	forged := append(append(body, endLine...), '\n')
	cases := map[string][]byte{"tampered": recompress(tampered), "re-checksummed": recompress(forged), "cut short": recompress(append(cut, '\n')), "not a backup": []byte("hello")}
	for name, b := range cases {
		dst, err := New(Config{DBPath: filepath.Join(t.TempDir(), "r.db"), AuditKeyFile: keyFile(h.s.cfg.DBPath, h.s.cfg.AuditKeyFile), AdminToken: admin})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dst.Restore(context.Background(), bytes.NewReader(b), RestoreOptions{}); err == nil {
			t.Errorf("%s: restored", name)
		}
		var n int
		dst.DB().QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n)
		if n != 0 {
			t.Errorf("%s: %d scans restored from a bad backup", name, n)
		}
		dst.Close()
	}
}

// A backup whose audit log was edited, with the backup then re-signed by
// someone holding the key, still restores nothing: the log must verify.
func TestRestoreRefusesBadAuditLog(t *testing.T) {
	h := newHarness(t)
	h.s.Audit("alice", "x", "t", "original")
	h.s.DB().Exec(`UPDATE audit SET details = 'edited' WHERE details = 'original'`)
	var buf bytes.Buffer
	if _, err := Backup(context.Background(), h.s.cfg.DBPath, &buf, "test", h.s.auditKey); err != nil {
		t.Fatal(err)
	}
	dst, err := New(Config{DBPath: filepath.Join(t.TempDir(), "r.db"), AuditKeyFile: keyFile(h.s.cfg.DBPath, h.s.cfg.AuditKeyFile), AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.Restore(context.Background(), &buf, RestoreOptions{}); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("restore of an edited audit log: %v", err)
	}
	var n int
	dst.DB().QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d audit rows restored", n)
	}
}

// withoutRestoreEntries drops the entry a restore adds to the audit log.
func withoutRestoreEntries(t *testing.T, b []byte) []byte {
	var es []map[string]any
	if err := json.Unmarshal(b, &es); err != nil {
		return b
	}
	out := es[:0]
	for _, e := range es {
		if e["action"] != "backup.restore" {
			out = append(out, e)
		}
	}
	nb, _ := json.Marshal(out)
	return nb
}

func jsonEqual(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return a == b
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return string(xa) == string(ya)
}
