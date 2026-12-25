package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/store"
)

func runTree(t *testing.T, files map[string][]byte) *Result {
	t.Helper()
	st, _ := store.Open(context.Background(), writeTree(t, files))
	res, err := Run(context.Background(), st, RunOptions{Options: Options{SecrecyYears: 10}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func zipBytes(t *testing.T, method uint16, members ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i := 0; i+1 < len(members); i += 2 {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: members[i].(string), Method: method})
		if err != nil {
			t.Fatal(err)
		}
		switch v := members[i+1].(type) {
		case []byte:
			w.Write(v)
		case io.Reader:
			io.Copy(w, v)
		}
	}
	zw.Close()
	return b.Bytes()
}

func gzBytes(r io.Reader) []byte {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	io.Copy(zw, r)
	zw.Close()
	return b.Bytes()
}

// zeros is n zero bytes without holding them in memory.
func zeros(n int64) io.Reader { return io.LimitReader(zeroReader{}, n) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// SCF-3: an archive past the nesting limit, or past the size a scan reads,
// is reported (the assessment is partial and the item is listed), never
// passed over for a clean, complete result.
func TestArchiveLimitsAreReported(t *testing.T) {
	key := rsaPEM(t)
	nested := zipBytes(t, zip.Deflate, "k.pem", key)
	for i := 0; i < 4; i++ {
		nested = zipBytes(t, zip.Deflate, "l.zip", nested)
	}
	res := runTree(t, map[string][]byte{"deep.zip": nested})
	if res.Assessment != AssessmentPartial || res.Summary.Incomplete != 1 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0], "deep.zip!l.zip!l.zip!l.zip: archive not opened: more than 3 archive levels deep") {
		t.Fatalf("nested past the limit: assessment %s, skipped %q", res.Assessment, res.Skipped)
	}

	// A member larger than an archive member's limit is still searched:
	// its content, window by window (it used to be skipped silently).
	big := io.MultiReader(zeros(maxArchiveMember+(1<<20)), bytes.NewReader(key))
	res = runTree(t, map[string][]byte{"big.zip": zipBytes(t, zip.Deflate, "huge.log", big)})
	if len(res.Findings) != 1 || !strings.HasSuffix(res.Findings[0].Location, "big.zip!huge.log") || res.Assessment != AssessmentComplete {
		t.Fatalf("key after 65 MiB in a ZIP member: %+v %s %q", res.Findings, res.Assessment, res.Skipped)
	}

	// A gzip that unpacks past MaxDeepSize: partial, and said so.
	res = runTree(t, map[string][]byte{"big.log.gz": gzBytes(zeros(MaxDeepSize + 1))})
	if res.Assessment != AssessmentPartial || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "big.log.gz!big.log: only the first 256 MiB read") {
		t.Fatalf("gzip past 256 MiB: %s %q", res.Assessment, res.Skipped)
	}
}

// SCF-6: compression bombs take bounded memory. Eight gzip files that each
// unpack to more than 256 MiB once took 256 MiB or more each, all at once.
func TestGzipBombMemoryBounded(t *testing.T) {
	bomb := gzBytes(zeros(300 << 20))
	files := map[string][]byte{}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		files[n+".gz"] = bomb
	}
	root := writeTree(t, files)
	runtime.GC()
	var peak atomic.Uint64
	done := make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
		}
	}()
	st, _ := store.Open(context.Background(), root)
	res, err := Run(context.Background(), st, RunOptions{Options: Options{SecrecyYears: 10}, Workers: 8})
	close(done)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Incomplete != 8 {
		t.Errorf("bombs not reported as read in part: %q", res.Skipped)
	}
	if p := peak.Load(); p > 700<<20 {
		t.Errorf("heap in use peaked at %d MiB", p>>20)
	}
}

// SCF-6: a ZIP of many highly compressed members stops at the unpacking
// budget, says so, and does not take the time to unpack them all.
func TestZipBombBudget(t *testing.T) {
	var members []any
	for i := 0; i < 40; i++ {
		members = append(members, strings.Repeat("m", i+1)+".bin", zeros(maxArchiveMember-1))
	}
	res := runTree(t, map[string][]byte{"bomb.zip": zipBytes(t, zip.Deflate, members...)})
	if res.Assessment != AssessmentPartial || !strings.Contains(strings.Join(res.Skipped, "\n"), "expands to more than 1 GiB") {
		t.Fatalf("zip bomb: %s %q", res.Assessment, res.Skipped)
	}
}

// SCF-4: PEM keys inside binary files (a database row, a key compiled
// into a program) are found, in the head or further in.
func TestKeysInBinaryFiles(t *testing.T) {
	key := rsaPEM(t)
	noise := make([]byte, 300<<10)
	rand.Read(noise)
	noise[0] = 0
	db := append(append([]byte("SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20"), make([]byte, 100)...), key...)
	db = append(db, 0, 0, 1, 2)
	res := runTree(t, map[string][]byte{"app.db": db, "noise_after.bin": append(noise, key...)})
	if len(res.Findings) != 2 {
		t.Fatalf("keys in binary files: %d findings %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if f.Format != FormatPrivateKey || f.Labels["embedded"] != "yes" {
			t.Errorf("%s: %s %v", f.Location, f.Format, f.Labels)
		}
	}
}

// SCF-5: a key after many other PEM blocks (a CA bundle with the server's
// key appended) is found however many blocks come first.
func TestKeyAfterManyPEMBlocks(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t, k, &k.PublicKey, time.Now().Add(time.Hour))})
	bundle := bytes.Repeat(cert, (HeadSize/len(cert))+20)
	res := runTree(t, map[string][]byte{"bundle.pem": append(bundle, rsaPEM(t)...)})
	if len(res.Findings) != 2 || res.Findings[0].Format == res.Findings[1].Format {
		t.Fatalf("key after %d certificates: %+v", (HeadSize/len(cert))+20, res.Findings)
	}
	// SCF-21: the bundle's certificates share one algorithm: named once.
	for _, f := range res.Findings {
		if f.Format == FormatCertificate && len(f.Algorithms) != 1 {
			t.Errorf("certificate bundle lists %d algorithms", len(f.Algorithms))
		}
	}

	// Adversarial: headers without footers cost linear time. Four times
	// the input must take well under sixteen times as long (quadratic);
	// a ratio holds whatever the machine or the race detector costs.
	key := rsaPEM(t)
	timed := func(n int) time.Duration {
		junk := bytes.Repeat([]byte("-----BEGIN PRIVATE KEY-----\n"), n)
		start := time.Now()
		if got := embeddedKeys(append(junk, key...)); len(got) != 1 {
			t.Errorf("key after %d headers without footers: %d keys", n, len(got))
		}
		return time.Since(start)
	}
	timed(10_000) // warm up
	small, big := timed(100_000), timed(400_000)
	if big > 10*small+time.Second {
		t.Errorf("4x the headers took %v against %v: not linear", big, small)
	}
}

// SCF-21: one key, one finding: a base64 key file, and a ZIP whose head
// shows its stored member's key.
func TestNoDuplicateFindings(t *testing.T) {
	key := rsaPEM(t)
	res := runTree(t, map[string][]byte{
		"b64.txt":    []byte(base64.StdEncoding.EncodeToString(key)),
		"stored.zip": zipBytes(t, zip.Store, "k.pem", key),
	})
	if len(res.Findings) != 2 {
		t.Fatalf("want one finding each, got %d: %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if strings.HasSuffix(f.Location, "stored.zip") {
			t.Errorf("the ZIP's head repeats its member: %s", f.Location)
		}
	}
}

// SCF-11: directories skipped by name are listed in the result.
func TestExcludedDirsListed(t *testing.T) {
	key := rsaPEM(t)
	res := runTree(t, map[string][]byte{"node_modules/p/k.pem": key, "src/a.txt": []byte("x"), "a/.git/k.pem": key})
	if len(res.ExcludedDirs) != 2 || len(res.Findings) != 0 {
		t.Fatalf("excluded: %q findings %d", res.ExcludedDirs, len(res.Findings))
	}
	st, _ := store.OpenFS(writeTree(t, map[string][]byte{"vendor/k.pem": key}))
	st.Excludes = nil
	res, _ = Run(context.Background(), st, RunOptions{})
	if len(res.Findings) != 1 || len(res.ExcludedDirs) != 0 {
		t.Fatalf("with no excludes: %d findings, excluded %q", len(res.Findings), res.ExcludedDirs)
	}
}

// A tar is streamed: members past the old raw-size limit are read.
func TestTarStreamed(t *testing.T) {
	key := rsaPEM(t)
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "k.pem", Mode: 0o600, Size: int64(len(key))})
	tw.Write(key)
	tw.Close()
	res := runTree(t, map[string][]byte{"a.tar": b.Bytes()})
	if len(res.Findings) != 1 || !strings.HasSuffix(res.Findings[0].Location, "a.tar!k.pem") {
		t.Fatalf("tar: %+v", res.Findings)
	}
}

// SCF-7: source code, server configuration and dependency files are
// analysed in full, not in their first 256 KiB.
func TestSourceAnalysedInFull(t *testing.T) {
	filler := strings.Repeat("function f(a){ return a + 1; }\n", HeadSize/31+100)
	conf := strings.Repeat("# comment line for padding\n", HeadSize/27+100)
	res := runTree(t, map[string][]byte{
		"bundle.js":  []byte(filler + "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n"),
		"nginx.conf": []byte(conf + "server { ssl_ecdh_curve X25519:prime256v1; }\n"),
	})
	if len(res.Findings) != 2 {
		t.Fatalf("want 2 findings past the head, got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if f.Line < 8000 {
			t.Errorf("%s: line %d", f.Location, f.Line)
		}
	}
	// Past MaxSourceSize: said so, not silently clean.
	old := MaxSourceSize
	MaxSourceSize = HeadSize * 2
	defer func() { MaxSourceSize = old }()
	res = runTree(t, map[string][]byte{"big.py": []byte(strings.Repeat("x = 1\n", HeadSize/2))})
	if res.Assessment != AssessmentPartial || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "first 256 KiB only") {
		t.Fatalf("source past the limit: %s %q", res.Assessment, res.Skipped)
	}
}
