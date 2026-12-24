package zipx

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// zipCryptoArchive builds an archive with ZipCrypto entries (test-only
// encryption), a stored and a deflated one, plus a plain entry.
func zipCryptoArchive(t *testing.T, password string, files map[string][]byte, plain map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		method := zip.Deflate
		var comp bytes.Buffer
		if strings.HasSuffix(name, ".bin") {
			method = zip.Store
			comp.Write(content)
		} else {
			fw, _ := flate.NewWriter(&comp, 6)
			fw.Write(content)
			fw.Close()
		}
		crc := crc32.ChecksumIEEE(content)
		z := newZipCrypto([]byte(password))
		hdr := make([]byte, 12)
		rand.Read(hdr)
		hdr[11] = byte(crc >> 24)
		enc := func(b []byte) []byte {
			out := make([]byte, len(b))
			for i, p := range b {
				t := z.k2 | 2
				out[i] = p ^ byte((t*(t^1))>>8)
				z.update(p)
			}
			return out
		}
		raw := append(enc(hdr), enc(comp.Bytes())...)
		fh := &zip.FileHeader{Name: name, Method: method, Flags: 1, CRC32: crc,
			CompressedSize64: uint64(len(raw)), UncompressedSize64: uint64(len(content))}
		fh.SetModTime(time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)) //nolint:staticcheck // CreateRaw writes only the MS-DOS time
		w, err := zw.CreateRaw(fh)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(raw)
	}
	for name, content := range plain {
		w, _ := zw.Create(name)
		w.Write(content)
	}
	zw.SetComment("quarterly archive")
	zw.Close()
	return buf.Bytes()
}

func TestUpgradeZipCrypto(t *testing.T) {
	files := map[string][]byte{"report.txt": bytes.Repeat([]byte("confidential "), 1000), "raw.bin": {1, 2, 3, 4, 5}, "empty.txt": {}}
	in := zipCryptoArchive(t, "s3cret", files, map[string][]byte{"README": []byte("not secret")})
	zr, _ := zip.NewReader(bytes.NewReader(in), int64(len(in)))
	if !NeedsUpgrade(zr) || Kind(zr.File[0]) != KindZipCrypto {
		t.Fatal("ZipCrypto not detected")
	}

	if _, err := Upgrade(&bytes.Buffer{}, bytes.NewReader(in), int64(len(in)), []byte("wrong"), nil); !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	var out bytes.Buffer
	res, err := Upgrade(&out, bytes.NewReader(in), int64(len(in)), []byte("s3cret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Upgraded != 3 || res.Plain != 1 || res.Before["report.txt"] != KindZipCrypto {
		t.Fatalf("%+v", res)
	}
	b := out.Bytes()
	if err := Verify(bytes.NewReader(b), int64(len(b)), []byte("s3cret"), res.Contents); err != nil {
		t.Fatal(err)
	}
	if err := Verify(bytes.NewReader(b), int64(len(b)), []byte("nope"), res.Contents); err == nil {
		t.Fatal("verified with the wrong password")
	}
	nr, _ := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if NeedsUpgrade(nr) || nr.Comment != "quarterly archive" || len(nr.File) != 4 {
		t.Fatalf("upgraded archive: %v %q %d", NeedsUpgrade(nr), nr.Comment, len(nr.File))
	}
	for _, f := range nr.File {
		if f.Name == "README" {
			rc, _ := f.Open()
			var c bytes.Buffer
			c.ReadFrom(rc)
			if c.String() != "not secret" || Kind(f) != KindPlain {
				t.Error("plain entry changed")
			}
		} else if Kind(f) != KindAES256 || f.Modified.Format("2006-01-02 15:04") != "2024-05-01 12:00" {
			t.Errorf("%s: %s %v", f.Name, Kind(f), f.Modified)
		}
	}

	// A second run with the same password keeps AES-256 entries as they are.
	var again bytes.Buffer
	res2, err := Upgrade(&again, bytes.NewReader(b), int64(len(b)), []byte("s3cret"), nil)
	if err != nil || res2.Upgraded != 0 || res2.Kept != 3 {
		t.Fatalf("second run: %+v %v", res2, err)
	}
	// A new password re-encrypts everything.
	var rotated bytes.Buffer
	res3, err := Upgrade(&rotated, bytes.NewReader(b), int64(len(b)), []byte("s3cret"), []byte("n3w-passphrase"))
	if err != nil || res3.Upgraded != 3 {
		t.Fatalf("rotate: %+v %v", res3, err)
	}
	rb := rotated.Bytes()
	if err := Verify(bytes.NewReader(rb), int64(len(rb)), []byte("n3w-passphrase"), res3.Contents); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptZipCrypto(t *testing.T) {
	in := zipCryptoArchive(t, "pw", map[string][]byte{"a.txt": bytes.Repeat([]byte("x"), 5000)}, nil)
	// Flip a byte inside the compressed data: CRC or inflate must fail.
	i := bytes.Index(in, []byte("a.txt")) + 5 + 12 + 10
	in[i] ^= 0xff
	if _, err := Upgrade(&bytes.Buffer{}, bytes.NewReader(in), int64(len(in)), []byte("pw"), nil); err == nil {
		t.Fatal("corrupt entry upgraded")
	}
}

// Real tools: archives made by Info-ZIP zip and 7-Zip are upgraded, and
// 7-Zip extracts the result.
func TestRealTools(t *testing.T) {
	sevenZip, err := exec.LookPath("7z")
	if err != nil {
		if os.Getenv("REWRAP_REQUIRE_7Z") != "" {
			t.Fatal("7z not installed")
		}
		t.Skip("7z not installed")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.MkdirAll(filepath.Join(src, "sub"), 0o700)
	os.WriteFile(filepath.Join(src, "contract.txt"), bytes.Repeat([]byte("terms and conditions\n"), 2000), 0o600)
	rnd := make([]byte, 70000)
	rand.Read(rnd)
	os.WriteFile(filepath.Join(src, "sub", "scan.bin"), rnd, 0o600)

	archives := map[string][]string{
		"7z-zipcrypto.zip": {sevenZip, "a", "-tzip", "-pold-pass", "-mem=ZipCrypto"},
		"7z-aes128.zip":    {sevenZip, "a", "-tzip", "-pold-pass", "-mem=AES128"},
	}
	if zipBin, err := exec.LookPath("zip"); err == nil {
		archives["infozip.zip"] = []string{zipBin, "-r", "-P", "old-pass"}
	}
	for name, cmd := range archives {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			args := append(append([]string{}, cmd[1:]...), path, ".")
			c := exec.Command(cmd[0], args...)
			c.Dir = src
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			in, _ := os.ReadFile(path)
			var out bytes.Buffer
			res, err := Upgrade(&out, bytes.NewReader(in), int64(len(in)), []byte("old-pass"), []byte("new-pass"))
			if err != nil {
				t.Fatal(err)
			}
			if res.Upgraded != 2 {
				t.Fatalf("%+v", res)
			}
			up := filepath.Join(dir, "up-"+name)
			os.WriteFile(up, out.Bytes(), 0o600)
			x := filepath.Join(dir, "x-"+name)
			if o, err := exec.Command(sevenZip, "x", "-y", "-pnew-pass", "-o"+x, up).CombinedOutput(); err != nil {
				t.Fatalf("7z could not extract: %v\n%s", err, o)
			}
			o, _ := exec.Command(sevenZip, "l", "-slt", up).CombinedOutput()
			if !bytes.Contains(o, []byte("AES-256")) || bytes.Contains(o, []byte("ZipCrypto")) {
				t.Errorf("7z listing:\n%s", o)
			}
			for _, rel := range []string{"contract.txt", "sub/scan.bin"} {
				a, _ := os.ReadFile(filepath.Join(src, rel))
				b, err := os.ReadFile(filepath.Join(x, rel))
				if err != nil || !bytes.Equal(a, b) {
					t.Errorf("%s differs after extraction: %v", rel, err)
				}
			}
			if o, err := exec.Command(sevenZip, "t", "-pwrong", up).CombinedOutput(); err == nil {
				t.Errorf("7z accepted the wrong password:\n%s", o)
			}
		})
	}
}

// A wrong password that passes ZipCrypto's one-byte check is still
// reported as a wrong password.
func TestWrongPasswordPassingCheckByte(t *testing.T) {
	in := zipCryptoArchive(t, "right", map[string][]byte{"a.txt": bytes.Repeat([]byte("data "), 400)}, nil)
	for i := 0; i < 2000; i++ {
		pw := []byte(fmt.Sprintf("guess-%d", i))
		_, err := Upgrade(io.Discard, bytes.NewReader(in), int64(len(in)), pw, nil)
		if !errors.Is(err, ErrPassword) {
			t.Fatalf("password %q: %v", pw, err)
		}
	}
}

// QA MIG-8: an entry is hashed as it inflates, and inflating more or less
// than its declared size is refused.
func TestContentHashStreamsAndChecksSize(t *testing.T) {
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.BestCompression)
	const n = 64 << 20 // 64 MiB of zeros, ~64 KiB compressed
	fw.Write(make([]byte, n))
	fw.Close()
	want := sha256.Sum256(make([]byte, n))
	crc := crc32.ChecksumIEEE(make([]byte, n))
	got, err := contentHash("z", buf.Bytes(), zip.Deflate, n, crc, true)
	if err != nil || got != want {
		t.Fatalf("hash %x, %v", got[:4], err)
	}
	for _, size := range []uint64{100, n - 1, n + 1} {
		if _, err := contentHash("z", buf.Bytes(), zip.Deflate, size, crc, false); err == nil || !strings.Contains(err.Error(), "size differs") {
			t.Errorf("declared %d: %v", size, err)
		}
	}
	if _, err := contentHash("z", buf.Bytes(), zip.Deflate, n, crc+1, true); err == nil {
		t.Error("a wrong CRC passed")
	}
}

// QA MIG-7: archives with bytes outside their entries are refused; normal
// ones, ZIP64 included, pass.
func TestCheckLayout(t *testing.T) {
	build := func(n int, comment string) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for i := range n {
			w, _ := zw.Create(fmt.Sprintf("f%d", i))
			fmt.Fprintf(w, "content %d", i)
		}
		zw.SetComment(comment)
		zw.Close()
		return b.Bytes()
	}
	check := func(data []byte) error {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		return CheckLayout(bytes.NewReader(data), int64(len(data)), zr)
	}
	a, b := build(3, "hello"), build(2, "")
	for name, data := range map[string][]byte{
		"plain":   a,
		"empty":   build(0, ""),
		"zip64":   build(70000, ""), // more than 65535 entries: ZIP64 end records
		"comment": build(1, "a comment"),
	} {
		if err := check(data); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for name, data := range map[string][]byte{
		"concatenated": append(append([]byte{}, a...), b...),
		"trailing":     append(append([]byte{}, a...), "TRAILING"...),
		"prepended":    append([]byte("STUB"), a...),
	} {
		if err := check(data); !errors.Is(err, ErrLayout) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// QA MIG-16: an entry in a compression method Rewrap cannot verify is
// reported as such, not as a wrong password.
func TestUnsupportedMethodIsNotAWrongPassword(t *testing.T) {
	in := zipCryptoArchive(t, "pw", map[string][]byte{"a.bin": []byte("bzip2 data, really")}, nil)
	// Mark the stored entry as BZip2 (method 12) in the local header
	// (method at offset 8) and the central directory (offset 10).
	for i := 0; i+12 < len(in); i++ {
		switch string(in[i : i+4]) {
		case "PK\x03\x04":
			in[i+8] = 12
		case "PK\x01\x02":
			in[i+10] = 12
		}
	}
	_, err := Upgrade(io.Discard, bytes.NewReader(in), int64(len(in)), []byte("pw"), nil)
	if !errors.Is(err, ErrMethod) || errors.Is(err, ErrPassword) {
		t.Fatalf("got %v, want an unsupported method error", err)
	}
}

// REM-9: a plan checks the password as the upgrade does.
func TestCheckPassword(t *testing.T) {
	data := zipCryptoArchive(t, "right", map[string][]byte{"a.txt": []byte(strings.Repeat("secret ", 100)), "b.bin": []byte("raw")}, map[string][]byte{"plain.txt": []byte("x")})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPassword(zr, []byte("right")); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"wrong", "", "Right"} {
		if err := CheckPassword(zr, []byte(pw)); err == nil {
			t.Fatalf("password %q accepted", pw)
		}
	}
}
