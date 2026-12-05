package libscan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func libcrypto(version string) []byte {
	b := bytes.Repeat([]byte{0x7f, 'E', 'L', 'F', 0}, 100)
	b = append(b, []byte("\x00OpenSSL "+version+"\x00more")...)
	return append(b, bytes.Repeat([]byte{0}, 1000)...)
}

func jar(t testing.TB, manifest string, files ...string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	m, _ := w.Create("META-INF/MANIFEST.MF")
	m.Write([]byte(manifest))
	for _, f := range files {
		x, _ := w.Create(f)
		x.Write([]byte("cafebabe"))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func find(t *testing.T, fs []scan.Finding, sub string) scan.Finding {
	t.Helper()
	for _, f := range fs {
		if strings.Contains(f.Location, sub) {
			return f
		}
	}
	t.Fatalf("no finding for %s in %+v", sub, fs)
	return scan.Finding{}
}

func TestOpenSSLVersions(t *testing.T) {
	cases := []struct {
		version string
		risk    algo.Risk
		qv      bool
		label   string
	}{
		{"3.5.1 1 Jul 2025", algo.RiskNone, false, "post-quantum TLS available"},
		{"3.6.0 1 Oct 2025", algo.RiskNone, false, "post-quantum TLS available"},
		{"3.0.13 30 Jan 2024", algo.RiskCritical, true, "end of life"},
		{"3.2.1 30 Jan 2024", algo.RiskCritical, true, "end of life"}, // non-LTS, support ended 2025-11
		{"1.1.1w  11 Sep 2023", algo.RiskCritical, true, "end of life"},
	}
	// While a release is still supported, missing post-quantum support is high risk.
	early := Options{Now: time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)}
	if f := Inspect("libcrypto.so.3", libcrypto("3.4.1 11 Feb 2025"), early); len(f) != 1 || f[0].Risk != algo.RiskHigh || !strings.Contains(f[0].Labels["capability"], "no post-quantum") {
		t.Fatalf("supported 3.4: %+v", f)
	}
	for _, c := range cases {
		fs := Inspect("opt/app/lib/libcrypto.so.3", libcrypto(c.version), Options{Now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)})
		if len(fs) != 1 {
			t.Fatalf("%s: %+v", c.version, fs)
		}
		f := fs[0]
		if f.Risk != c.risk || f.QuantumVulnerable != c.qv || !strings.Contains(f.Labels["capability"], c.label) {
			t.Errorf("%s: risk %v qv %v capability %q", c.version, f.Risk, f.QuantumVulnerable, f.Labels["capability"])
		}
		if f.Labels["confidence"] == "" || f.Labels["evidence"] == "" || f.Format != FormatLibrary {
			t.Errorf("%s: finding must state its evidence and confidence: %+v", c.version, f.Labels)
		}
	}
}

func TestGoBinary(t *testing.T) {
	exe, err := os.Executable() // the test binary is a Go binary
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(exe)
	fs := Inspect("bin/app", data, Options{})
	f := find(t, fs, "bin/app")
	if !strings.HasPrefix(f.Labels["library"], "Go ") || f.Labels["confidence"] != "high" {
		t.Fatalf("go binary: %+v", f)
	}
	// This module requires Go 1.24+, which offers X25519MLKEM768 by default.
	if f.Risk != algo.RiskNone {
		t.Fatalf("go 1.24+ binary should be post-quantum capable: %+v", f)
	}
	if got := goCapability("go1.23.4"); got.risk != algo.RiskMedium {
		t.Fatalf("go1.23 draft Kyber: %+v", got)
	}
	if got := goCapability("go1.21.0"); got.risk != algo.RiskHigh || !got.qv {
		t.Fatalf("go1.21: %+v", got)
	}
}

func TestJava(t *testing.T) {
	bc := jar(t, "Manifest-Version: 1.0\nBundle-SymbolicName: bcprov\nBundle-Version: 1.78.1\n", "org/bouncycastle/crypto/Digest.class")
	fs := Inspect("app/lib/bcprov-jdk18on-1.78.1.jar", bc, Options{})
	f := find(t, fs, "bcprov")
	if f.Labels["library"] != "Bouncy Castle 1.78.1" || f.Risk == algo.RiskNone {
		t.Fatalf("bc 1.78: %+v", f)
	}
	bc80 := jar(t, "Manifest-Version: 1.0\nBundle-Version: 1.80.0\n", "org/bouncycastle/pqc/crypto/mlkem/MLKEMEngine.class")
	f = find(t, Inspect("bcprov-jdk18on-1.80.jar", bc80, Options{}), "bcprov")
	if !strings.Contains(f.Labels["capability"], "ML-KEM") {
		t.Fatalf("bc 1.80: %+v", f)
	}
	// A fat jar with Bouncy Castle shaded inside, version from the pom.
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	p, _ := w.Create("META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties")
	p.Write([]byte("version=1.77\ngroupId=org.bouncycastle\n"))
	c, _ := w.Create("org/bouncycastle/crypto/Digest.class")
	c.Write([]byte("x"))
	w.Close()
	f = find(t, Inspect("app.jar", buf.Bytes(), Options{}), "app.jar")
	if f.Labels["library"] != "Bouncy Castle 1.77" {
		t.Fatalf("shaded bc: %+v", f)
	}
	jdk := Inspect("opt/java/release", []byte("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.2\"\n"), Options{})
	if len(jdk) != 1 || jdk[0].Labels["library"] != "Java 21.0.2" || strings.Contains(jdk[0].Labels["capability"], "ML-KEM APIs available") {
		t.Fatalf("jdk 21: %+v", jdk)
	}
	jdk = Inspect("opt/java/release", []byte("JAVA_VERSION=\"24\"\n"), Options{})
	if len(jdk) != 1 || !strings.Contains(jdk[0].Labels["capability"], "ML-KEM") {
		t.Fatalf("jdk 24: %+v", jdk)
	}
}

func TestIgnoresUnrelatedFiles(t *testing.T) {
	for name, data := range map[string][]byte{
		"README.md":   []byte("We use OpenSSL 3.0.13 in production"), // docs, not a library
		"image.png":   {0x89, 'P', 'N', 'G'},
		"bin/script":  []byte("#!/bin/sh\necho hi"),
		"release":     []byte("NAME=Ubuntu"),
		"empty.jar":   jar(t, "Manifest-Version: 1.0\n"),
		"truncated.a": []byte("\x7fELF"),
	} {
		if fs := Inspect(name, data, Options{}); len(fs) != 0 {
			t.Errorf("%s: unexpected %+v", name, fs)
		}
	}
}

func layerTar(_ *testing.T, gz bool, files map[string][]byte) []byte {
	var buf bytes.Buffer
	var tw *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for name, data := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return buf.Bytes()
}

func TestDockerSaveImage(t *testing.T) {
	l1 := layerTar(t, false, map[string][]byte{"usr/lib/x86_64-linux-gnu/libcrypto.so.3": libcrypto("3.0.13 30 Jan 2024")})
	l2 := layerTar(t, true, map[string][]byte{"app/lib/bcprov-jdk18on-1.80.jar": jar(t, "Bundle-Version: 1.80.0\n", "org/bouncycastle/x.class")})
	image := layerTar(t, false, map[string][]byte{
		"manifest.json":    []byte(`[{"Config":"c.json","RepoTags":["example/app:1.0"],"Layers":["l1/layer.tar","blobs/sha256/abc"]}]`),
		"l1/layer.tar":     l1,
		"blobs/sha256/abc": l2,
		"c.json":           []byte(`{}`),
	})
	path := filepath.Join(t.TempDir(), "app.tar")
	os.WriteFile(path, image, 0o600)
	res, err := Scan(context.Background(), path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 || res.Source != path {
		t.Fatalf("findings %+v", res.Findings)
	}
	f := find(t, res.Findings, "libcrypto.so.3")
	if !strings.HasPrefix(f.Location, path+"!") || f.Labels["image"] != "example/app:1.0" {
		t.Fatalf("image finding location/labels: %+v", f)
	}
	if res.Summary.Findings != 2 || res.Summary.QuantumVulnerable != 1 || res.Score == 0 {
		t.Fatalf("summary %+v score %d", res.Summary, res.Score)
	}
}

func TestRootFSDirectory(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "usr/lib"), 0o755)
	os.WriteFile(filepath.Join(dir, "usr/lib/libssl.so.3"), libcrypto("3.5.0 8 Apr 2025"), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("OpenSSL 1.0.2"), 0o644)
	res, err := Scan(context.Background(), dir, Options{})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Risk != algo.RiskNone {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestMatrixIsDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../docs/capabilities.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range Matrix() {
		if !strings.Contains(string(doc), e.Library) || !strings.Contains(string(doc), e.Since) {
			t.Errorf("docs/capabilities.md is missing %s %s", e.Library, e.Since)
		}
	}
}

func TestDistributionAndBundledCopies(t *testing.T) {
	o := Options{Now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)}
	distro := Inspect("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", libcrypto("3.0.13 30 Jan 2024"), o)[0]
	if distro.Risk != algo.RiskHigh || !strings.Contains(distro.Advice, "distribution") {
		t.Fatalf("distribution package: %+v", distro)
	}
	bundled := Inspect("/opt/app/lib/libcrypto.so.3", libcrypto("3.0.13 30 Jan 2024"), o)[0]
	if bundled.Risk != algo.RiskCritical {
		t.Fatalf("bundled copy: %+v", bundled)
	}
	user := Inspect("/usr/lib/x86_64-linux-gnu/libssh.so.4", libcrypto("3.0.13 30 Jan 2024"), o)[0]
	if !strings.Contains(user.Labels["library"], "built against") {
		t.Fatalf("library that only references OpenSSL: %+v", user.Labels)
	}
}

func TestScanRefusesDevices(t *testing.T) {
	done := make(chan error, 1)
	go func() { _, err := Scan(context.Background(), "/dev/zero", Options{}); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("scanning /dev/zero must fail")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scanning /dev/zero ran away")
	}
}
