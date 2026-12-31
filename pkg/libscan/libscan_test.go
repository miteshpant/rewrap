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
		// 3.6 is newer than the support table: post-quantum, but its support
		// end date is not known here, so it is not rated clean.
		{"3.6.0 1 Oct 2025", algo.RiskLow, false, "post-quantum TLS available"},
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

func elf(s string) []byte {
	b := bytes.Repeat([]byte{0x7f, 'E', 'L', 'F', 0}, 50)
	return append(append(b, []byte("\x00"+s+"\x00")...), bytes.Repeat([]byte{0}, 100)...)
}

func TestDistroAndOtherLibraries(t *testing.T) {
	o := Options{Now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)}
	for _, v := range []string{"OpenSSL 3.0.9-fips 30 May 2023", "OpenSSL 1.1.1k  FIPS 25 Mar 2021", "OpenSSL 1.0.2k-fips  26 Jan 2017"} {
		fs := Inspect("/opt/app/lib/libcrypto.so", elf(v), o)
		if len(fs) != 1 || !strings.HasPrefix(fs[0].Labels["library"], "OpenSSL ") {
			t.Errorf("%q not recognised: %+v", v, fs)
		}
	}
	for s, lib := range map[string]string{
		"LibreSSL 3.8.2": "LibreSSL",
		"BoringSSL":      "BoringSSL",
		"wolfSSL 5.6.6":  "wolfSSL",
		"GnuTLS 3.8.3":   "GnuTLS",
		"mbed TLS 3.5.1": "mbed TLS",
	} {
		fs := Inspect("/opt/app/lib/libtls.so", elf(s), o)
		if len(fs) != 1 || !strings.HasPrefix(fs[0].Labels["library"], lib) || fs[0].Risk == algo.RiskNone {
			t.Errorf("%q: %+v", s, fs)
		}
	}
}

func TestGoBinaryWithLinkedOpenSSL(t *testing.T) {
	exe, _ := os.Executable()
	data, _ := os.ReadFile(exe)
	data = append(data, []byte("\x00OpenSSL 1.1.1w  11 Sep 2023\x00")...) // cgo-linked
	fs := Inspect("/opt/app/bin/server", data, Options{})
	var gofound, ssl bool
	for _, f := range fs {
		gofound = gofound || strings.HasPrefix(f.Labels["library"], "Go ")
		ssl = ssl || strings.HasPrefix(f.Labels["library"], "OpenSSL ")
	}
	if !gofound || !ssl {
		t.Fatalf("Go binary with OpenSSL linked in: %+v", fs)
	}
}

func TestNestedJars(t *testing.T) {
	inner := jar(t, "Manifest-Version: 1.0\nBundle-Version: 1.60.0\n", "org/bouncycastle/crypto/Digest.class")
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	m, _ := w.Create("META-INF/MANIFEST.MF")
	m.Write([]byte("Main-Class: org.springframework.boot.loader.JarLauncher\n"))
	e, _ := w.Create("BOOT-INF/lib/bcprov-jdk15on-1.60.jar")
	e.Write(inner)
	w.Close()
	fs := Inspect("app.jar", buf.Bytes(), Options{})
	if len(fs) != 1 || fs[0].Labels["library"] != "Bouncy Castle 1.60" || !strings.Contains(fs[0].Location, "BOOT-INF/lib/bcprov") {
		t.Fatalf("Bouncy Castle inside a Spring Boot jar: %+v", fs)
	}
}

// Node.js embeds "OpenSSL 3.0.13+quic"; OpenSSL series newer than the
// support table are not rated clean; unsupported Go releases are flagged.
func TestMatrixEdges(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	node := []byte("\x7fELF padpadpad OpenSSL 3.0.13+quic 30 Jan 2024 more")
	f := find(t, Inspect("opt/app/bin/node", node, Options{Now: now}), "node")
	if !strings.HasPrefix(f.Labels["library"], "OpenSSL 3.0.13") || f.Risk != algo.RiskCritical {
		t.Fatalf("node +quic: %+v", f)
	}
	for v, want := range map[string]algo.Risk{"3.6.0": algo.RiskLow, "4.0.1": algo.RiskLow, "3.5.4": algo.RiskNone, "3.4.1": algo.RiskCritical} {
		c := opensslCapability(v, now)
		if c.risk != want {
			t.Errorf("OpenSSL %s: risk %v, want %v (%s)", v, c.risk, want, c.capability)
		}
		if want == algo.RiskLow && !strings.Contains(c.capability, "not in the capability matrix") {
			t.Errorf("OpenSSL %s: %s", v, c.capability)
		}
	}
	for v, want := range map[string]algo.Risk{"go1.27.5": algo.RiskNone, "go1.26.0": algo.RiskNone, "go1.25.3": algo.RiskMedium, "go1.24.1": algo.RiskMedium, "go1.23.4": algo.RiskMedium, "go1.21.0": algo.RiskHigh} {
		c := goCapability(v)
		if c.risk != want {
			t.Errorf("%s: risk %v, want %v", v, c.risk, want)
		}
		if unsupported := strings.Contains(c.capability, "no longer supported"); unsupported != (want != algo.RiskNone) {
			t.Errorf("%s: %s", v, c.capability)
		}
	}
}

type tarEntry struct {
	name string
	data []byte
}

func orderedTar(gz bool, entries ...tarEntry) []byte {
	var buf bytes.Buffer
	var zw *gzip.Writer
	var tw *tar.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for _, e := range entries {
		tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.data)), Typeflag: tar.TypeReg})
		tw.Write(e.data)
	}
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return buf.Bytes()
}

func scanImage(t *testing.T, image []byte, o Options) *scan.Result {
	t.Helper()
	p := filepath.Join(t.TempDir(), "image.tar")
	os.WriteFile(p, image, 0o600)
	res, err := Scan(context.Background(), p, o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func libraries(res *scan.Result) string {
	var l []string
	for _, f := range res.Findings {
		l = append(l, f.Labels["library"])
	}
	return strings.Join(l, " | ")
}

// A file deleted (whiteout) or replaced in a later layer is not in the
// image and must not be reported; the manifest, which says the layer
// order, may come after the layers.
func TestImageWhiteoutsAndOverwrites(t *testing.T) {
	l1 := orderedTar(false,
		tarEntry{"usr/lib/libcrypto.so.1.1", libcrypto("1.1.1w 11 Sep 2023")},
		tarEntry{"usr/lib/libssl.so.3", libcrypto("3.0.2 15 Mar 2022")},
		tarEntry{"opt/old/libcrypto.so.3", libcrypto("3.0.2 15 Mar 2022")},
		tarEntry{"srv/keep/libcrypto.so.3", libcrypto("3.4.1 11 Feb 2025")})
	l2 := orderedTar(true,
		tarEntry{"usr/lib/.wh.libcrypto.so.1.1", nil},
		tarEntry{"./usr/lib/libssl.so.3", libcrypto("3.5.4 30 Sep 2025")},
		tarEntry{"opt/old/.wh..wh..opq", nil})
	manifest := []byte(`[{"Config":"c.json","RepoTags":["demo:1"],"Layers":["layer1.tar","layer2.tar"]}]`)
	res := scanImage(t, orderedTar(false, tarEntry{"layer2.tar", l2}, tarEntry{"layer1.tar", l1}, tarEntry{"manifest.json", manifest}), Options{})
	libs := libraries(res)
	if len(res.Findings) != 2 || !strings.Contains(libs, "3.5.4") || !strings.Contains(libs, "3.4.1") || strings.Contains(libs, "1.1.1") || strings.Contains(libs, "3.0.2") {
		t.Fatalf("visible libraries: %s", libs)
	}
	for _, f := range res.Findings {
		if f.Labels["path"] != "" || f.Labels["image"] != "demo:1" || f.Labels["layer"] == "" {
			t.Fatalf("labels %+v", f.Labels)
		}
	}
	// Without a manifest the order is unknown: nothing is hidden on a guess.
	res = scanImage(t, orderedTar(false, tarEntry{"layer1.tar", l1}, tarEntry{"layer2.tar", l2}), Options{})
	if len(res.Findings) != 5 {
		t.Fatalf("no manifest: %s", libraries(res))
	}
}

// Layers larger than the per-file limit are streamed, not skipped; a
// zstd-compressed layer is reported as not scanned, not skipped silently.
func TestImageLargeAndZstdLayers(t *testing.T) {
	big := orderedTar(true, tarEntry{"usr/lib/libcrypto.so.3", libcrypto("3.0.2 15 Mar 2022")}, tarEntry{"usr/share/filler.bin", bytes.Repeat([]byte("z"), 1<<20)})
	plain := orderedTar(false, tarEntry{"usr/lib/libcrypto.so.3", libcrypto("3.0.2 15 Mar 2022")}, tarEntry{"usr/share/filler.txt", bytes.Repeat([]byte("z"), 64<<10)})
	zstd := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, bytes.Repeat([]byte{0}, 600)...)
	manifest := []byte(`[{"Config":"c.json","RepoTags":["demo:2"],"Layers":["l1.tar","blobs/sha256/zz"]}]`)
	res := scanImage(t, orderedTar(false, tarEntry{"manifest.json", manifest}, tarEntry{"l1.tar", plain}, tarEntry{"blobs/sha256/zz", zstd}), Options{MaxFileSize: 16 << 10})
	if len(res.Findings) != 1 || !strings.Contains(libraries(res), "3.0.2") {
		t.Fatalf("large layer skipped: %s errors %v", libraries(res), res.ErrorList)
	}
	if !strings.Contains(strings.Join(res.ErrorList, "\n"), "zstd") || res.Assessment == scan.AssessmentComplete {
		t.Fatalf("zstd layer not reported: %v (%s)", res.ErrorList, res.Assessment)
	}
	res = scanImage(t, orderedTar(false, tarEntry{"layer.tar", big}), Options{MaxFileSize: 16 << 10})
	if len(res.Findings) != 1 {
		t.Fatalf("large gzip layer skipped: %s %v", libraries(res), res.ErrorList)
	}
}

// TR-6: wolfSSL and Mbed TLS are rated from the matrix, not "unknown".
func TestWolfSSLAndMbedTLS(t *testing.T) {
	for v, want := range map[string]algo.Risk{"5.6.6": algo.RiskHigh, "5.7.6": algo.RiskHigh, "5.8.0": algo.RiskMedium, "5.9.0": algo.RiskMedium, "5.9.1": algo.RiskLow, "5.9.6": algo.RiskLow} {
		if c := wolfSSLCapability(v); c.risk != want || c.qv != (want != algo.RiskLow) {
			t.Errorf("wolfSSL %s: %+v, want %v", v, c, want)
		}
	}
	for _, tc := range []struct{ name, data, lib string }{
		{"opt/app/lib/libwolfssl.so", "\x7fELF pad wolfSSL 5.6.6 pad", "wolfSSL 5.6.6"},
		{"opt/app/lib/libmbedtls.so", "\x7fELF pad mbed TLS 3.5.1 pad", "mbed TLS 3.5.1"},
	} {
		f := find(t, Inspect(tc.name, []byte(tc.data), Options{}), tc.name)
		if f.Labels["library"] != tc.lib || f.Risk != algo.RiskHigh || !f.QuantumVulnerable || strings.Contains(f.Detail, "unknown") {
			t.Errorf("%s: %+v", tc.lib, f)
		}
	}
}
