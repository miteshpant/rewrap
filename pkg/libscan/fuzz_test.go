package libscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// FuzzInspect: binaries, jars and images are untrusted input.
func FuzzInspect(f *testing.F) {
	f.Add("libcrypto.so.3", libcrypto("3.0.13 30 Jan 2024"))
	f.Add("release", []byte(`JAVA_VERSION="24"`))
	f.Add("a.jar", []byte("PK\x03\x04garbage"))
	f.Add("image.tar", layerTar(nil, true, map[string][]byte{"usr/lib/libssl.so.3": libcrypto("3.5.0 8 Apr 2025")}))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		for _, fd := range Inspect(name, data, Options{}) {
			if fd.Labels["evidence"] == "" {
				t.Fatal("finding without evidence")
			}
		}
		if isTar(data) || isGzip(data) {
			p := filepath.Join(t.TempDir(), "x.tar")
			os.WriteFile(p, data, 0o600)
			Scan(context.Background(), p, Options{MaxFileSize: 1 << 20})
		}
	})
}
