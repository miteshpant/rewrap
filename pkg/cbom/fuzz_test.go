package cbom

import (
	"bytes"
	"testing"
)

// FuzzRead feeds vendor-supplied CBOM documents to the importer.
func FuzzRead(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","parameterSetIdentifier":"2048"}}}]}`))
	f.Add([]byte(`{"components":[{"type":"library","name":"openssl","version":"1.1.1"}],"dependencies":[{"ref":"a","dependsOn":["b"]}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		Read(bytes.NewReader(b), ReadOptions{Vendor: "fuzz"})
	})
}
