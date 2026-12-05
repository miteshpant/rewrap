package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/store"
)

func rsaPEM(t *testing.T) []byte {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func TestDeepScanning(t *testing.T) {
	key := rsaPEM(t)

	var tgz bytes.Buffer
	zw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "etc/ssl/private/server.key", Mode: 0o600, Size: int64(len(key)), Typeflag: tar.TypeReg})
	tw.Write(key)
	tw.Close()
	zw.Close()

	var zipped bytes.Buffer
	z := zip.NewWriter(&zipped)
	w, _ := z.Create("readme.txt")
	w.Write([]byte("hello"))
	w, _ = z.Create("keys/id.pem")
	w.Write(key)
	z.Close()

	// ZIP whose first entry is plain and second uses ZipCrypto.
	var mixed bytes.Buffer
	mz := zip.NewWriter(&mixed)
	w, _ = mz.Create("plain.txt")
	w.Write([]byte("x"))
	h := &zip.FileHeader{Name: "secret.xlsx", Method: zip.Store, Flags: 0x1}
	w, _ = mz.CreateRaw(h)
	w.Write(bytes.Repeat([]byte{0xAA}, 64))
	mz.Close()

	secret := "apiVersion: v1\nkind: Secret\ndata:\n  tls.key: " + base64.StdEncoding.EncodeToString(key) + "\n"
	gcp, _ := json.Marshal(map[string]string{"type": "service_account", "private_key": string(key)})

	files := map[string][]byte{
		"logs/app.log":                append(bytes.Repeat([]byte("INFO request handled in 3ms\n"), 340_000/28), key...),
		"backups/etc.tgz":             tgz.Bytes(),
		"exports/keys.zip":            zipped.Bytes(),
		"exports/mixed.zip":           mixed.Bytes(),
		"k8s/secret.yaml":             []byte(secret),
		"config/service-account.json": gcp,
	}
	st, _ := store.Open(context.Background(), writeTree(t, files))
	res, err := Run(context.Background(), st, RunOptions{Options: Options{SecrecyYears: 10}})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]Finding{}
	for _, f := range res.Findings {
		found[f.Location[strings.LastIndex(f.Location, "/")+1:]] = f
	}
	for _, want := range []string{"app.log", "server.key", "id.pem", "mixed.zip", "secret.yaml", "service-account.json"} {
		ok := false
		for loc, f := range found {
			if strings.HasSuffix(loc, want) {
				ok = true
				if want != "mixed.zip" && f.Format != FormatPrivateKey {
					t.Errorf("%s: format %q", loc, f.Format)
				}
			}
		}
		if !ok {
			t.Errorf("%s: not found (have %v)", want, keysOf(found))
		}
	}
	for loc, f := range found {
		if strings.HasSuffix(loc, "server.key") && !strings.Contains(f.Location, "etc.tgz!") {
			t.Errorf("archive member location should name the archive: %s", f.Location)
		}
	}
}

func keysOf(m map[string]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
