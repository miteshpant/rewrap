package certlife

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
)

func selfSigned(t *testing.T, key crypto.Signer, names []string, ip net.IP) ([]byte, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return der, c
}

func keyPEM(t *testing.T, k crypto.Signer) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestInstallKeepsBackups(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	os.WriteFile(cp, []byte("old cert"), 0o644)
	os.WriteFile(kp, []byte("old key"), 0o600)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := selfSigned(t, k, []string{"a.example"}, nil)
	is, err := newIssued(k, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	backups, err := Install(cp, kp, is)
	if err != nil || len(backups) != 2 {
		t.Fatalf("%v %v", backups, err)
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != "old cert" {
		t.Fatal("backup lost the old certificate")
	}
	got, err := ReadCertificate(cp)
	if err != nil || KeyName(got) != "ECDSA-P384" {
		t.Fatalf("%v %v", got, err)
	}
	if st, _ := os.Stat(kp); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
}

// TestPebble issues real certificates from Pebble, Let's Encrypt's test
// CA, with HTTP-01 validation answered by the built-in responder and by a
// webroot. Needs pebble and pebble-challtestsrv: set REWRAP_PEBBLE to the
// folder holding them.
func TestPebble(t *testing.T) {
	bin := os.Getenv("REWRAP_PEBBLE")
	if bin == "" {
		if os.Getenv("REWRAP_REQUIRE_PEBBLE") != "" {
			t.Fatal("REWRAP_PEBBLE not set")
		}
		t.Skip("set REWRAP_PEBBLE to the folder holding pebble and pebble-challtestsrv")
	}
	dir := t.TempDir()
	// Pebble's own TLS certificate, trusted by the client.
	wk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wder, _ := selfSigned(t, wk, []string{"localhost"}, net.ParseIP("127.0.0.1"))
	wcert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wder})
	os.WriteFile(filepath.Join(dir, "wfe.pem"), wcert, 0o600)
	os.WriteFile(filepath.Join(dir, "wfe.key"), keyPEM(t, wk), 0o600)
	dnsPort, acmePort, mgmtPort, httpPort, tlsPort, ctsMgmt := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress": fmt.Sprintf("127.0.0.1:%d", acmePort), "managementListenAddress": fmt.Sprintf("127.0.0.1:%d", mgmtPort),
		"certificate": filepath.Join(dir, "wfe.pem"), "privateKey": filepath.Join(dir, "wfe.key"),
		"httpPort": httpPort, "tlsPort": tlsPort, "ocspResponderURL": "", "externalAccountBindingRequired": false}}
	b, _ := json.Marshal(cfg)
	os.WriteFile(filepath.Join(dir, "pebble.json"), b, 0o600)

	start := func(name string, env []string, args ...string) {
		cmd := exec.Command(filepath.Join(bin, name), args...)
		cmd.Env = append(os.Environ(), env...)
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Logf("%s output:\n%s", name, out.String())
			}
		})
	}
	start("pebble-challtestsrv", nil, "-dns01", fmt.Sprintf("127.0.0.1:%d", dnsPort), "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "",
		"-management", fmt.Sprintf("127.0.0.1:%d", ctsMgmt), "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "")
	start("pebble", []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0"},
		"-config", filepath.Join(dir, "pebble.json"), "-dnsserver", fmt.Sprintf("127.0.0.1:%d", dnsPort))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(wcert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 2 * time.Second}
	dirURL := fmt.Sprintf("https://127.0.0.1:%d/dir", acmePort)
	for i := 0; ; i++ {
		if r, err := hc.Get(dirURL); err == nil {
			r.Body.Close()
			break
		}
		if i > 100 {
			t.Fatal("pebble did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The certificate in use: RSA-2048 for two names.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	oldDER, _ := selfSigned(t, rk, []string{"www.rewrap.test", "api.rewrap.test"}, nil)
	cp, kp := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldDER}), 0o644)
	os.WriteFile(kp, keyPEM(t, rk), 0o600)
	old, _ := ReadCertificate(cp)

	opts := ACMEOptions{Directory: dirURL, CABundle: wcert, AccountKey: filepath.Join(dir, "account.key"), Domains: Names(old),
		KeyType: "ecdsa-p384", HTTPListen: fmt.Sprintf("127.0.0.1:%d", httpPort), Timeout: time.Minute}
	is, err := IssueACME(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if KeyName(is.Leaf) != "ECDSA-P384" || len(is.Chain) < 2 || strings.Join(is.Leaf.DNSNames, ",") != "www.rewrap.test,api.rewrap.test" && strings.Join(is.Leaf.DNSNames, ",") != "api.rewrap.test,www.rewrap.test" {
		t.Fatalf("issued %s %v, chain %d", KeyName(is.Leaf), is.Leaf.DNSNames, len(is.Chain))
	}
	if _, err := Install(cp, kp, is); err != nil {
		t.Fatal(err)
	}
	if pair, err := tls.LoadX509KeyPair(cp, kp); err != nil || pair.Leaf == nil && len(pair.Certificate) == 0 {
		t.Fatalf("installed files do not form a key pair: %v", err)
	}

	// Again with a webroot served by "the web server", and the same account.
	webroot := filepath.Join(dir, "www")
	os.MkdirAll(webroot, 0o755)
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", httpPort), Handler: http.FileServer(http.Dir(webroot))}
	go srv.ListenAndServe()
	defer srv.Close()
	time.Sleep(100 * time.Millisecond)
	opts.HTTPListen, opts.Webroot, opts.KeyType, opts.Domains = "", webroot, "rsa-3072", []string{"legacy.rewrap.test"}
	is2, err := IssueACME(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if KeyName(is2.Leaf) != "RSA-3072" {
		t.Fatalf("webroot issuance: %s", KeyName(is2.Leaf))
	}
	if entries, _ := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge")); len(entries) != 0 {
		t.Fatalf("challenge files left behind: %d", len(entries))
	}
}

// TestACMMoto re-imports into the same ARN on moto's ACM emulator. Set
// REWRAP_MOTO_SERVER to the moto_server command.
func TestACMMoto(t *testing.T) {
	moto := os.Getenv("REWRAP_MOTO_SERVER")
	if moto == "" {
		if os.Getenv("REWRAP_REQUIRE_MOTO") != "" {
			t.Fatal("REWRAP_MOTO_SERVER not set")
		}
		t.Skip("set REWRAP_MOTO_SERVER to run against moto's ACM")
	}
	port := freePort(t)
	cmd := exec.Command(moto, "-p", fmt.Sprint(port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	endpoint := fmt.Sprintf("http://127.0.0.1:%d", port)
	for i := 0; ; i++ {
		if r, err := http.Get(endpoint + "/moto-api/"); err == nil {
			r.Body.Close()
			break
		}
		if i > 100 {
			t.Fatal("moto did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	client := acm.New(acm.Options{Region: "us-east-1", BaseEndpoint: aws.String(endpoint),
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")})
	ctx := context.Background()

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	oldDER, _ := selfSigned(t, rk, []string{"shop.rewrap.test"}, nil)
	imp, err := client.ImportCertificate(ctx, &acm.ImportCertificateInput{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldDER}), PrivateKey: keyPEM(t, rk)})
	if err != nil {
		t.Fatal(err)
	}
	arn := aws.ToString(imp.CertificateArn)

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	newDER, _ := selfSigned(t, ek, []string{"shop.rewrap.test"}, nil)
	is, _ := newIssued(ek, [][]byte{newDER})
	d, err := ReimportACM(ctx, client, arn, is)
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToString(d.CertificateArn) != arn || d.KeyAlgorithm != acmtypes.KeyAlgorithmEcPrime256v1 {
		t.Fatalf("after re-import: %s %s", aws.ToString(d.CertificateArn), d.KeyAlgorithm)
	}
	got, err := client.GetCertificate(ctx, &acm.GetCertificateInput{CertificateArn: aws.String(arn)})
	if err != nil || !strings.Contains(aws.ToString(got.Certificate), strings.TrimSpace(string(is.LeafPEM()))[30:80]) {
		t.Fatalf("ACM holds another certificate: %v", err)
	}

	newArn, err := RequestACM(ctx, client, []string{"api.rewrap.test", "www.rewrap.test"}, "ecdsa-p384")
	if err != nil || !strings.HasPrefix(newArn, "arn:aws:acm:") {
		t.Fatalf("request: %q %v", newArn, err)
	}
	if _, err := ReimportACM(ctx, client, newArn, is); err == nil || !strings.Contains(err.Error(), "not imported") {
		t.Fatalf("re-import over an Amazon-issued certificate: %v", err)
	}
	if _, err := RequestACM(ctx, client, []string{"x.rewrap.test"}, "rsa-1024"); err == nil {
		t.Fatal("RSA-1024 accepted")
	}
}

// A fake cluster that behaves like cert-manager: on an Issuing condition it
// writes a new certificate with the Certificate's key settings.
func TestCertManagerRenew(t *testing.T) {
	var mu sync.Mutex
	alg, size := "RSA", 2048
	conds := []map[string]any{{"type": "Ready", "status": "True"}}
	newSecret := func(a string, s int) map[string]any {
		var k crypto.Signer
		if a == "ECDSA" {
			k, _ = ecdsa.GenerateKey(map[int]elliptic.Curve{256: elliptic.P256(), 384: elliptic.P384()}[s], rand.Reader)
		} else {
			k, _ = rsa.GenerateKey(rand.Reader, s)
		}
		der, _ := selfSigned(t, k, []string{"shop.example"}, nil)
		return map[string]any{"data": map[string]string{"tls.crt": base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}}
	}
	secret := newSecret("RSA", 2048)
	var patches []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		const cp = "/apis/cert-manager.io/v1/namespaces/shop/certificates/shop-tls"
		switch {
		case r.Method == "GET" && r.URL.Path == cp:
			json.NewEncoder(w).Encode(map[string]any{"spec": map[string]any{"secretName": "shop-tls", "privateKey": map[string]any{"algorithm": alg, "size": size}},
				"status": map[string]any{"conditions": conds}})
		case r.Method == "PATCH" && r.URL.Path == cp:
			b, _ := io.ReadAll(r.Body)
			patches = append(patches, "spec:"+string(b))
			var p struct {
				Spec struct {
					PrivateKey struct {
						Algorithm string `json:"algorithm"`
						Size      int    `json:"size"`
					} `json:"privateKey"`
				} `json:"spec"`
			}
			json.Unmarshal(b, &p)
			alg, size = p.Spec.PrivateKey.Algorithm, p.Spec.PrivateKey.Size
			w.Write([]byte("{}"))
		case r.Method == "PATCH" && r.URL.Path == cp+"/status":
			b, _ := io.ReadAll(r.Body)
			patches = append(patches, "status:"+string(b))
			if r.Header.Get("Content-Type") != "application/merge-patch+json" {
				w.WriteHeader(415)
				return
			}
			secret = newSecret(alg, size) // cert-manager issues
			w.Write([]byte("{}"))
		case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/shop/secrets/shop-tls":
			json.NewEncoder(w).Encode(secret)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	api, err := k8sscan.NewAPI(&k8sscan.Config{Server: srv.URL, CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := RenewCertManager(context.Background(), api, CertManagerOptions{Namespace: "shop", Name: "shop-tls", Algorithm: "ecdsa", Size: 384, Poll: 10 * time.Millisecond, Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Before != "RSA-2048" || res.After != "ECDSA-P384" || !res.SpecChanged || res.Secret != "shop-tls" {
		t.Fatalf("%+v", res)
	}
	if len(patches) != 2 || !strings.Contains(patches[0], `"rotationPolicy":"Always"`) || !strings.Contains(patches[1], `"type":"Ready"`) || !strings.Contains(patches[1], `"Issuing"`) {
		t.Fatalf("patches: %v", patches)
	}
	if _, err := RenewCertManager(context.Background(), api, CertManagerOptions{Namespace: "shop", Name: "nope", Algorithm: "ecdsa", Size: 384}); err == nil || !strings.Contains(err.Error(), "no cert-manager Certificate") {
		t.Fatalf("missing: %v", err)
	}
	if _, err := RenewCertManager(context.Background(), api, CertManagerOptions{Namespace: "shop", Name: "shop-tls", Algorithm: "rsa", Size: 1024}); err == nil {
		t.Fatal("RSA-1024 accepted")
	}
}
