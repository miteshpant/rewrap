// SPDX-License-Identifier: FSL-1.1-ALv2

package k8sscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func selfSigned(t *testing.T, key any, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example.com"}, DNSNames: []string{"shop.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// fakeAPI serves a small cluster. Secrets come in two pages; the token is
// required; secret values must never come back in findings.
func fakeAPI(t *testing.T, token string, withCRDs bool) *httptest.Server {
	t.Helper()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaCert := selfSigned(t, rk, &rk.PublicKey)
	ecCert := selfSigned(t, ek, &ek.PublicKey)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ek)
	ecKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	page1 := map[string]any{"metadata": map[string]any{"continue": "next"}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "shop-tls", "namespace": "shop"}, "type": "kubernetes.io/tls",
			"data": map[string]string{"tls.crt": b64(rsaCert), "tls.key": b64([]byte("not really a key"))}},
		map[string]any{"metadata": map[string]any{"name": "default-token", "namespace": "shop"}, "type": "kubernetes.io/service-account-token",
			"data": map[string]string{"ca.crt": b64(rsaCert)}},
	}}
	page2 := map[string]any{"metadata": map[string]any{}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "api-signing", "namespace": "payments"}, "type": "Opaque",
			"data": map[string]string{"signing.pem": b64(ecKey), "README": b64([]byte("hello"))}},
		map[string]any{"metadata": map[string]any{"name": "admin-tls", "namespace": "payments"}, "type": "kubernetes.io/tls",
			"data": map[string]string{"tls.crt": b64(ecCert)}},
		map[string]any{"metadata": map[string]any{"name": "sh.helm.release.v1.x.v1", "namespace": "payments"}, "type": "helm.sh/release.v1",
			"data": map[string]string{"release": b64(rsaCert)}},
	}}
	ingresses := map[string]any{"metadata": map[string]any{}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "shop", "namespace": "shop"},
			"spec": map[string]any{"tls": []any{map[string]any{"hosts": []string{"shop.example.com"}, "secretName": "shop-tls"}}}},
		map[string]any{"metadata": map[string]any{"name": "legacy", "namespace": "shop"},
			"spec": map[string]any{"rules": []any{map[string]any{"host": "old.example.com"}}}},
		map[string]any{"metadata": map[string]any{"name": "missing", "namespace": "shop"},
			"spec": map[string]any{"tls": []any{map[string]any{"hosts": []string{"x.example.com"}, "secretName": "gone"}}}},
	}}
	certs := map[string]any{"metadata": map[string]any{}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "shop", "namespace": "shop"},
			"spec": map[string]any{"secretName": "shop-tls", "dnsNames": []string{"shop.example.com"}, "issuerRef": map[string]string{"kind": "ClusterIssuer", "name": "letsencrypt"}}},
		map[string]any{"metadata": map[string]any{"name": "admin", "namespace": "payments"},
			"spec": map[string]any{"secretName": "admin-tls", "issuerRef": map[string]string{"kind": "Issuer", "name": "internal-ca"},
				"privateKey": map[string]any{"algorithm": "ECDSA", "size": 384, "rotationPolicy": "Always"}}},
	}}
	peer := map[string]any{"metadata": map[string]any{}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "default", "namespace": "istio-system"}, "spec": map[string]any{"mtls": map[string]string{"mode": "STRICT"}}},
		map[string]any{"metadata": map[string]any{"name": "legacy", "namespace": "shop"}, "spec": map[string]any{"mtls": map[string]string{"mode": "PERMISSIVE"}}},
	}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("%s %s: the scanner must only read", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"message": "Unauthorized"})
			return
		}
		var out any
		switch r.URL.Path {
		case "/api/v1/secrets":
			out = page1
			if r.URL.Query().Get("continue") == "next" {
				out = page2
			}
		case "/api/v1/namespaces/payments/secrets":
			out = page2
		case "/apis/networking.k8s.io/v1/ingresses":
			out = ingresses
		case "/apis/networking.k8s.io/v1/namespaces/payments/ingresses":
			out = map[string]any{"items": []any{}}
		case "/apis/cert-manager.io/v1/certificates":
			if withCRDs {
				out = certs
			}
		case "/apis/security.istio.io/v1/peerauthentications":
			if withCRDs {
				out = peer
			}
		}
		if out == nil {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func serverCA(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func byLoc(res *scan.Result) map[string]scan.Finding {
	m := map[string]scan.Finding{}
	for _, f := range res.Findings {
		m[f.Location] = f
	}
	return m
}

func TestScanCluster(t *testing.T) {
	srv := fakeAPI(t, "tok", true)
	res := Scan(context.Background(), &Config{Name: "prod", Server: srv.URL, CA: serverCA(srv), Token: "tok"}, Options{Options: scan.Options{SecrecyYears: 10}})
	if len(res.ErrorList) != 0 {
		t.Fatalf("errors: %v", res.ErrorList)
	}
	// TR-11: riskiest first, as every other scan, with a score.
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i].Risk > res.Findings[i-1].Risk {
			t.Fatalf("finding %d (%s, %v) after a less risky one (%v)", i, res.Findings[i].Location, res.Findings[i].Risk, res.Findings[i-1].Risk)
		}
	}
	if res.Assessment == "" || res.Finished.IsZero() {
		t.Fatalf("result not finished: assessment %q", res.Assessment)
	}
	f := byLoc(res)
	shop := f["k8s://prod/shop/secret/shop-tls/tls.crt"]
	if shop.Format != scan.FormatCertificate || !shop.QuantumVulnerable || shop.Labels["secret_type"] != "kubernetes.io/tls" {
		t.Fatalf("TLS secret: %+v", shop)
	}
	if _, ok := f["k8s://prod/shop/secret/shop-tls/tls.key"]; ok {
		t.Fatal("a value that is not a key was reported")
	}
	if k := f["k8s://prod/payments/secret/api-signing/signing.pem"]; k.Format != scan.FormatPrivateKey || !k.QuantumVulnerable {
		t.Fatalf("key in an opaque secret: %+v", k)
	}
	for loc := range f {
		if strings.Contains(loc, "default-token") || strings.Contains(loc, "helm.release") {
			t.Fatalf("skipped secret type reported: %s", loc)
		}
	}
	ing := f["k8s://prod/shop/ingress/shop"]
	if ing.Format != FormatIngressTLS || !ing.QuantumVulnerable || !strings.Contains(ing.Detail, "shop-tls") || ing.Labels["hosts"] != "shop.example.com" {
		t.Fatalf("ingress: %+v", ing)
	}
	if p := f["k8s://prod/shop/ingress/legacy"]; p.Format != FormatIngressPlain || p.Risk != algo.RiskMedium || !strings.Contains(p.Detail, "old.example.com") {
		t.Fatalf("plain ingress: %+v", p)
	}
	if m := f["k8s://prod/shop/ingress/missing"]; m.Risk != algo.RiskLow || !strings.Contains(m.Detail, "no readable certificate") {
		t.Fatalf("ingress with a missing secret: %+v", m)
	}
	cm := f["k8s://prod/shop/certificate/shop"]
	if cm.Format != FormatCertManager || cm.Algorithms[0].Name != "RSA-2048" || !cm.QuantumVulnerable || cm.Labels["key_rotation"] == "" {
		t.Fatalf("cert-manager default: %+v", cm)
	}
	if ec := f["k8s://prod/payments/certificate/admin"]; ec.Algorithms[0].Name != "ECDSA-P384" || ec.Labels["key_rotation"] != "" {
		t.Fatalf("cert-manager ECDSA: %+v", ec)
	}
	if pa := f["k8s://prod/shop/peerauthentication/legacy"]; pa.Risk != algo.RiskMedium || pa.Labels["mode"] != "PERMISSIVE" {
		t.Fatalf("permissive mTLS: %+v", pa)
	}
	if pa := f["k8s://prod/istio-system/peerauthentication/default"]; pa.Risk != algo.RiskNone {
		t.Fatalf("strict mTLS: %+v", pa)
	}
	// No secret value appears anywhere in the result.
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "not really a key") || strings.Contains(string(b), "BEGIN") || strings.Contains(string(b), "hello") {
		t.Fatal("a secret value leaked into the result")
	}
	if res.Source != "k8s://prod" || res.Summary.Objects < 8 {
		t.Fatalf("result: %s %d objects", res.Source, res.Summary.Objects)
	}
}

func TestScanNamespacesAndMissingCRDs(t *testing.T) {
	srv := fakeAPI(t, "tok", false)
	res := Scan(context.Background(), &Config{Name: "dev", Server: srv.URL, CA: serverCA(srv), Token: "tok"}, Options{Namespaces: []string{"payments"}})
	if len(res.ErrorList) != 0 {
		t.Fatalf("a missing CRD is not an error: %v", res.ErrorList)
	}
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.Location, "k8s://dev/payments/") {
			t.Fatalf("outside the namespace: %s", f.Location)
		}
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	// A wrong token is reported per API, not as a crash.
	res = Scan(context.Background(), &Config{Name: "dev", Server: srv.URL, CA: serverCA(srv), Token: "wrong"}, Options{})
	if len(res.ErrorList) == 0 || !strings.Contains(res.ErrorList[0], "401") {
		t.Fatalf("unauthorized: %v", res.ErrorList)
	}
}

func TestParseKubeconfigAndExecPlugin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the plugin is a shell script")
	}
	srv := fakeAPI(t, "from-plugin", true)
	dir := t.TempDir()
	plugin := filepath.Join(dir, "get-token")
	os.WriteFile(plugin, []byte("#!/bin/sh\necho '{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"from-plugin\"}}'\n"), 0o755)
	kc := fmt.Sprintf(`{"current-context":"eks","contexts":[{"name":"eks","context":{"cluster":"c1","user":"u1"}},{"name":"other","context":{"cluster":"c1","user":"u2"}}],
"clusters":[{"name":"c1","cluster":{"server":%q,"certificate-authority-data":%q}}],
"users":[{"name":"u1","user":{"exec":{"apiVersion":"client.authentication.k8s.io/v1","command":%q}}},{"name":"u2","user":{"token":"static"}}]}`,
		srv.URL, b64(serverCA(srv)), plugin)
	cfg, err := ParseKubeconfig([]byte(kc), "")
	if err != nil || cfg.Name != "eks" || cfg.Exec == nil {
		t.Fatalf("parse: %+v %v", cfg, err)
	}
	res := Scan(context.Background(), cfg, Options{})
	if len(res.ErrorList) != 0 || len(res.Findings) == 0 {
		t.Fatalf("scan with the plugin's token: %v", res.ErrorList)
	}
	other, err := ParseKubeconfig([]byte(kc), "other")
	if err != nil || other.Token != "static" {
		t.Fatalf("named context: %+v %v", other, err)
	}
	if _, err := ParseKubeconfig([]byte(kc), "nope"); err == nil {
		t.Fatal("unknown context accepted")
	}
	if _, err := ParseKubeconfig([]byte(`{"current-context":"g","contexts":[{"name":"g","context":{"cluster":"c","user":"u"}}],"clusters":[{"name":"c","cluster":{"server":"https://x"}}],"users":[{"name":"u","user":{"auth-provider":{"name":"gcp"}}}]}`), ""); err == nil || !strings.Contains(err.Error(), "auth-provider") {
		t.Fatalf("auth-provider: %v", err)
	}
}

func TestCertManagerAlgorithm(t *testing.T) {
	for in, want := range map[[2]any]string{{"", 0}: "RSA-2048", {"RSA", 4096}: "RSA-4096", {"ECDSA", 0}: "ECDSA-P256", {"Ed25519", 0}: "Ed25519"} {
		if got := certManagerAlgorithm(in[0].(string), in[1].(int)); got != want {
			t.Errorf("%v: %s, want %s", in, got, want)
		}
	}
	if !algo.Classify("ECDSA-P384").QuantumVulnerable || !algo.Classify("Ed25519").QuantumVulnerable {
		t.Fatal("classical signature algorithms must be quantum-vulnerable")
	}
}

// An API server that repeats a continue token used to make the scan list
// forever; one that never stops paging is cut off.
func TestListStopsOnRepeatedContinueToken(t *testing.T) {
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		cont := "same"
		if r.URL.Path == "/apis/networking.k8s.io/v1/ingresses" {
			cont = fmt.Sprintf("tok-%d", n) // always new
		}
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"continue": cont}, "items": []any{}})
	}))
	defer srv.Close()
	old := maxListPages
	maxListPages = 50
	defer func() { maxListPages = old }()
	done := make(chan *scan.Result, 1)
	go func() {
		done <- Scan(context.Background(), &Config{Name: "loop", Server: srv.URL, CA: serverCA(srv), Token: "tok"}, Options{})
	}()
	select {
	case res := <-done:
		joined := strings.Join(res.ErrorList, "\n")
		if !strings.Contains(joined, "continue token") || !strings.Contains(joined, "stopped after 50 pages") {
			t.Fatalf("errors: %v", res.ErrorList)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan did not finish: continue-token loop")
	}
}
