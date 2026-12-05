package cloudscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func gcpFake(t *testing.T) *httptest.Server {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	mux := http.NewServeMux()
	reply := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer gtok" {
				http.Error(w, "denied", 403)
				return
			}
			json.NewEncoder(w).Encode(v)
		})
	}
	reply("/v1/projects/p1/locations", map[string]any{"locations": []any{map[string]any{"locationId": "global"}}})
	reply("/v1/projects/p1/locations/global/keyRings", map[string]any{"keyRings": []any{map[string]any{"name": "projects/p1/locations/global/keyRings/r1"}}})
	reply("/v1/projects/p1/locations/global/keyRings/r1/cryptoKeys", map[string]any{"cryptoKeys": []any{
		map[string]any{"name": "projects/p1/locations/global/keyRings/r1/cryptoKeys/sym", "purpose": "ENCRYPT_DECRYPT", "versionTemplate": map[string]any{"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}},
		map[string]any{"name": "projects/p1/locations/global/keyRings/r1/cryptoKeys/rsa", "purpose": "ASYMMETRIC_DECRYPT", "versionTemplate": map[string]any{"algorithm": "RSA_DECRYPT_OAEP_3072_SHA256"}},
		map[string]any{"name": "projects/p1/locations/global/keyRings/r1/cryptoKeys/ec", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": map[string]any{"algorithm": "EC_SIGN_P384_SHA384"}},
		map[string]any{"name": "projects/p1/locations/global/keyRings/r1/cryptoKeys/mldsa", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": map[string]any{"algorithm": "PQ_SIGN_ML_DSA_65"}},
	}})
	reply("/compute/v1/projects/p1/global/sslPolicies", map[string]any{"items": []any{
		map[string]any{"name": "strict", "minTlsVersion": "TLS_1_2", "profile": "RESTRICTED"},
		map[string]any{"name": "custom", "minTlsVersion": "TLS_1_1", "profile": "CUSTOM", "customFeatures": []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"}},
	}})
	reply("/compute/v1/projects/p1/aggregated/targetHttpsProxies", map[string]any{"items": map[string]any{
		"global": map[string]any{"targetHttpsProxies": []any{
			map[string]any{"name": "web-default"},
			map[string]any{"name": "web-strict", "sslPolicy": "https://compute.googleapis.com/compute/v1/projects/p1/global/sslPolicies/strict"},
		}},
		"regions/us-east1": map[string]any{"warning": map[string]any{"code": "NO_RESULTS_ON_PAGE"}},
	}})
	reply("/compute/v1/projects/p1/global/targetSslProxies", map[string]any{"items": []any{
		map[string]any{"name": "tcp-custom", "sslPolicy": "projects/p1/global/sslPolicies/custom"},
	}})
	reply("/compute/v1/projects/p1/aggregated/sslCertificates", map[string]any{"items": map[string]any{
		"global": map[string]any{"sslCertificates": []any{map[string]any{"name": "web-cert", "type": "SELF_MANAGED", "certificate": certPEM}}},
	}})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestGCP(t *testing.T) {
	srv := gcpFake(t)
	cfg := GCPConfig{Projects: []string{"p1"}, KMSBase: srv.URL, ComputeBase: srv.URL, Client: srv.Client(),
		Token: func(context.Context) (string, error) { return "gtok", nil }}
	res := ScanGCP(context.Background(), cfg, scan.Options{SecrecyYears: 10})
	by := map[string]scan.Finding{}
	for _, f := range res.Findings {
		by[f.Location] = f
	}
	has := func(f scan.Finding, n string) bool {
		for _, a := range f.Algorithms {
			if a.Name == n {
				return true
			}
		}
		return false
	}
	kms := "gcp://kms/projects/p1/locations/global/keyRings/r1/cryptoKeys/"
	if f := by[kms+"sym"]; f.QuantumVulnerable || f.Risk != algo.RiskNone {
		t.Errorf("symmetric key: %+v", f)
	}
	if f := by[kms+"rsa"]; !f.QuantumVulnerable || f.Risk != algo.RiskCritical {
		t.Errorf("RSA decrypt key: %+v", f)
	}
	if f := by[kms+"ec"]; !f.QuantumVulnerable || !has(f, "ECDSA-P-384") {
		t.Errorf("EC signing key: %+v", f)
	}
	if f, ok := by[kms+"mldsa"]; !ok || f.QuantumVulnerable {
		t.Errorf("ML-DSA key: %+v", f)
	}
	if f := by["gcp://lb/p1/web-default"]; !has(f, "TLS 1.0") || !has(f, "TLS 1.1") || f.Labels["rsa_key_transport"] == "" || f.Labels["pq_key_exchange"] != "unknown" {
		t.Errorf("default SSL policy (COMPATIBLE, TLS 1.0): %+v", f)
	}
	if f := by["gcp://lb/p1/web-strict"]; has(f, "TLS 1.0") || has(f, "TLS 1.1") || f.Labels["rsa_key_transport"] != "" {
		t.Errorf("RESTRICTED TLS 1.2 policy: %+v", f)
	}
	if f := by["gcp://lb/p1/tcp-custom"]; !has(f, "TLS 1.1") || has(f, "TLS 1.0") || f.Labels["rsa_key_transport"] != "TLS_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("custom policy on SSL proxy: %+v", f)
	}
	if f := by["gcp://certificate/p1/web-cert"]; !f.QuantumVulnerable || !has(f, "ECDSA-P-256") {
		t.Errorf("certificate: %+v", f)
	}
	if len(res.ErrorList) != 0 {
		t.Errorf("errors: %v", res.ErrorList)
	}
}
