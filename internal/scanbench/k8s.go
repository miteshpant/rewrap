// SPDX-License-Identifier: FSL-1.1-ALv2

package scanbench

import (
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
)

// The Kubernetes category: a cluster API served in-process with labelled
// objects, including look-alikes that must not be reported. Each Sample's
// Path is the location the scanner should (or must not) report.

// K8sCluster serves the labelled cluster and returns how to reach it.
func K8sCluster() (*k8sscan.Config, []Sample, func(), error) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	selfSigned := func(key, pub any) []byte {
		t := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "bench.example.com"}, DNSNames: []string{"bench.example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, t, t, pub, key)
		return der
	}
	rsaCertDER, ecCertDER := selfSigned(rk, &rk.PublicKey), selfSigned(ek, &ek.PublicKey)
	rsaCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rsaCertDER})
	ecCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecCertDER})
	rsaKeyDER, _ := x509.MarshalPKCS8PrivateKey(rk)
	rsaKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaKeyDER})
	ecKeyDER, _ := x509.MarshalECPrivateKey(ek)
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	const base = "k8s://bench"
	const cat = "Kubernetes"
	var samples []Sample
	pos := func(loc, format string, qv bool, note string) {
		samples = append(samples, Sample{Path: loc, Category: cat, Format: format, QuantumVulnerable: qv, Note: note})
	}
	neg := func(loc, note string) {
		samples = append(samples, Sample{Path: loc, Category: cat, Negative: true, Note: note})
	}

	type obj = map[string]any
	secret := func(ns, name, typ string, data map[string][]byte) obj {
		d := map[string]string{}
		for k, v := range data {
			d[k] = enc(v)
		}
		return obj{"metadata": obj{"name": name, "namespace": ns}, "type": typ, "data": d}
	}
	secrets := []any{
		secret("web", "web-tls", "kubernetes.io/tls", map[string][]byte{"tls.crt": rsaCert, "tls.key": rsaKey}),
		secret("web", "ec-tls", "kubernetes.io/tls", map[string][]byte{"tls.crt": ecCert}),
		secret("pay", "der-key", "Opaque", map[string][]byte{"key.der": ecKeyDER}),
		secret("pay", "der-cert", "Opaque", map[string][]byte{"ca.der": rsaCertDER}),
		secret("pay", "app-config", "Opaque", map[string][]byte{"DATABASE_URL": []byte("postgres://app@db:5432/app"), "API_TOKEN": []byte("sk_" + "live_" + strings.Repeat("0123456789abcdef", 2)) /* fake, split so secret scanners skip it */}),
		secret("pay", "random-bytes", "Opaque", map[string][]byte{"salt": rsaKeyDER[40:72]}),
		secret("kube-system", "default-token", "kubernetes.io/service-account-token", map[string][]byte{"ca.crt": rsaCert, "token": []byte("eyJhbGciOiJSUzI1NiJ9.e30.sig")}),
		secret("pay", "sh.helm.release.v1.pay.v3", "helm.sh/release.v1", map[string][]byte{"release": rsaCert}),
		secret("pay", "registry", "kubernetes.io/dockerconfigjson", map[string][]byte{".dockerconfigjson": []byte(`{"auths":{"r.example.com":{"auth":"dXNlcjpwYXNz"}}}`)}),
	}
	pos(base+"/web/secret/web-tls/tls.crt", fCert, true, "TLS secret, RSA certificate")
	pos(base+"/web/secret/web-tls/tls.key", fPrivateKey, true, "TLS secret, RSA key")
	pos(base+"/web/secret/ec-tls/tls.crt", fCert, true, "TLS secret, ECDSA certificate")
	pos(base+"/pay/secret/der-key/key.der", fPrivateKey, true, "DER EC key in an Opaque secret")
	pos(base+"/pay/secret/der-cert/ca.der", fCert, true, "DER certificate in an Opaque secret")
	neg(base+"/pay/secret/app-config/DATABASE_URL", "connection string")
	neg(base+"/pay/secret/app-config/API_TOKEN", "API token")
	neg(base+"/pay/secret/random-bytes/salt", "32 random bytes")
	neg(base+"/kube-system/secret/default-token/ca.crt", "service account token secret (skipped)")
	neg(base+"/pay/secret/sh.helm.release.v1.pay.v3/release", "Helm release payload (skipped)")
	neg(base+"/pay/secret/registry/.dockerconfigjson", "registry credentials (skipped)")

	ingresses := []any{
		obj{"metadata": obj{"name": "web", "namespace": "web"}, "spec": obj{"tls": []any{obj{"hosts": []string{"bench.example.com"}, "secretName": "web-tls"}}}},
		obj{"metadata": obj{"name": "plain", "namespace": "web"}, "spec": obj{"rules": []any{obj{"host": "old.example.com"}}}},
	}
	pos(base+"/web/ingress/web", k8sscan.FormatIngressTLS, true, "Ingress served with an RSA certificate")
	pos(base+"/web/ingress/plain", k8sscan.FormatIngressPlain, false, "Ingress without TLS")

	certs := []any{
		obj{"metadata": obj{"name": "web", "namespace": "web"}, "spec": obj{"secretName": "web-tls", "issuerRef": obj{"kind": "ClusterIssuer", "name": "acme"}}},
		obj{"metadata": obj{"name": "ec", "namespace": "web"}, "spec": obj{"secretName": "ec-tls", "issuerRef": obj{"kind": "Issuer", "name": "ca"}, "privateKey": obj{"algorithm": "ECDSA", "size": 384}}},
	}
	pos(base+"/web/certificate/web", k8sscan.FormatCertManager, true, "cert-manager default key (RSA 2048)")
	pos(base+"/web/certificate/ec", k8sscan.FormatCertManager, true, "cert-manager ECDSA P-384")

	peers := []any{
		obj{"metadata": obj{"name": "default", "namespace": "istio-system"}, "spec": obj{"mtls": obj{"mode": "STRICT"}}},
		obj{"metadata": obj{"name": "legacy", "namespace": "web"}, "spec": obj{"mtls": obj{"mode": "DISABLE"}}},
	}
	pos(base+"/istio-system/peerauthentication/default", k8sscan.FormatMeshPolicy, false, "mesh-wide strict mutual TLS")
	pos(base+"/web/peerauthentication/legacy", k8sscan.FormatMeshPolicy, false, "mutual TLS disabled")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var items []any
		switch r.URL.Path {
		case "/api/v1/secrets":
			items = secrets
		case "/apis/networking.k8s.io/v1/ingresses":
			items = ingresses
		case "/apis/cert-manager.io/v1/certificates":
			items = certs
		case "/apis/security.istio.io/v1/peerauthentications":
			items = peers
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(obj{"items": items, "metadata": obj{}})
	}))
	srv.Listener, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, nil, err
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return &k8sscan.Config{Name: "bench", Server: srv.URL, CA: ca}, samples, srv.Close, nil
}
