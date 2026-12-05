package cloudscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// GCPPermissionsDoc lists the read-only access the Google Cloud inventory needs.
const GCPPermissionsDoc = "cloudkms.locations.list, cloudkms.keyRings.list, cloudkms.cryptoKeys.list, compute.sslPolicies.list, compute.targetHttpsProxies.list, compute.targetSslProxies.list, compute.sslCertificates.list (roles/cloudkms.viewer and roles/compute.viewer)"

// GCPConfig selects what to inventory.
type GCPConfig struct {
	Projects    []string
	Locations   []string // KMS locations; default: every location of each project
	KMSBase     string   // default https://cloudkms.googleapis.com
	ComputeBase string   // default https://compute.googleapis.com
	Token       TokenFunc
	Client      *http.Client
}

// ScanGCP inventories Cloud KMS keys, load balancer SSL policies and SSL
// certificates with read-only REST calls.
func ScanGCP(ctx context.Context, cfg GCPConfig, o scan.Options) *scan.Result {
	if cfg.KMSBase == "" {
		cfg.KMSBase = "https://cloudkms.googleapis.com"
	}
	if cfg.ComputeBase == "" {
		cfg.ComputeBase = "https://compute.googleapis.com"
	}
	c := orDefault(cfg.Client)
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: "gcp://" + strings.Join(cfg.Projects, ","), Started: time.Now().UTC(),
		Secrecy: o.SecrecyYears, Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	add := func(f *scan.Finding) { res.Add(*f.Finalize(o), algo.RiskNone) }
	seen := func() { res.Summary.Objects++ }
	fail := func(what string, err error) { res.AddError(fmt.Sprintf("%s: %v", what, err)) }
	for _, p := range cfg.Projects {
		scanGCPKMS(ctx, c, cfg, p, add, seen, fail)
		scanGCPLB(ctx, c, cfg, p, add, seen, fail)
		scanGCPCerts(ctx, c, cfg, p, add, seen, fail)
	}
	res.Finish()
	return res
}

// pages follows nextPageToken.
func pages(ctx context.Context, c *http.Client, base string, token TokenFunc, page func(any) any, each func() string) error {
	next := ""
	for {
		u := base
		if next != "" {
			sep := "?"
			if strings.Contains(u, "?") {
				sep = "&"
			}
			u += sep + "pageToken=" + url.QueryEscape(next)
		}
		if err := getJSON(ctx, c, u, token, page(nil)); err != nil {
			return err
		}
		if next = each(); next == "" {
			return nil
		}
	}
}

// gcpKeyAlgorithm maps a Cloud KMS algorithm to a name the classifier knows.
func gcpKeyAlgorithm(a string) string {
	switch {
	case a == "GOOGLE_SYMMETRIC_ENCRYPTION", strings.HasPrefix(a, "AES_256"):
		return "AES-256-GCM"
	case strings.HasPrefix(a, "AES_128"):
		return "AES-128-GCM"
	case strings.HasPrefix(a, "HMAC_"):
		return "HMAC-" + strings.SplitN(strings.TrimPrefix(a, "HMAC_"), "_", 2)[0]
	case strings.HasPrefix(a, "RSA_SIGN_"), strings.HasPrefix(a, "RSA_DECRYPT_"):
		bits := ""
		for _, part := range strings.Split(a, "_") {
			if part == "2048" || part == "3072" || part == "4096" {
				bits = "-" + part
			}
		}
		if strings.HasPrefix(a, "RSA_SIGN_") {
			return "RSA" + bits + " signature"
		}
		return "RSA" + bits
	case strings.HasPrefix(a, "EC_SIGN_P256"):
		return "ECDSA-P-256"
	case strings.HasPrefix(a, "EC_SIGN_P384"):
		return "ECDSA-P-384"
	case strings.HasPrefix(a, "EC_SIGN_SECP256K1"):
		return "ECDSA-secp256k1"
	case a == "EC_SIGN_ED25519":
		return "Ed25519"
	case strings.Contains(a, "ML_DSA_"):
		return "ML-DSA-" + a[strings.LastIndex(a, "_")+1:]
	case strings.Contains(a, "ML_KEM_"):
		return "ML-KEM-" + a[strings.LastIndex(a, "_")+1:]
	case strings.Contains(a, "SLH_DSA"):
		return "SLH-DSA"
	}
	return a
}

func scanGCPKMS(ctx context.Context, c *http.Client, cfg GCPConfig, project string, add func(*scan.Finding), seen func(), fail func(string, error)) {
	locs := cfg.Locations
	if len(locs) == 0 {
		var page struct {
			Locations []struct {
				LocationID string `json:"locationId"`
			} `json:"locations"`
			NextPageToken string `json:"nextPageToken"`
		}
		err := pages(ctx, c, cfg.KMSBase+"/v1/projects/"+url.PathEscape(project)+"/locations", cfg.Token,
			func(any) any { page.Locations, page.NextPageToken = nil, ""; return &page },
			func() string {
				for _, l := range page.Locations {
					locs = append(locs, l.LocationID)
				}
				return page.NextPageToken
			})
		if err != nil {
			fail(project+" cloudkms.locations.list", err)
			return
		}
	}
	for _, loc := range locs {
		var rings []string
		var rp struct {
			KeyRings []struct {
				Name string `json:"name"`
			} `json:"keyRings"`
			NextPageToken string `json:"nextPageToken"`
		}
		err := pages(ctx, c, fmt.Sprintf("%s/v1/projects/%s/locations/%s/keyRings", cfg.KMSBase, url.PathEscape(project), url.PathEscape(loc)), cfg.Token,
			func(any) any { rp.KeyRings, rp.NextPageToken = nil, ""; return &rp },
			func() string {
				for _, r := range rp.KeyRings {
					rings = append(rings, r.Name)
				}
				return rp.NextPageToken
			})
		if err != nil {
			fail(project+"/"+loc+" cloudkms.keyRings.list", err)
			continue
		}
		for _, ring := range rings {
			var kp struct {
				CryptoKeys []struct {
					Name            string `json:"name"`
					Purpose         string `json:"purpose"`
					VersionTemplate struct {
						Algorithm       string `json:"algorithm"`
						ProtectionLevel string `json:"protectionLevel"`
					} `json:"versionTemplate"`
					Primary *struct {
						Algorithm string `json:"algorithm"`
					} `json:"primary"`
				} `json:"cryptoKeys"`
				NextPageToken string `json:"nextPageToken"`
			}
			err := pages(ctx, c, cfg.KMSBase+"/v1/"+ring+"/cryptoKeys", cfg.Token,
				func(any) any { kp.CryptoKeys, kp.NextPageToken = nil, ""; return &kp },
				func() string {
					for _, k := range kp.CryptoKeys {
						seen()
						alg := k.VersionTemplate.Algorithm
						if k.Primary != nil && k.Primary.Algorithm != "" {
							alg = k.Primary.Algorithm
						}
						a := algo.Classify(gcpKeyAlgorithm(alg))
						if a.QuantumVulnerable {
							a.Advice = "Quantum-vulnerable Cloud KMS key. For encryption use a symmetric or ML-KEM key; for signatures plan a move to ML-DSA (PQ_SIGN_ML_DSA_*) and re-sign what must stay verifiable."
						}
						add(&scan.Finding{Location: "gcp://kms/" + k.Name, Format: FormatKMSKey, Migrate: scan.MigrateManual, Algorithms: []algo.Info{a},
							Detail: fmt.Sprintf("Cloud KMS key, %s, %s", k.Purpose, alg),
							Labels: map[string]string{"purpose": k.Purpose, "algorithm": alg, "protection_level": k.VersionTemplate.ProtectionLevel, "confidence": "high"}})
					}
					return kp.NextPageToken
				})
			if err != nil {
				fail(ring+" cloudkms.cryptoKeys.list", err)
			}
		}
	}
}

type gcpSSLPolicy struct {
	Name           string   `json:"name"`
	MinTLSVersion  string   `json:"minTlsVersion"`
	Profile        string   `json:"profile"`
	CustomFeatures []string `json:"customFeatures"`
}

type gcpProxy struct {
	Name      string `json:"name"`
	SSLPolicy string `json:"sslPolicy"`
}

// gcpProxyFinding judges a target HTTPS or SSL proxy by its SSL policy. A
// proxy without one uses Google's default: COMPATIBLE profile, TLS 1.0.
func gcpProxyFinding(project string, p gcpProxy, policies map[string]gcpSSLPolicy, kind string) *scan.Finding {
	pol := gcpSSLPolicy{Name: "default", MinTLSVersion: "TLS_1_0", Profile: "COMPATIBLE"}
	if p.SSLPolicy != "" {
		name := p.SSLPolicy[strings.LastIndex(p.SSLPolicy, "/")+1:]
		if got, ok := policies[name]; ok {
			pol = got
		} else {
			pol = gcpSSLPolicy{Name: name, MinTLSVersion: "unknown"}
		}
	}
	f := &scan.Finding{Location: fmt.Sprintf("gcp://lb/%s/%s", project, p.Name), Format: FormatLBListener, Migrate: scan.MigrateManual,
		Detail: fmt.Sprintf("%s %s, SSL policy %s (%s, minimum %s)", kind, p.Name, pol.Name, pol.Profile, pol.MinTLSVersion),
		Labels: map[string]string{"ssl_policy": pol.Name, "profile": pol.Profile, "min_tls": pol.MinTLSVersion, "pq_key_exchange": "unknown",
			"confidence": "low: the API does not expose key exchange; confirm with rewrap scan tls://<the load balancer's address>"}}
	a := algo.Classify("TLS 1.2")
	a.Advice = "The Compute API does not say which key exchange clients get: probe the load balancer's address with `rewrap scan tls://` to check for post-quantum key exchange."
	f.Algorithms = append(f.Algorithms, a)
	switch pol.MinTLSVersion {
	case "TLS_1_0":
		f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.0"), algo.Classify("TLS 1.1"))
	case "TLS_1_1":
		f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.1"))
	}
	var rsaKex []string
	switch pol.Profile {
	case "COMPATIBLE":
		rsaKex = []string{"COMPATIBLE profile (TLS_RSA_WITH_* suites)"}
	case "CUSTOM":
		for _, s := range pol.CustomFeatures {
			if strings.HasPrefix(s, "TLS_RSA_") {
				rsaKex = append(rsaKex, s)
			}
		}
	}
	if len(rsaKex) > 0 {
		r := algo.Classify("RSA")
		r.Advice = "The SSL policy allows RSA key transport: no forward secrecy, quantum-vulnerable. Use the RESTRICTED profile or a custom policy without TLS_RSA_* suites."
		f.Algorithms = append(f.Algorithms, r)
		f.Labels["rsa_key_transport"] = strings.Join(rsaKex, ",")
	}
	return f
}

func scanGCPLB(ctx context.Context, c *http.Client, cfg GCPConfig, project string, add func(*scan.Finding), seen func(), fail func(string, error)) {
	base := cfg.ComputeBase + "/compute/v1/projects/" + url.PathEscape(project)
	policies := map[string]gcpSSLPolicy{}
	var pp struct {
		Items         []gcpSSLPolicy `json:"items"`
		NextPageToken string         `json:"nextPageToken"`
	}
	if err := pages(ctx, c, base+"/global/sslPolicies", cfg.Token, func(any) any { pp.Items, pp.NextPageToken = nil, ""; return &pp },
		func() string {
			for _, p := range pp.Items {
				policies[p.Name] = p
			}
			return pp.NextPageToken
		}); err != nil {
		fail(project+" compute.sslPolicies.list", err)
	}
	var hp struct {
		Items map[string]struct {
			TargetHTTPSProxies []gcpProxy `json:"targetHttpsProxies"`
		} `json:"items"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := pages(ctx, c, base+"/aggregated/targetHttpsProxies", cfg.Token, func(any) any { hp.Items, hp.NextPageToken = nil, ""; return &hp },
		func() string {
			scopes := make([]string, 0, len(hp.Items))
			for s := range hp.Items {
				scopes = append(scopes, s)
			}
			sort.Strings(scopes)
			for _, s := range scopes {
				for _, p := range hp.Items[s].TargetHTTPSProxies {
					seen()
					add(gcpProxyFinding(project, p, policies, "HTTPS load balancer proxy"))
				}
			}
			return hp.NextPageToken
		}); err != nil {
		fail(project+" compute.targetHttpsProxies.list", err)
	}
	var sp struct {
		Items         []gcpProxy `json:"items"`
		NextPageToken string     `json:"nextPageToken"`
	}
	if err := pages(ctx, c, base+"/global/targetSslProxies", cfg.Token, func(any) any { sp.Items, sp.NextPageToken = nil, ""; return &sp },
		func() string {
			for _, p := range sp.Items {
				seen()
				add(gcpProxyFinding(project, p, policies, "SSL proxy load balancer"))
			}
			return sp.NextPageToken
		}); err != nil {
		fail(project+" compute.targetSslProxies.list", err)
	}
}

// certAlgorithmOf names a certificate's public key for the classifier.
func certAlgorithmOf(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d signature", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func scanGCPCerts(ctx context.Context, c *http.Client, cfg GCPConfig, project string, add func(*scan.Finding), seen func(), fail func(string, error)) {
	var cp struct {
		Items map[string]struct {
			SSLCertificates []struct {
				Name        string `json:"name"`
				Type        string `json:"type"`
				Certificate string `json:"certificate"`
			} `json:"sslCertificates"`
		} `json:"items"`
		NextPageToken string `json:"nextPageToken"`
	}
	base := cfg.ComputeBase + "/compute/v1/projects/" + url.PathEscape(project) + "/aggregated/sslCertificates"
	if err := pages(ctx, c, base, cfg.Token, func(any) any { cp.Items, cp.NextPageToken = nil, ""; return &cp },
		func() string {
			for _, scope := range cp.Items {
				for _, ce := range scope.SSLCertificates {
					seen()
					f := &scan.Finding{Location: fmt.Sprintf("gcp://certificate/%s/%s", project, ce.Name), Format: FormatCloudCert, Migrate: scan.MigrateManual,
						Labels: map[string]string{"type": ce.Type, "confidence": "high"}}
					b, _ := pem.Decode([]byte(ce.Certificate))
					var cert *x509.Certificate
					if b != nil {
						cert, _ = x509.ParseCertificate(b.Bytes)
					}
					if cert == nil {
						f.Detail = "SSL certificate (not yet issued or unreadable)"
						f.Labels["confidence"] = "low"
						f.Algorithms = []algo.Info{algo.Classify("unknown")}
						add(f)
						continue
					}
					alg := certAlgorithmOf(cert)
					f.Algorithms = []algo.Info{algo.Classify(alg)}
					f.Detail = fmt.Sprintf("SSL certificate %s (%s), expires %s", ce.Name, alg, cert.NotAfter.UTC().Format("2006-01-02"))
					f.Labels["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
					if time.Now().After(cert.NotAfter) {
						f.Labels["expired"] = "yes"
					}
					add(f)
				}
			}
			return cp.NextPageToken
		}); err != nil {
		fail(project+" compute.sslCertificates.list", err)
	}
}
