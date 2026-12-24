package cloudscan

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// AzurePermissionsDoc lists the read-only access the Azure inventory needs.
const AzurePermissionsDoc = "Reader on the subscriptions (vaults and application gateways), and on each key vault Key Vault Reader plus list/get on keys and certificates (Key Vault Crypto/Certificates User, or access policy List+Get)"

// AzureConfig selects what to inventory. Vaults found in the subscriptions
// are added to Vaults.
type AzureConfig struct {
	Subscriptions []string
	Vaults        []string // https://NAME.vault.azure.net
	ARMBase       string   // default https://management.azure.com
	ARMToken      TokenFunc
	VaultToken    TokenFunc
	Client        *http.Client
}

// ScanAzure inventories Key Vault keys and certificates and Application
// Gateway TLS policies with read-only REST calls. Failures are recorded per
// call; the rest of the scan continues.
func ScanAzure(ctx context.Context, cfg AzureConfig, o scan.Options) *scan.Result {
	if cfg.ARMBase == "" {
		cfg.ARMBase = "https://management.azure.com"
	}
	c := orDefault(cfg.Client)
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: "azure://" + strings.Join(append(append([]string{}, cfg.Subscriptions...), cfg.Vaults...), ","),
		Started: time.Now().UTC(), Secrecy: o.SecrecyYears, Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	add := func(f *scan.Finding) { res.Add(*f.Finalize(o), algo.RiskNone) }
	seen := func() { res.Summary.Objects++ }
	fail := func(what string, err error) { res.AddError(fmt.Sprintf("%s: %v", what, err)) }

	vaults := append([]string{}, cfg.Vaults...)
	for _, sub := range cfg.Subscriptions {
		base := cfg.ARMBase + "/subscriptions/" + url.PathEscape(sub) + "/providers/"
		next := base + "Microsoft.KeyVault/vaults?api-version=2023-07-01"
		for next != "" {
			if !sameOrigin(cfg.ARMBase, next) {
				fail(sub+" Microsoft.KeyVault/vaults/read", fmt.Errorf("link %q leaves %s; not followed", next, cfg.ARMBase))
				break
			}
			var page struct {
				Value []struct {
					Properties struct {
						VaultURI string `json:"vaultUri"`
					} `json:"properties"`
				} `json:"value"`
				NextLink string `json:"nextLink"`
			}
			if err := getJSON(ctx, c, next, cfg.ARMToken, &page); err != nil {
				fail(sub+" Microsoft.KeyVault/vaults/read", err)
				break
			}
			for _, v := range page.Value {
				vaults = append(vaults, v.Properties.VaultURI)
			}
			next = page.NextLink
		}
		scanAppGateways(ctx, c, cfg, sub, base, add, seen, fail)
	}
	for _, v := range vaults {
		scanVault(ctx, c, cfg, strings.TrimSuffix(v, "/"), add, seen, fail)
	}
	res.Finish()
	return res
}

// keyVaultSuffixes are the DNS suffixes of Key Vault and Managed HSM in the
// Azure clouds. A private endpoint keeps the public name.
var keyVaultSuffixes = []string{
	".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net", ".vault.microsoftazure.de",
	".managedhsm.azure.net", ".managedhsm.azure.cn", ".managedhsm.usgovcloudapi.net",
}

// vaultURLAllowed says whether the Key Vault token may be sent to a vault
// URL: https, on a Key Vault host. A vault URL comes from --vault or from
// the subscription's listing; anything else could hand the token to a
// host that is not Azure. Tests replace it.
var vaultURLAllowed = func(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, s := range keyVaultSuffixes {
		if strings.HasSuffix(h, s) && len(h) > len(s) {
			return true
		}
	}
	return false
}

func vaultName(v string) string {
	u, err := url.Parse(v)
	if err != nil {
		return v
	}
	if h := u.Hostname(); strings.Contains(h, ".vault.") {
		return strings.SplitN(h, ".", 2)[0]
	}
	return strings.Trim(u.Path, "/") // tests and private endpoints
}

// azureKeyAlgorithm maps a JSON Web Key type to a name the classifier knows.
func azureKeyAlgorithm(kty, crv, n string, ops []string) string {
	sign := len(ops) > 0
	for _, op := range ops {
		if op != "sign" && op != "verify" {
			sign = false
		}
	}
	switch strings.TrimSuffix(kty, "-HSM") {
	case "RSA":
		bits := ""
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "=")); err == nil && len(b) > 0 {
			bits = fmt.Sprintf("-%d", len(b)*8)
		}
		if sign {
			return "RSA" + bits + " signature"
		}
		return "RSA" + bits
	case "EC":
		if sign {
			return "ECDSA-" + crv
		}
		return "ECDH-" + crv
	case "oct":
		return "AES-256"
	}
	return kty
}

func scanVault(ctx context.Context, c *http.Client, cfg AzureConfig, vault string, add func(*scan.Finding), seen func(), fail func(string, error)) {
	name := vaultName(vault)
	if u, err := url.Parse(vault); err != nil || !vaultURLAllowed(u) {
		fail(name, fmt.Errorf("not scanned: %q is not a Key Vault URL (https://NAME.vault.azure.net); the token was not sent", vault))
		return
	}
	// Links the vault returns are followed only on the vault's own host.
	follow := func(what, link string) bool {
		if sameOrigin(vault, link) {
			return true
		}
		fail(name+" "+what, fmt.Errorf("link %q leaves the vault; not followed", link))
		return false
	}
	next := vault + "/keys?api-version=7.4"
	for next != "" {
		if !follow("keys/list", next) {
			break
		}
		var page struct {
			Value []struct {
				KID string `json:"kid"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := getJSON(ctx, c, next, cfg.VaultToken, &page); err != nil {
			fail(name+" keys/list", err)
			break
		}
		for _, k := range page.Value {
			seen()
			var key struct {
				Key struct {
					Kty    string   `json:"kty"`
					Crv    string   `json:"crv"`
					N      string   `json:"n"`
					KeyOps []string `json:"key_ops"`
				} `json:"key"`
				Attributes struct {
					Enabled bool `json:"enabled"`
				} `json:"attributes"`
			}
			if !follow("keys/get", k.KID) {
				continue
			}
			if err := getJSON(ctx, c, k.KID+"?api-version=7.4", cfg.VaultToken, &key); err != nil {
				fail(name+" keys/get "+k.KID, err)
				continue
			}
			kname := k.KID[strings.LastIndex(k.KID, "/")+1:]
			a := algo.Classify(azureKeyAlgorithm(key.Key.Kty, key.Key.Crv, key.Key.N, key.Key.KeyOps))
			if a.QuantumVulnerable {
				a.Advice = "Quantum-vulnerable Key Vault key. To wrap data keys, use an AES key (Managed HSM oct-HSM, kms:azure with A256KW); plan signatures' move to ML-DSA when Key Vault offers it."
			}
			add(&scan.Finding{Location: fmt.Sprintf("azure://keyvault/%s/keys/%s", name, kname), Format: FormatKMSKey, Migrate: scan.MigrateManual,
				Algorithms: []algo.Info{a}, Detail: fmt.Sprintf("Key Vault key %s (%s %s), operations %s", kname, key.Key.Kty, key.Key.Crv, strings.Join(key.Key.KeyOps, ",")),
				Labels: map[string]string{"key_type": key.Key.Kty, "enabled": yesNo(key.Attributes.Enabled), "vault": vault, "confidence": "high"}})
		}
		next = page.NextLink
	}
	next = vault + "/certificates?api-version=7.4"
	for next != "" {
		if !follow("certificates/list", next) {
			break
		}
		var page struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := getJSON(ctx, c, next, cfg.VaultToken, &page); err != nil {
			fail(name+" certificates/list", err)
			break
		}
		for _, ce := range page.Value {
			seen()
			var cert struct {
				Policy struct {
					KeyProps struct {
						Kty     string `json:"kty"`
						KeySize int    `json:"key_size"`
						Crv     string `json:"crv"`
					} `json:"key_props"`
				} `json:"policy"`
				Attributes struct {
					Exp int64 `json:"exp"`
				} `json:"attributes"`
			}
			if !follow("certificates/get", ce.ID) {
				continue
			}
			if err := getJSON(ctx, c, ce.ID+"?api-version=7.4", cfg.VaultToken, &cert); err != nil {
				fail(name+" certificates/get "+ce.ID, err)
				continue
			}
			kp := cert.Policy.KeyProps
			alg := "ECDSA-" + kp.Crv
			if strings.HasPrefix(kp.Kty, "RSA") {
				alg = fmt.Sprintf("RSA-%d signature", kp.KeySize)
			}
			cname := ce.ID[strings.LastIndex(ce.ID, "/")+1:]
			f := &scan.Finding{Location: fmt.Sprintf("azure://keyvault/%s/certificates/%s", name, cname), Format: FormatCloudCert, Migrate: scan.MigrateManual,
				Algorithms: []algo.Info{algo.Classify(alg)}, Detail: fmt.Sprintf("Key Vault certificate %s (%s)", cname, alg),
				Labels: map[string]string{"key_type": kp.Kty, "vault": vault, "confidence": "high"}}
			if cert.Attributes.Exp > 0 {
				exp := time.Unix(cert.Attributes.Exp, 0).UTC()
				f.Labels["not_after"] = exp.Format(time.RFC3339)
				if time.Now().After(exp) {
					f.Labels["expired"] = "yes"
					f.Detail += "; expired"
				}
			}
			add(f)
		}
		next = page.NextLink
	}
}

// appGwMinTLS maps a predefined Application Gateway policy to the oldest
// protocol it allows. A gateway without a policy uses AppGwSslPolicy20150501.
var appGwMinTLS = map[string]string{
	"": "TLSv1_0", "AppGwSslPolicy20150501": "TLSv1_0", "AppGwSslPolicy20170401": "TLSv1_1",
	"AppGwSslPolicy20170401S": "TLSv1_2", "AppGwSslPolicy20220101": "TLSv1_2", "AppGwSslPolicy20220101S": "TLSv1_2",
}

func scanAppGateways(ctx context.Context, c *http.Client, cfg AzureConfig, sub, base string, add func(*scan.Finding), seen func(), fail func(string, error)) {
	next := base + "Microsoft.Network/applicationGateways?api-version=2023-09-01"
	for next != "" {
		if !sameOrigin(cfg.ARMBase, next) {
			fail(sub+" Microsoft.Network/applicationGateways/read", fmt.Errorf("link %q leaves %s; not followed", next, cfg.ARMBase))
			return
		}
		var page struct {
			Value []struct {
				Name       string `json:"name"`
				Properties struct {
					SSLPolicy *struct {
						PolicyType         string   `json:"policyType"`
						PolicyName         string   `json:"policyName"`
						MinProtocolVersion string   `json:"minProtocolVersion"`
						CipherSuites       []string `json:"cipherSuites"`
					} `json:"sslPolicy"`
					HTTPListeners []struct {
						Properties struct {
							Protocol string `json:"protocol"`
						} `json:"properties"`
					} `json:"httpListeners"`
				} `json:"properties"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := getJSON(ctx, c, next, cfg.ARMToken, &page); err != nil {
			fail(sub+" Microsoft.Network/applicationGateways/read", err)
			return
		}
		for _, g := range page.Value {
			seen()
			tls := false
			for _, l := range g.Properties.HTTPListeners {
				tls = tls || strings.EqualFold(l.Properties.Protocol, "Https")
			}
			if !tls {
				continue
			}
			policy, minV := "AppGwSslPolicy20150501 (default)", "TLSv1_0"
			var suites []string
			if p := g.Properties.SSLPolicy; p != nil {
				policy = p.PolicyName
				if p.PolicyType == "Custom" || p.PolicyType == "CustomV2" {
					policy, minV, suites = p.PolicyType, p.MinProtocolVersion, p.CipherSuites
				} else if v, ok := appGwMinTLS[p.PolicyName]; ok {
					minV = v
				} else {
					minV = "unknown"
				}
			}
			f := &scan.Finding{Location: fmt.Sprintf("azure://appgw/%s/%s", sub, g.Name), Format: FormatLBListener, Migrate: scan.MigrateManual,
				Algorithms: []algo.Info{classicKex("Application Gateway offers no post-quantum key exchange: recorded traffic can be decrypted later. Front it with a service that does, and confirm with `rewrap scan tls://<host>`.")},
				Detail:     fmt.Sprintf("Application Gateway %s, TLS policy %s (minimum %s)", g.Name, policy, minV),
				Labels:     map[string]string{"ssl_policy": policy, "min_protocol": minV, "pq_key_exchange": "no", "confidence": "medium: from the TLS policy"}}
			switch minV {
			case "TLSv1_0":
				f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.0"), algo.Classify("TLS 1.1"))
			case "TLSv1_1":
				f.Algorithms = append(f.Algorithms, algo.Classify("TLS 1.1"))
			}
			var rsaKex []string
			for _, s := range suites {
				if strings.HasPrefix(s, "TLS_RSA_") {
					rsaKex = append(rsaKex, s)
				}
			}
			if len(rsaKex) > 0 {
				a := algo.Classify("RSA")
				a.Advice = "The policy enables RSA key transport suites: no forward secrecy, quantum-vulnerable."
				f.Algorithms = append(f.Algorithms, a)
				f.Labels["rsa_key_transport"] = strings.Join(rsaKex, ",")
			}
			add(f)
		}
		next = page.NextLink
	}
}
