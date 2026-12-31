// SPDX-License-Identifier: FSL-1.1-ALv2

package k8sscan

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats of findings that are about Kubernetes objects rather than the
// bytes in them.
const (
	FormatIngressTLS   = "Kubernetes Ingress TLS"
	FormatIngressPlain = "Kubernetes Ingress without TLS"
	FormatCertManager  = "cert-manager Certificate"
	FormatMeshPolicy   = "Istio mutual TLS policy"
)

// PermissionsDoc is the read-only access a scan needs.
const PermissionsDoc = "get and list on secrets, ingresses (networking.k8s.io), certificates (cert-manager.io) and peerauthentications (security.istio.io), cluster-wide or in the namespaces scanned; see docs/kubernetes.md for a ClusterRole"

// Options select what to scan.
type Options struct {
	scan.Options
	Namespaces []string // empty: every namespace
}

// Secrets of these types hold no keys or certificates worth inventorying,
// or hold them in a form that is not ours to read (Helm release payloads).
var skipSecretTypes = map[string]bool{
	"kubernetes.io/service-account-token": true,
	"bootstrap.kubernetes.io/token":       true,
	"helm.sh/release.v1":                  true,
	"kubernetes.io/dockerconfigjson":      true,
	"kubernetes.io/dockercfg":             true,
	"kubernetes.io/basic-auth":            true,
}

type meta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

type list[T any] struct {
	Items    []T `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

// maxListPages bounds how many pages one list may take (500 items each).
var maxListPages = 10000

// listAll pages through a list endpoint. A server that hands back a
// continue token it already gave (by mistake, or a hostile one) would make
// this loop forever; that, and more than maxListPages pages, is an error.
func listAll[T any](ctx context.Context, c *client, path string) ([]T, error) {
	var all []T
	cont := ""
	seen := map[string]bool{}
	for pages := 0; ; pages++ {
		if pages >= maxListPages {
			return all, fmt.Errorf("stopped after %d pages", maxListPages)
		}
		if err := ctx.Err(); err != nil {
			return all, err
		}
		p := path + "?limit=500"
		if cont != "" {
			p += "&continue=" + url.QueryEscape(cont)
		}
		var page list[T]
		if err := c.get(ctx, p, &page); err != nil {
			return all, err
		}
		all = append(all, page.Items...)
		if page.Metadata.Continue == "" {
			return all, nil
		}
		if seen[page.Metadata.Continue] {
			return all, errors.New("the API server returned a continue token it had already given; stopped to avoid listing forever")
		}
		seen[page.Metadata.Continue] = true
		cont = page.Metadata.Continue
	}
}

// Scan inventories a cluster. Errors are recorded per API (a CRD that is
// not installed is skipped silently); the rest of the scan continues.
func Scan(ctx context.Context, cfg *Config, o Options) *scan.Result {
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: "k8s://" + cfg.Name, Started: time.Now().UTC(), Secrecy: o.SecrecyYears,
		Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	// Finish sorts the findings riskiest first, as other scans are (TR-11),
	// and computes the assessment and score.
	defer res.Finish()
	c, err := newClient(cfg)
	if err != nil {
		res.AddError(err.Error())
		return res
	}
	base := "k8s://" + cfg.Name
	add := func(f *scan.Finding) { res.Add(*f.Finalize(o.Options), algo.RiskNone) }
	fail := func(what string, err error) { res.AddError(fmt.Sprintf("%s: %v", what, err)) }
	paths := func(group, resource string) []string {
		prefix := "/api/v1"
		if group != "" {
			prefix = "/apis/" + group
		}
		if len(o.Namespaces) == 0 {
			return []string{prefix + "/" + resource}
		}
		var ps []string
		for _, ns := range o.Namespaces {
			ps = append(ps, prefix+"/namespaces/"+url.PathEscape(ns)+"/"+resource)
		}
		return ps
	}

	// Secrets: every value is run through the file detectors, so TLS
	// secrets, PEM and DER keys, keystores and encrypted blobs are found
	// as on disk. Only the finding is kept, never the value.
	type secret struct {
		Metadata meta              `json:"metadata"`
		Type     string            `json:"type"`
		Data     map[string]string `json:"data"`
	}
	certOf := map[string]*scan.Finding{} // namespace/name → its certificate finding
	for _, p := range paths("", "secrets") {
		items, err := listAll[secret](ctx, c, p)
		if err != nil {
			fail("list secrets", err)
			continue
		}
		for _, s := range items {
			if skipSecretTypes[s.Type] {
				continue
			}
			keys := make([]string, 0, len(s.Data))
			for k := range s.Data {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				res.Summary.Objects++
				b, err := base64.StdEncoding.DecodeString(s.Data[k])
				if err != nil || len(b) == 0 {
					continue
				}
				f := scan.Detect(k, b, o.Options)
				if f == nil {
					continue
				}
				f.Location = fmt.Sprintf("%s/%s/secret/%s/%s", base, s.Metadata.Namespace, s.Metadata.Name, k)
				f.Size = 0
				label(f, "namespace", s.Metadata.Namespace)
				label(f, "secret_type", s.Type)
				add(f)
				if f.Format == scan.FormatCertificate && (k == "tls.crt" || certOf[s.Metadata.Namespace+"/"+s.Metadata.Name] == nil) {
					cp := *f
					certOf[s.Metadata.Namespace+"/"+s.Metadata.Name] = &cp
				}
			}
		}
	}

	// Ingress TLS: which hosts are served with which certificate, and which
	// Ingresses serve none at all.
	type ingress struct {
		Metadata meta `json:"metadata"`
		Spec     struct {
			TLS []struct {
				Hosts      []string `json:"hosts"`
				SecretName string   `json:"secretName"`
			} `json:"tls"`
			Rules []struct {
				Host string `json:"host"`
			} `json:"rules"`
		} `json:"spec"`
	}
	for _, p := range paths("networking.k8s.io/v1", "ingresses") {
		items, err := listAll[ingress](ctx, c, p)
		if err != nil {
			fail("list ingresses", err)
			continue
		}
		for _, in := range items {
			res.Summary.Objects++
			loc := fmt.Sprintf("%s/%s/ingress/%s", base, in.Metadata.Namespace, in.Metadata.Name)
			if len(in.Spec.TLS) == 0 {
				var hosts []string
				for _, r := range in.Spec.Rules {
					if r.Host != "" {
						hosts = append(hosts, r.Host)
					}
				}
				f := &scan.Finding{Location: loc, Format: FormatIngressPlain, Migrate: scan.MigrateManual,
					Detail: "no TLS: traffic to " + orAll(hosts) + " is not encrypted by the Ingress",
					Advice: "add a tls section with a certificate secret (or terminate TLS in front of the cluster and say so in an exception)"}
				label(f, "namespace", in.Metadata.Namespace)
				f.SetMinRisk(algo.RiskMedium)
				add(f)
				continue
			}
			for i, t := range in.Spec.TLS {
				f := &scan.Finding{Location: loc, Format: FormatIngressTLS, Migrate: scan.MigrateManual}
				if len(in.Spec.TLS) > 1 {
					f.Location = fmt.Sprintf("%s#tls%d", loc, i)
				}
				label(f, "namespace", in.Metadata.Namespace)
				label(f, "hosts", strings.Join(t.Hosts, ","))
				label(f, "secret", t.SecretName)
				if cert := certOf[in.Metadata.Namespace+"/"+t.SecretName]; cert != nil {
					f.Algorithms = cert.Algorithms
					f.Detail = fmt.Sprintf("hosts %s use the certificate in secret %s (%s)", orAll(t.Hosts), t.SecretName, algNames(cert.Algorithms))
					f.Advice = "reissue the certificate when the CA offers a post-quantum or hybrid option; with cert-manager, change the Certificate's privateKey"
				} else {
					f.SetMinRisk(algo.RiskLow)
					f.Detail = fmt.Sprintf("hosts %s use secret %s, which holds no readable certificate (missing, not readable, or a controller's default)", orAll(t.Hosts), t.SecretName)
				}
				add(f)
			}
		}
	}

	// cert-manager Certificates: the key algorithm the next issuance uses.
	type certificate struct {
		Metadata meta `json:"metadata"`
		Spec     struct {
			SecretName string   `json:"secretName"`
			DNSNames   []string `json:"dnsNames"`
			IssuerRef  struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
			} `json:"issuerRef"`
			PrivateKey struct {
				Algorithm      string `json:"algorithm"`
				Size           int    `json:"size"`
				RotationPolicy string `json:"rotationPolicy"`
			} `json:"privateKey"`
		} `json:"spec"`
	}
	for _, p := range paths("cert-manager.io/v1", "certificates") {
		items, err := listAll[certificate](ctx, c, p)
		if errors.Is(err, errNotFound) {
			break // cert-manager is not installed
		}
		if err != nil {
			fail("list cert-manager certificates", err)
			continue
		}
		for _, cm := range items {
			res.Summary.Objects++
			name := certManagerAlgorithm(cm.Spec.PrivateKey.Algorithm, cm.Spec.PrivateKey.Size)
			a := algo.Classify(name)
			f := &scan.Finding{Location: fmt.Sprintf("%s/%s/certificate/%s", base, cm.Metadata.Namespace, cm.Metadata.Name), Format: FormatCertManager,
				Algorithms: []algo.Info{a}, Migrate: scan.MigrateManual,
				Detail: fmt.Sprintf("%s key, issued by %s %s for %s into secret %s", name, cm.Spec.IssuerRef.Kind, cm.Spec.IssuerRef.Name, orAll(cm.Spec.DNSNames), cm.Spec.SecretName),
				Advice: "cert-manager reissues with spec.privateKey; prefer ECDSA P-256 or larger over RSA now, and switch to a post-quantum algorithm when the issuer supports one"}
			label(f, "namespace", cm.Metadata.Namespace)
			label(f, "issuer", cm.Spec.IssuerRef.Kind+"/"+cm.Spec.IssuerRef.Name)
			if cm.Spec.PrivateKey.RotationPolicy != "Always" {
				label(f, "key_rotation", "never (rotationPolicy is not Always: renewals keep the same key)")
			}
			add(f)
		}
	}

	// Istio PeerAuthentication: whether service-to-service traffic must use
	// mutual TLS.
	type peerAuth struct {
		Metadata meta `json:"metadata"`
		Spec     struct {
			MTLS *struct {
				Mode string `json:"mode"`
			} `json:"mtls"`
			PortLevelMTLS map[string]struct {
				Mode string `json:"mode"`
			} `json:"portLevelMtls"`
		} `json:"spec"`
	}
	for _, group := range []string{"security.istio.io/v1", "security.istio.io/v1beta1"} {
		done := false
		for _, p := range paths(group, "peerauthentications") {
			items, err := listAll[peerAuth](ctx, c, p)
			if errors.Is(err, errNotFound) {
				break
			}
			done = true
			if err != nil {
				fail("list Istio peer authentications", err)
				continue
			}
			for _, pa := range items {
				res.Summary.Objects++
				mode := "UNSET"
				if pa.Spec.MTLS != nil && pa.Spec.MTLS.Mode != "" {
					mode = pa.Spec.MTLS.Mode
				}
				var plainPorts []string
				for port, pm := range pa.Spec.PortLevelMTLS {
					if pm.Mode == "DISABLE" || pm.Mode == "PERMISSIVE" {
						plainPorts = append(plainPorts, port+"="+pm.Mode)
					}
				}
				sort.Strings(plainPorts)
				f := &scan.Finding{Location: fmt.Sprintf("%s/%s/peerauthentication/%s", base, pa.Metadata.Namespace, pa.Metadata.Name), Format: FormatMeshPolicy, Migrate: scan.MigrateManual}
				label(f, "namespace", pa.Metadata.Namespace)
				label(f, "mode", mode)
				switch {
				case mode == "DISABLE":
					f.SetMinRisk(algo.RiskHigh)
					f.Detail = "mutual TLS is disabled: workloads accept plain-text traffic"
				case mode == "PERMISSIVE" || len(plainPorts) > 0:
					f.SetMinRisk(algo.RiskMedium)
					f.Detail = "mutual TLS is optional: workloads also accept plain-text traffic"
					if len(plainPorts) > 0 {
						f.Detail += " on ports " + strings.Join(plainPorts, ", ")
					}
				default:
					f.Detail = "mutual TLS is required (" + mode + ")"
				}
				if mode == "DISABLE" || mode == "PERMISSIVE" || len(plainPorts) > 0 {
					f.Advice = "set mtls.mode to STRICT once every client is in the mesh"
				}
				add(f)
			}
		}
		if done {
			break
		}
	}
	return res
}

// certManagerAlgorithm names the key cert-manager generates: RSA 2048 when
// nothing is set, ECDSA 256 for ECDSA without a size.
func certManagerAlgorithm(alg string, size int) string {
	switch strings.ToUpper(alg) {
	case "", "RSA":
		if size == 0 {
			size = 2048
		}
		return fmt.Sprintf("RSA-%d", size)
	case "ECDSA":
		if size == 0 {
			size = 256
		}
		return fmt.Sprintf("ECDSA-P%d", size)
	case "ED25519":
		return "Ed25519"
	}
	return alg
}

func label(f *scan.Finding, k, v string) {
	if v == "" {
		return
	}
	if f.Labels == nil {
		f.Labels = map[string]string{}
	}
	f.Labels[k] = v
}

func orAll(hosts []string) string {
	if len(hosts) == 0 {
		return "every host"
	}
	return strings.Join(hosts, ", ")
}

func algNames(as []algo.Info) string {
	var n []string
	for _, a := range as {
		n = append(n, a.Name)
	}
	return strings.Join(n, ", ")
}
