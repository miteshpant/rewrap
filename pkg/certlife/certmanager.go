package certlife

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
)

// CertManagerOptions select a cert-manager Certificate and its new key.
type CertManagerOptions struct {
	Namespace, Name string
	Algorithm       string // RSA, ECDSA or Ed25519
	Size            int    // RSA bits, or ECDSA curve size (256, 384, 521)
	Wait            time.Duration
	Poll            time.Duration
}

// CertManagerResult says what changed.
type CertManagerResult struct {
	Secret      string
	Before      string // key of the certificate in the Secret before: RSA-2048
	After       string
	NotAfter    time.Time
	SpecChanged bool
}

type cmCertificate struct {
	Spec struct {
		SecretName string `json:"secretName"`
		PrivateKey *struct {
			Algorithm      string `json:"algorithm"`
			Size           int    `json:"size"`
			RotationPolicy string `json:"rotationPolicy"`
		} `json:"privateKey"`
	} `json:"spec"`
	Status struct {
		Conditions []map[string]any `json:"conditions"`
		Revision   int              `json:"revision"`
	} `json:"status"`
}

func certPath(ns, name string) string {
	return "/apis/cert-manager.io/v1/namespaces/" + ns + "/certificates/" + name
}

// secretCert reads the certificate in a TLS Secret; nil if none yet.
func secretCert(ctx context.Context, api *k8sscan.API, ns, name string) (*x509.Certificate, error) {
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := api.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+name, &s); err != nil {
		if errors.Is(err, k8sscan.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(s.Data["tls.crt"])
	if err != nil || len(raw) == 0 {
		return nil, nil
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, nil
	}
	return x509.ParseCertificate(blk.Bytes)
}

// RenewCertManager sets the Certificate's private key to the algorithm and
// size given, with rotationPolicy Always (a new key at every issuance),
// asks cert-manager to issue now, and waits until the Secret holds a
// certificate with the new key. It needs patch on certificates and
// certificates/status, and get on the Secret.
func RenewCertManager(ctx context.Context, api *k8sscan.API, o CertManagerOptions) (*CertManagerResult, error) {
	if o.Wait == 0 {
		o.Wait = 5 * time.Minute
	}
	if o.Poll == 0 {
		o.Poll = 2 * time.Second
	}
	alg := map[string]string{"rsa": "RSA", "ecdsa": "ECDSA", "ed25519": "Ed25519"}[strings.ToLower(o.Algorithm)]
	if alg == "" {
		return nil, fmt.Errorf("certlife: algorithm %q: RSA, ECDSA or Ed25519", o.Algorithm)
	}
	switch {
	case alg == "RSA" && o.Size < 2048, alg == "ECDSA" && o.Size != 256 && o.Size != 384 && o.Size != 521:
		return nil, fmt.Errorf("certlife: %s size %d is not valid (RSA ≥ 2048; ECDSA 256, 384 or 521)", alg, o.Size)
	}
	var c cmCertificate
	if err := api.Get(ctx, certPath(o.Namespace, o.Name), &c); err != nil {
		if errors.Is(err, k8sscan.ErrNotFound) {
			return nil, fmt.Errorf("certlife: no cert-manager Certificate %s/%s", o.Namespace, o.Name)
		}
		return nil, err
	}
	res := &CertManagerResult{Secret: c.Spec.SecretName}
	old, err := secretCert(ctx, api, o.Namespace, c.Spec.SecretName)
	if err != nil {
		return nil, err
	}
	if old != nil {
		res.Before = KeyName(old)
	}
	pk := map[string]any{"algorithm": alg, "rotationPolicy": "Always"}
	if alg != "Ed25519" {
		pk["size"] = o.Size
	}
	cur := c.Spec.PrivateKey
	res.SpecChanged = cur == nil || cur.Algorithm != alg || (alg != "Ed25519" && cur.Size != o.Size) || cur.RotationPolicy != "Always"
	if res.SpecChanged {
		if err := api.MergePatch(ctx, certPath(o.Namespace, o.Name), map[string]any{"spec": map[string]any{"privateKey": pk}}); err != nil {
			return nil, fmt.Errorf("certlife: updating %s/%s: %w", o.Namespace, o.Name, err)
		}
	}
	// Ask for issuance now, as cmctl renew does: an Issuing condition on
	// the status. The merge patch replaces the list, so keep the others.
	conds := []map[string]any{}
	for _, cd := range c.Status.Conditions {
		if cd["type"] != "Issuing" {
			conds = append(conds, cd)
		}
	}
	conds = append(conds, map[string]any{"type": "Issuing", "status": "True", "reason": "ManuallyTriggered",
		"message": "Reissue requested by Rewrap", "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)})
	if err := api.MergePatch(ctx, certPath(o.Namespace, o.Name)+"/status", map[string]any{"status": map[string]any{"conditions": conds}}); err != nil {
		return nil, fmt.Errorf("certlife: requesting issuance of %s/%s: %w", o.Namespace, o.Name, err)
	}
	want := alg
	if alg == "RSA" {
		want = fmt.Sprintf("RSA-%d", o.Size)
	} else if alg == "ECDSA" {
		want = fmt.Sprintf("ECDSA-P%d", o.Size)
	}
	deadline := time.Now().Add(o.Wait)
	for {
		nc, err := secretCert(ctx, api, o.Namespace, c.Spec.SecretName)
		if err != nil {
			return nil, err
		}
		if nc != nil && (old == nil || !nc.Equal(old)) && strings.EqualFold(KeyName(nc), want) || nc != nil && alg == "Ed25519" && (old == nil || !nc.Equal(old)) {
			res.After, res.NotAfter = KeyName(nc), nc.NotAfter
			return res, nil
		}
		if time.Now().After(deadline) {
			return res, fmt.Errorf("certlife: %s/%s: the Secret %s has no %s certificate after %s; check the Certificate's events (kubectl describe certificate -n %s %s)",
				o.Namespace, o.Name, c.Spec.SecretName, want, o.Wait, o.Namespace, o.Name)
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(o.Poll):
		}
	}
}
