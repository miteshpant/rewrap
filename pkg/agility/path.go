// SPDX-License-Identifier: FSL-1.1-ALv2

// Package agility measures crypto-agility: how fast an organization could
// change its cryptography if an algorithm were broken or banned. A drill
// runs a scenario ("RSA and elliptic curves are broken", "this CA is
// compromised") against the inventory Rewrap already has, and answers what
// would have to change, who owns it, in what order, and how long it would
// take. It reads scans and the planning file; it changes nothing.
package agility

import (
	"fmt"
	"strings"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Path is the cheapest way to change one finding's cryptography: the kind
// of work, not the algorithm. It decides who does the work and roughly how
// long it takes.
type Path string

const (
	// Config: a setting on a server, load balancer, gateway or mesh (TLS
	// groups, cipher suites, SSH key exchange). Hours to days.
	Config Path = "config"
	// Library: upgrade a cryptographic library or runtime to a version
	// that supports the new algorithm. Days.
	Library Path = "library"
	// Reissue: new keys or certificates, or new signatures over existing
	// data. Days, ordered by the chain (CA before leaf certificates).
	Reissue Path = "reissue"
	// Code: change application code that names an algorithm or calls a
	// classical API directly. Weeks.
	Code Path = "code"
	// Reencrypt: decrypt and encrypt stored data again (archives, backups,
	// tokens at rest). Days to weeks, by volume.
	Reencrypt Path = "reencrypt"
	// Vendor: a supplier's product; nothing happens until the vendor ships.
	Vendor Path = "vendor"
	// Hardware: HSMs, smart cards, appliances or embedded devices whose
	// firmware or hardware must change. Months.
	Hardware Path = "hardware"
	// Unknown: not enough evidence to say. Reported as unknown, never
	// guessed.
	Unknown Path = "unknown"
)

// Paths lists every path, in the order reports show them.
var Paths = []Path{Config, Library, Reissue, Code, Reencrypt, Vendor, Hardware, Unknown}

// ParsePath reads a path name.
func ParsePath(s string) (Path, error) {
	for _, p := range Paths {
		if string(p) == strings.ToLower(strings.TrimSpace(s)) {
			return p, nil
		}
	}
	return "", fmt.Errorf("unknown switch path %q (config, library, reissue, code, reencrypt, vendor, hardware or unknown)", s)
}

// Describe says in a few words what the work is.
func (p Path) Describe() string {
	switch p {
	case Config:
		return "change a setting"
	case Library:
		return "upgrade a library"
	case Reissue:
		return "reissue keys, certificates or signatures"
	case Code:
		return "change application code"
	case Reencrypt:
		return "re-encrypt stored data"
	case Vendor:
		return "wait for the vendor"
	case Hardware:
		return "replace hardware or firmware"
	}
	return "not enough evidence"
}

// pathByFormat maps each finding format the scanners produce to its path.
// Formats from packages this one does not import are spelled out; a test
// checks them against the constants.
var pathByFormat = map[string]Path{
	// Settings on servers and network devices.
	"TLS endpoint":                   Config,
	"SSH endpoint":                   Config,
	"TLS traffic (observed)":         Config,
	"SSH traffic (observed)":         Config,
	"Load balancer TLS listener":     Config,
	"CDN distribution":               Config,
	"API gateway domain":             Config,
	"Istio mutual TLS policy":        Config,
	"Kubernetes Ingress without TLS": Config,
	scan.FormatTLSConfig:             Config,
	scan.FormatSSHConfig:             Config,
	scan.FormatDHParams:              Config,

	// Libraries and runtimes.
	"Cryptographic library": Library,
	scan.FormatManifest:     Library,

	// Keys, certificates and signatures.
	scan.FormatCertificate:       Reissue,
	scan.FormatCSR:               Reissue,
	scan.FormatCRL:               Reissue,
	scan.FormatPrivateKey:        Reissue,
	scan.FormatPublicKey:         Reissue,
	scan.FormatSSHKey:            Reissue,
	scan.FormatSSHPublic:         Reissue,
	scan.FormatSSHCert:           Reissue,
	scan.FormatPuTTY:             Reissue,
	scan.FormatJKS:               Reissue,
	scan.FormatPKCS12:            Reissue,
	scan.FormatOpenPGPKey:        Reissue,
	scan.FormatAgeIdentity:       Reissue,
	scan.FormatPGPSignature:      Reissue,
	scan.FormatCMSSignature:      Reissue,
	scan.FormatRWS:               Reissue,
	"cert-manager Certificate":   Reissue,
	"Kubernetes Ingress TLS":     Reissue,
	"Cloud certificate":          Reissue,
	"Cloud KMS key":              Reissue,
	"Windows certificate store":  Reissue,
	"AD CS certificate template": Reissue,

	// Application code.
	scan.FormatCode:          Code,
	"Crypto misuse (Go)":     Code,
	"Crypto misuse (Java)":   Code,
	"Crypto misuse (Python)": Code,

	// Encrypted data at rest.
	scan.FormatRWP:     Reencrypt,
	scan.FormatOpenPGP: Reencrypt,
	scan.FormatAge:     Reencrypt,
	scan.FormatCMS:     Reencrypt,
	scan.FormatZip:     Reencrypt,
	scan.Format7z:      Reencrypt,
	scan.FormatOpenSSL: Reencrypt,
	scan.FormatJWE:     Reencrypt,

	// A supplier's product, from their CBOM.
	"CBOM component": Vendor,
}

// Classify returns a finding's switch path and the reason, from its format
// and how the scanner said it can be migrated. A finding labelled with a
// vendor (imported from a supplier's CBOM) is the vendor's.
func Classify(f scan.Finding) (Path, string) {
	if v := f.Labels["vendor"]; v != "" {
		return Vendor, "supplied by " + v
	}
	switch f.Migrate {
	case scan.MigrateRewrap, scan.MigrateWithKey:
		return Reencrypt, "stored data: rewrap migrate re-encrypts it"
	}
	if p, ok := pathByFormat[f.Format]; ok {
		return p, f.Format + ": " + p.Describe()
	}
	if f.Format == "" {
		return Unknown, "no format recorded"
	}
	return Unknown, f.Format + ": no known way to change it"
}
