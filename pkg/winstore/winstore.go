// Package winstore inventories Windows certificate stores (the machine's
// and the current user's) and Active Directory Certificate Services
// certificate templates.
//
// Store entries: each certificate's key algorithm and size, signature
// hash, expiry, and whether it has a private key, where that key lives
// (software, TPM, smart card) and whether it can be exported. Reading the
// stores needs Windows; turning entries into findings does not, so it is
// tested everywhere.
//
// Templates: the algorithm, minimum key size, hash and validity every
// certificate issued from the template will get, read from an LDIF export
// (ldifde) or, on a domain-joined machine, from Active Directory.
package winstore

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats reported.
const (
	FormatStoreCert = "Windows certificate store"
	FormatTemplate  = "AD CS certificate template"
)

// ErrNotWindows is returned when stores are read on another system.
var ErrNotWindows = errors.New("winstore: certificate stores can only be read on Windows (AD CS templates can be read from an LDIF export anywhere)")

// DefaultStores are scanned when none are named: the certificates
// machines and users hold keys for. Root and intermediate stores are
// mostly vendor-managed and are scanned only when named.
var DefaultStores = []string{
	`LocalMachine\My`, `LocalMachine\WebHosting`, `LocalMachine\Remote Desktop`,
	`CurrentUser\My`,
}

// Entry is one certificate in a store.
type Entry struct {
	Store      string // LocalMachine\My
	DER        []byte
	HasKey     bool
	Provider   string // key storage provider or CSP name
	Exportable string // yes, no, or "" when unknown
}

// hardwareProviders are key storage that keeps the private key in hardware.
var hardwareProviders = []string{"Platform Crypto Provider", "Smart Card", "SmartCard", "HSM", "nCipher", "Luna", "Cloud HSM", "YubiKey"}

// EntryFinding turns a store entry into a finding, or nil if it is not a
// certificate.
func EntryFinding(host string, e Entry, o scan.Options) *scan.Finding {
	f := scan.Detect("store.cer", e.DER, o)
	if f == nil || f.Format != scan.FormatCertificate {
		return nil
	}
	sum := sha1.Sum(e.DER) // the thumbprint Windows shows; an identifier, not a security use
	thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	f.Location = "winstore://" + host + "/" + strings.ReplaceAll(e.Store, `\`, "/") + "/" + thumb
	f.Format = FormatStoreCert
	f.Size = 0
	if f.Labels == nil {
		f.Labels = map[string]string{}
	}
	f.Labels["store"] = e.Store
	f.Labels["thumbprint"] = thumb
	f.Labels["private_key"] = "no"
	if e.HasKey {
		f.Labels["private_key"] = "yes"
		f.Labels["key_provider"] = e.Provider
		hw := false
		for _, p := range hardwareProviders {
			hw = hw || strings.Contains(e.Provider, p)
		}
		f.Labels["key_in_hardware"] = map[bool]string{true: "yes", false: "no"}[hw]
		if e.Exportable != "" {
			f.Labels["key_exportable"] = e.Exportable
		}
		var notes []string
		if e.Exportable == "yes" && !hw {
			notes = append(notes, "private key is marked exportable")
			f.SetMinRisk(algo.RiskMedium)
		}
		if strings.Contains(e.Provider, "Cryptographic Provider") {
			notes = append(notes, "key held by a legacy CryptoAPI provider ("+e.Provider+"): it cannot move to post-quantum algorithms; reissue with a CNG key storage provider")
		}
		if len(notes) > 0 {
			if f.Detail != "" {
				f.Detail += "; "
			}
			f.Detail += strings.Join(notes, "; ")
		}
	}
	return f
}

// ScanEntries turns entries into a scan result.
func ScanEntries(host, source string, entries []Entry, o scan.Options) *scan.Result {
	res := scan.NewResult(source, o)
	res.Host = host
	for _, e := range entries {
		res.Summary.Objects++
		if f := EntryFinding(host, e, o); f != nil {
			res.Add(*f, algo.RiskNone)
		}
	}
	res.Finish()
	return res
}

// ParseStore splits "LocalMachine\My" (or LocalMachine/My) into location
// and name, checking the location.
func ParseStore(s string) (location, name string, err error) {
	s = strings.ReplaceAll(s, "/", `\`)
	location, name, ok := strings.Cut(s, `\`)
	if !ok || name == "" {
		return "", "", fmt.Errorf("winstore: %q: name a store as LocalMachine\\My or CurrentUser\\My", s)
	}
	switch strings.ToLower(location) {
	case "localmachine":
		location = "LocalMachine"
	case "currentuser":
		location = "CurrentUser"
	default:
		return "", "", fmt.Errorf("winstore: %q: the location must be LocalMachine or CurrentUser", s)
	}
	return location, name, nil
}

// Combined builds one result from store entries, templates and the errors
// met while reading them.
func Combined(host, source string, entries []Entry, ts []Template, errs []string, o scan.Options) *scan.Result {
	res := scan.NewResult(source, o)
	res.Host = host
	for _, e := range entries {
		res.Summary.Objects++
		if f := EntryFinding(host, e, o); f != nil {
			res.Add(*f, algo.RiskNone)
		}
	}
	for _, t := range ts {
		res.Summary.Objects++
		res.Add(TemplateFinding(t, o), algo.RiskNone)
	}
	for _, e := range errs {
		res.AddError(e)
	}
	res.Finish()
	return res
}
