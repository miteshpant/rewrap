// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"testing"

	"github.com/miteshpant/rewrap/pkg/cloudscan"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/libscan"
	"github.com/miteshpant/rewrap/pkg/misuse"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/winstore"
)

// Every format a scanner produces has a path, so a new format cannot slip
// into the drill as unknown unnoticed.
func TestEveryFormatHasAPath(t *testing.T) {
	want := map[string]Path{
		netscan.FormatTLS: Config, netscan.FormatSSH: Config,
		netscan.FormatTLSObserved: Config, netscan.FormatSSHObserved: Config,
		cloudscan.FormatLBListener: Config, cloudscan.FormatCDN: Config, cloudscan.FormatAPIGateway: Config,
		k8sscan.FormatMeshPolicy: Config, k8sscan.FormatIngressPlain: Config,
		libscan.FormatLibrary: Library, scan.FormatManifest: Library,
		scan.FormatTLSConfig: Config, scan.FormatSSHConfig: Config, scan.FormatDHParams: Config,
		scan.FormatCertificate: Reissue, scan.FormatCSR: Reissue, scan.FormatCRL: Reissue,
		scan.FormatPrivateKey: Reissue, scan.FormatPublicKey: Reissue, scan.FormatSSHKey: Reissue,
		scan.FormatSSHPublic: Reissue, scan.FormatSSHCert: Reissue, scan.FormatPuTTY: Reissue,
		scan.FormatJKS: Reissue, scan.FormatPKCS12: Reissue, scan.FormatOpenPGPKey: Reissue,
		scan.FormatAgeIdentity: Reissue, scan.FormatPGPSignature: Reissue, scan.FormatCMSSignature: Reissue,
		scan.FormatRWS: Reissue, k8sscan.FormatCertManager: Reissue, k8sscan.FormatIngressTLS: Reissue,
		cloudscan.FormatCloudCert: Reissue, cloudscan.FormatKMSKey: Reissue,
		winstore.FormatStoreCert: Reissue, winstore.FormatTemplate: Reissue,
		scan.FormatCode: Code, misuse.FormatMisuse: Code, misuse.FormatMisuseJava: Code, misuse.FormatMisusePython: Code,
		scan.FormatRWP: Reencrypt, scan.FormatOpenPGP: Reencrypt, scan.FormatAge: Reencrypt, scan.FormatCMS: Reencrypt,
		scan.FormatZip: Reencrypt, scan.Format7z: Reencrypt, scan.FormatOpenSSL: Reencrypt, scan.FormatJWE: Reencrypt,
		"CBOM component": Vendor,
	}
	for format, path := range want {
		if got, _ := Classify(scan.Finding{Format: format, Migrate: scan.MigrateManual}); got != path {
			t.Errorf("%s: got %s, want %s", format, got, path)
		}
	}
	for format := range pathByFormat {
		if _, ok := want[format]; !ok {
			t.Errorf("%s is mapped but not checked against a scanner's constant", format)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		f    scan.Finding
		want Path
	}{
		{"vendor label wins", scan.Finding{Format: scan.FormatCertificate, Labels: map[string]string{"vendor": "acme"}}, Vendor},
		{"re-encryptable data", scan.Finding{Format: "something new", Migrate: scan.MigrateWithKey}, Reencrypt},
		{"RWP upgrade", scan.Finding{Format: scan.FormatRWP, Migrate: scan.MigrateRewrap}, Reencrypt},
		{"unknown format", scan.Finding{Format: "Mystery blob", Migrate: scan.MigrateManual}, Unknown},
		{"no format", scan.Finding{}, Unknown},
	}
	for _, c := range cases {
		if got, why := Classify(c.f); got != c.want || why == "" {
			t.Errorf("%s: got %s (%q), want %s with a reason", c.name, got, why, c.want)
		}
	}
}

func TestParsePath(t *testing.T) {
	for _, p := range Paths {
		if got, err := ParsePath(" " + string(p) + " "); err != nil || got != p {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
	if _, err := ParsePath("teleport"); err == nil {
		t.Error("accepted an unknown path")
	}
}
