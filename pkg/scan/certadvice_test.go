// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Certificates get certificate advice: reissue, never "re-wrap", and no
// promise of a post-quantum certificate browsers would refuse.
func TestCertificateAdvice(t *testing.T) {
	for _, c := range []struct {
		format, alg, want, never string
	}{
		{FormatCertificate, "RSA-1024", "reissue the certificate now", "re-wrap"},
		{FormatCertificate, "RSA-2048", "Browsers and most clients do not accept ML-DSA", "hybrid Ed25519"},
		{FormatCertificate, "ECDSA-P256", "Browsers and most clients do not accept ML-DSA", "re-wrap"},
		{FormatCSR, "RSA-2048", "Reissue when post-quantum", "re-wrap"},
	} {
		f := &Finding{Format: c.format, Algorithms: []algo.Info{algo.Classify(c.alg)}}
		f.Finalize(Options{SecrecyYears: 10})
		if !strings.Contains(f.Advice, c.want) || strings.Contains(f.Advice, c.never) {
			t.Errorf("%s %s: %q", c.format, c.alg, f.Advice)
		}
	}
	// Other formats keep their advice.
	f := &Finding{Format: FormatOpenPGP, Algorithms: []algo.Info{algo.Classify("RSA-3072")}}
	f.Finalize(Options{SecrecyYears: 10})
	if !strings.Contains(f.Advice, "re-wrap") {
		t.Errorf("OpenPGP advice changed: %q", f.Advice)
	}
}
