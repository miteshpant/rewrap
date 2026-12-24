// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import (
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// certificateAdvice replaces the algorithm's generic advice for a
// certificate or certificate request: a certificate is reissued, not
// re-wrapped, and certificates browsers check cannot be post-quantum yet.
func certificateAdvice(f *Finding, best algo.Info) string {
	if f.Format != FormatCertificate && f.Format != FormatCSR {
		return ""
	}
	name := strings.ToUpper(best.Name)
	switch {
	case best.Name == "":
		return ""
	case strings.HasPrefix(name, "RSA") && rsaBits(name) > 0 && rsaBits(name) < 2048:
		return "This key size can be broken today: reissue the certificate now with RSA-2048 or larger, or ECDSA P-256."
	case best.QuantumVulnerable:
		return "Reissue when post-quantum certificates are possible for it. Browsers and most clients do not accept ML-DSA certificates yet, so public web certificates stay RSA or ECDSA for now. For a private CA, ML-DSA or composite certificates can be issued today if your clients support them (rewrap cert renew reissues)."
	}
	return ""
}

// rsaBits reads the size from a name like RSA-1024; 0 when there is none.
func rsaBits(name string) int {
	_, rest, ok := strings.Cut(name, "-")
	if !ok {
		return 0
	}
	n, _ := strconv.Atoi(rest)
	return n
}
