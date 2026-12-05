package libscan

import (
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Entry is one row of the capability matrix: the first version of a library
// or platform that offers a post-quantum capability.
type Entry struct {
	Library    string `json:"library"`
	Since      string `json:"since"`
	Capability string `json:"capability"`
	Source     string `json:"source"`
}

// MatrixVerified is when the matrix was last checked against its sources.
const MatrixVerified = "2026-12-05"

// Matrix returns the capability matrix. Only facts stated in each project's
// own release notes or enhancement proposals are listed; documented in
// docs/capabilities.md (a test keeps the two in sync).
func Matrix() []Entry {
	return []Entry{
		{"OpenSSL", "3.5.0", "ML-KEM, ML-DSA and SLH-DSA built in; X25519MLKEM768 in the default TLS 1.3 groups", "OpenSSL 3.5 release notes"},
		{"Go", "1.24", "crypto/mlkem; X25519MLKEM768 on by default in crypto/tls", "Go 1.24 release notes"},
		{"Go", "1.23", "X25519Kyber768Draft00 (pre-standard draft) on by default in crypto/tls", "Go 1.23 release notes"},
		{"Bouncy Castle (Java)", "1.79", "ML-KEM, ML-DSA and SLH-DSA per the final FIPS 203, 204 and 205", "Bouncy Castle 1.79 release notes"},
		{"Java (JDK)", "24", "ML-KEM (JEP 496) and ML-DSA (JEP 497) APIs", "JEP 496, JEP 497"},
	}
}

// OpenSSL support end dates (OpenSSL release strategy: LTS 5 years, other
// releases 2 years). Versions before 3.0 are long out of support.
var opensslEOL = map[string]string{
	"3.0": "2026-09-07", "3.1": "2025-03-14", "3.2": "2025-11-23", "3.3": "2026-04-09", "3.4": "2026-10-22",
	"3.5": "2030-04-08",
}

type capability struct {
	risk       algo.Risk
	qv         bool
	capability string
	advice     string
}

// version parses "3.0.13" or "go1.24.1" into numbers.
func version(s string) []int {
	s = strings.TrimPrefix(s, "go")
	var out []int
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '_' || r == '-' }) {
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				break
			}
			n = n*10 + int(c-'0')
		}
		out = append(out, n)
	}
	return out
}

// atLeast reports whether v >= min, comparing numerically.
func atLeast(v, min string) bool {
	a, b := version(v), version(min)
	for i := range b {
		x := 0
		if i < len(a) {
			x = a[i]
		}
		if x != b[i] {
			return x > b[i]
		}
	}
	return true
}

func opensslCapability(v string, now time.Time) capability {
	nums := version(v)
	if len(nums) < 2 {
		return capability{algo.RiskMedium, true, "unknown OpenSSL version", "Check the OpenSSL version and upgrade to 3.5 or later."}
	}
	series := strconv.Itoa(nums[0]) + "." + strconv.Itoa(nums[1])
	eol, known := opensslEOL[series]
	ended := nums[0] < 3 || (known && now.Format("2006-01-02") > eol)
	switch {
	case ended:
		when := "before 2024"
		if known {
			when = "on " + eol
		}
		return capability{algo.RiskCritical, true, "end of life (support ended " + when + "); no post-quantum algorithms",
			"OpenSSL " + series + " no longer receives security fixes. Upgrade to OpenSSL 3.5 (LTS) or later: it adds ML-KEM and offers X25519MLKEM768 in TLS by default."}
	case atLeast(v, "3.5.0"):
		return capability{algo.RiskNone, false, "post-quantum TLS available (X25519MLKEM768 in the default groups; ML-KEM, ML-DSA, SLH-DSA)",
			"Check that applications do not override the TLS groups (for example ssl_ecdh_curve or SSL_CTX_set1_groups) without X25519MLKEM768."}
	default:
		return capability{algo.RiskHigh, true, "no post-quantum algorithms in this version",
			"Upgrade to OpenSSL 3.5 (LTS) or later for ML-KEM and post-quantum TLS key exchange."}
	}
}

func goCapability(v string) capability {
	switch {
	case atLeast(v, "1.24"):
		return capability{algo.RiskNone, false, "post-quantum TLS available (X25519MLKEM768 on by default; crypto/mlkem)",
			"Check that the program does not set tls.Config.CurvePreferences without X25519MLKEM768."}
	case atLeast(v, "1.23"):
		return capability{algo.RiskMedium, true, "pre-standard X25519Kyber768Draft00 only",
			"Rebuild with Go 1.24 or later: it replaces the draft with the standard X25519MLKEM768."}
	default:
		return capability{algo.RiskHigh, true, "no post-quantum TLS key exchange",
			"Rebuild with Go 1.24 or later for X25519MLKEM768 by default."}
	}
}

func bouncyCastleCapability(v string) capability {
	if atLeast(v, "1.79") {
		return capability{algo.RiskLow, false, "ML-KEM, ML-DSA and SLH-DSA APIs available (final FIPS 203/204/205); TLS use not assessed",
			"Post-quantum algorithms are available; check whether the application uses them, including for TLS."}
	}
	return capability{algo.RiskMedium, true, "no final ML-KEM / ML-DSA (FIPS 203/204)",
		"Upgrade Bouncy Castle to 1.79 or later for ML-KEM, ML-DSA and SLH-DSA per the final standards."}
}

func javaCapability(v string) capability {
	if atLeast(v, "24") {
		return capability{algo.RiskLow, false, "ML-KEM and ML-DSA APIs available (JEP 496, 497); TLS key exchange not assessed",
			"Post-quantum APIs are available; check your JDK vendor's notes for post-quantum TLS key exchange."}
	}
	return capability{algo.RiskMedium, true, "no ML-KEM or ML-DSA in the JDK",
		"JDK 24 and later add ML-KEM and ML-DSA (JEP 496, 497). Until then, use a provider such as Bouncy Castle 1.79+."}
}
