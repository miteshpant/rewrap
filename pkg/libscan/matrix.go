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
const MatrixVerified = "2026-12-31"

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
		{"wolfSSL", "5.9.1", "ML-KEM (FIPS 203) on by default", "wolfSSL ChangeLog, 5.9.1"},
		{"wolfSSL", "5.8.0", "Hybrid ML-KEM TLS key exchange with X25519, compatible with Chromium and Firefox (ML-KEM a build option until 5.9.1)", "wolfSSL ChangeLog, 5.8.0"},
		{"Mbed TLS", "none", "No ML-KEM in any release through 4.3.0; TF-PSA-Crypto 1.3.0 exposes no post-quantum algorithm to applications", "Mbed TLS and TF-PSA-Crypto release notes"},
	}
}

// OpenSSL support end dates (OpenSSL release strategy: LTS 5 years, other
// releases 2 years). Versions before 3.0 are long out of support. A newer
// series (3.6, 4.0, …) is recognised, but without its end date here it is
// rated low, not clean.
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

// Go supports each major release until two newer ones are out (Go release
// policy, go.dev/doc/devel/release). newestGo is the newest major release
// the matrix knows of; with it, Go 1.26 and 1.27 are supported and older
// releases are not.
const newestGo = "1.27"

func goSupported(v string) bool {
	n := version(newestGo)
	if len(n) < 2 {
		return true
	}
	oldest := strconv.Itoa(n[0]) + "." + strconv.Itoa(n[1]-1)
	return atLeast(v, oldest)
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
	case atLeast(v, "3.5.0") && known:
		return capability{algo.RiskNone, false, "post-quantum TLS available (X25519MLKEM768 in the default groups; ML-KEM, ML-DSA, SLH-DSA)",
			"Check that applications do not override the TLS groups (for example ssl_ecdh_curve or SSL_CTX_set1_groups) without X25519MLKEM768."}
	case atLeast(v, "3.5.0"):
		// A series newer than the matrix: post-quantum TLS is there (it is
		// in 3.5 and later), but when its support ends is not known here.
		return capability{algo.RiskLow, false, "post-quantum TLS available; support end date of OpenSSL " + series + " not in the capability matrix",
			"OpenSSL " + series + " is newer than Rewrap's support table, so Rewrap cannot say whether it still gets security fixes: check openssl-library.org/policies/releasestrat. Non-LTS releases are supported for a short time; 3.5 is the long-term release."}
	default:
		return capability{algo.RiskHigh, true, "no post-quantum algorithms in this version",
			"Upgrade to OpenSSL 3.5 (LTS) or later for ML-KEM and post-quantum TLS key exchange."}
	}
}

func goCapability(v string) capability {
	c := goPQCapability(v)
	if !goSupported(v) {
		c.capability += "; this Go release is no longer supported"
		c.advice = "Go " + strings.TrimPrefix(v, "go") + " no longer gets security fixes (Go supports only the two newest major releases; " + newestGo + " is the newest Rewrap knows of). Rebuild with a supported Go release. " + c.advice
		if c.risk < algo.RiskMedium {
			c.risk = algo.RiskMedium
		}
	}
	return c
}

func goPQCapability(v string) capability {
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

// wolfSSLCapability rates a wolfSSL version (TR-6): hybrid ML-KEM TLS key
// exchange since 5.8.0, ML-KEM on by default since 5.9.1.
func wolfSSLCapability(v string) capability {
	switch {
	case atLeast(v, "5.9.1"):
		return capability{algo.RiskLow, false, "ML-KEM on by default; hybrid ML-KEM TLS key exchange available",
			"Check that the application enables a hybrid ML-KEM group (such as X25519MLKEM768) for TLS."}
	case atLeast(v, "5.8.0"):
		return capability{algo.RiskMedium, true, "hybrid ML-KEM TLS key exchange available only when built with ML-KEM",
			"Check the build enables ML-KEM, or upgrade to wolfSSL 5.9.1 or later, where it is on by default."}
	default:
		return capability{algo.RiskHigh, true, "no hybrid ML-KEM TLS key exchange",
			"Upgrade to wolfSSL 5.8.0 or later (5.9.1 or later for ML-KEM on by default)."}
	}
}

// mbedTLSCapability rates an Mbed TLS version (TR-6): no release offers
// ML-KEM yet.
func mbedTLSCapability(v string) capability {
	return capability{algo.RiskHigh, true, "no post-quantum key exchange in any Mbed TLS release (checked through 4.3.0)",
		"Mbed TLS has no ML-KEM yet: move TLS to a library with hybrid ML-KEM key exchange (OpenSSL 3.5 or later, wolfSSL 5.8.0 or later) or follow the Mbed TLS roadmap."}
}
