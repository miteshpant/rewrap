package corpus

import (
	"crypto/tls"
	"net/http"
)

// Positive: verification disabled.
func insecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // want "go-tls-insecure"
	}}
}

// Positive: assignment.
func disable(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true // want "go-tls-insecure"
}

// Positive: old protocol versions allowed.
func oldTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10} // want "go-tls-old-version"
}

// Negative: verification on.
func secureClient() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
}

// Negative: explicit opt-in from configuration (a reviewed choice; not flagged).
func configurable(skip bool) *tls.Config {
	return &tls.Config{InsecureSkipVerify: skip}
}

// Negative: custom verification replaces the default one.
func pinned(verify func([][]byte, [][]*x509Certificate) error) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}

type x509Certificate struct{}

// Negative: an explicit, documented opt-out is suppressed for review.
func reviewed() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //rewrap:ignore go-tls-insecure local development proxy only
}

// Negative: suppression on the line above.
func reviewedAbove(cfg *tls.Config) {
	//rewrap:ignore go-tls-insecure test harness talks to a self-signed stub
	cfg.InsecureSkipVerify = true
}
