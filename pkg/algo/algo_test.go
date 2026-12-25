package algo

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name     string
		wantQV   bool
		wantRisk Risk
		wantKind Kind
	}{
		{"RSA-2048", true, RiskHigh, Asymmetric},
		{"rsa-1024", true, RiskCritical, Asymmetric},
		{"ECDH-P256", true, RiskHigh, Asymmetric},
		{"X25519", true, RiskHigh, Asymmetric},
		{"Ed25519", true, RiskHigh, Signature},
		{"ECDSA-P384", true, RiskHigh, Signature},
		{"ElGamal", true, RiskHigh, Asymmetric},
		{"DSA", true, RiskCritical, Signature},
		{"ML-KEM-768", false, RiskNone, Asymmetric},
		{"X25519MLKEM768", false, RiskNone, Asymmetric},
		{"prime256v1", true, RiskHigh, Asymmetric}, // OpenSSL's name for P-256
		{"secp256r1", true, RiskHigh, Asymmetric},
		{"ML-DSA-65", false, RiskNone, Signature},
		{"AES-256-GCM", false, RiskNone, Symmetric},
		{"AES-128-GCM", false, RiskLow, Symmetric},
		{"AES-128-CBC", false, RiskMedium, Symmetric},
		{"AES-256-ECB", false, RiskHigh, Symmetric},
		{"3DES", false, RiskCritical, Symmetric},
		{"RC4", false, RiskCritical, Symmetric},
		{"CAST5", false, RiskHigh, Symmetric},
		{"ZipCrypto", false, RiskCritical, Symmetric},
		{"ChaCha20-Poly1305", false, RiskNone, Symmetric},
		{"SHA-1", false, RiskHigh, Hash},
		{"MD5", false, RiskCritical, Hash},
		{"SHA-256", false, RiskNone, Hash},
		{"kms:aws", false, RiskNone, Symmetric},
		{"kms:vault", false, RiskNone, Symmetric},
		{"kms:azure-rsa", true, RiskHigh, Asymmetric},
		{"kms:vault-rsa", true, RiskHigh, Asymmetric},
		// QA CRYPTO-9: a kms: type is not quantum-safe by its name alone.
		{"kms:custom", false, RiskMedium, Unknown},
		{"kms:fortanix", false, RiskMedium, Unknown},
		{"TLS 1.0", false, RiskCritical, Protocol},
		{"TLS 1.1", false, RiskCritical, Protocol},
		{"SSL 3.0", false, RiskCritical, Protocol},
		{"TLS 1.2", false, RiskNone, Protocol},
		{"TLS 1.3", false, RiskNone, Protocol},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := Classify(c.name)
			if info.QuantumVulnerable != c.wantQV {
				t.Errorf("QuantumVulnerable = %v, want %v", info.QuantumVulnerable, c.wantQV)
			}
			if info.Risk != c.wantRisk {
				t.Errorf("Risk = %v, want %v", info.Risk, c.wantRisk)
			}
			if info.Kind != c.wantKind {
				t.Errorf("Kind = %v, want %v", info.Kind, c.wantKind)
			}
			if info.Risk > RiskNone && info.Advice == "" {
				t.Errorf("risky algorithm %q has no advice", c.name)
			}
		})
	}
}

func TestClassifyUnknown(t *testing.T) {
	info := Classify("FrobCipher-9000")
	if info.Kind != Unknown || info.Risk != RiskMedium {
		t.Fatalf("unknown algorithm should be Unknown/Medium, got %v/%v", info.Kind, info.Risk)
	}
}

func TestRiskOrderingAndString(t *testing.T) {
	if !(RiskNone < RiskLow && RiskLow < RiskMedium && RiskMedium < RiskHigh && RiskHigh < RiskCritical) {
		t.Fatal("risk levels are not ordered")
	}
	if RiskCritical.String() != "critical" || RiskNone.String() != "none" {
		t.Fatalf("unexpected strings: %s %s", RiskCritical, RiskNone)
	}
	r, err := ParseRisk("high")
	if err != nil || r != RiskHigh {
		t.Fatalf("ParseRisk(high) = %v, %v", r, err)
	}
}

func TestSecrecyRaisesRisk(t *testing.T) {
	// A quantum-vulnerable algorithm protecting data that must stay secret
	// for 25 years is critical, not merely high.
	info := Classify("RSA-2048")
	if got := info.RiskFor(25); got != RiskCritical {
		t.Fatalf("RSA-2048 for 25y secrecy = %v, want critical", got)
	}
	if got := info.RiskFor(1); got != RiskHigh {
		t.Fatalf("RSA-2048 for 1y secrecy = %v, want high", got)
	}
	// Signatures do not protect confidentiality: "harvest now, decrypt
	// later" does not apply, so a long secrecy horizon does not escalate them.
	if got := Classify("ECDSA-P256").RiskFor(25); got != RiskHigh {
		t.Fatalf("ECDSA for 25y secrecy = %v, want high", got)
	}
	aes := Classify("AES-256-GCM")
	if got := aes.RiskFor(50); got != RiskNone {
		t.Fatalf("AES-256 for 50y = %v, want none", got)
	}
}

func TestClassifierEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		kind Kind
		qv   bool
		min  Risk
		max  Risk
	}{
		{"AES-256-CTR", Symmetric, false, RiskMedium, RiskMedium},                       // unauthenticated
		{"TLS_RSA_WITH_AES_256_CBC_SHA", Asymmetric, true, RiskHigh, RiskCritical},      // RSA key transport, not a signature
		{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Asymmetric, true, RiskHigh, RiskHigh}, // classical key exchange
		{"RSA-2048 with fallback MLKEM", Asymmetric, true, RiskHigh, RiskCritical},      // not a recognised hybrid
		{"kms:ecdh-p256", Asymmetric, true, RiskHigh, RiskCritical},
		{"X25519Kyber768Draft00", Asymmetric, false, RiskMedium, RiskMedium}, // pre-standard draft
		{"Kyber768", Asymmetric, false, RiskMedium, RiskMedium},
		{"X25519MLKEM768", Asymmetric, false, RiskNone, RiskNone},
		{"ML-KEM-768+X25519", Asymmetric, false, RiskNone, RiskNone},
		{"SecP256r1MLKEM768", Asymmetric, false, RiskNone, RiskNone},
		{"kms:aws", Symmetric, false, RiskNone, RiskNone},
		{"kms:azure-rsa", Asymmetric, true, RiskHigh, RiskCritical},
	}
	for _, c := range cases {
		i := Classify(c.name)
		if i.Kind != c.kind || i.QuantumVulnerable != c.qv || i.Risk < c.min || i.Risk > c.max {
			t.Errorf("%s: kind %s qv %v risk %v (want %s %v %v..%v)", c.name, i.Kind, i.QuantumVulnerable, i.Risk, c.kind, c.qv, c.min, c.max)
		}
	}
}

// QA SCAN-15: JWE's CBC-HMAC content encryption is authenticated.
func TestJWECBCHMACIsAuthenticated(t *testing.T) {
	for name, want := range map[string]Risk{"AES-128-CBC-HS256": RiskLow, "AES-256-CBC-HS512": RiskNone, "AES-192-CBC-HS384": RiskNone, "AES-256-CBC": RiskMedium} {
		if got := Classify(name).Risk; got != want {
			t.Errorf("%s: risk %v, want %v", name, got, want)
		}
	}
}

// QA SCAN-11: an algorithm hidden by encryption is not raised to critical
// by the long-secrecy rule; a known key-exchange algorithm still is.
func TestUnknownKindIsNotRaisedForSecrecy(t *testing.T) {
	hidden := Info{Name: "private key (algorithm hidden by encryption)", Kind: Unknown, QuantumVulnerable: true, Risk: RiskHigh}
	if r := hidden.RiskFor(25); r != RiskHigh {
		t.Errorf("hidden key raised to %v", r)
	}
	if r := Classify("X25519").RiskFor(25); r != RiskCritical {
		t.Errorf("X25519 for 25 years: %v", r)
	}
}

// QA SCAN-5: hash sizes are not key sizes, composite and SSH post-quantum
// names are recognised, and common KDF, protocol and national algorithm
// names are classified.
func TestClassifierNamesFromQA(t *testing.T) {
	for _, c := range []struct {
		name string
		kind Kind
		qv   bool
		risk Risk
	}{
		{"SHA256withRSA", Signature, true, RiskHigh},
		{"sha256WithRSAEncryption", Signature, true, RiskHigh},
		{"rsa_pss_rsae_sha256", Signature, true, RiskHigh},
		{"RSA-PSS-SHA512", Signature, true, RiskHigh},
		{"RSA-OAEP-256", Asymmetric, true, RiskHigh},
		{"RSA-1024", Asymmetric, true, RiskCritical},
		{"MLDSA87-RSA3072-PSS-SHA512", Signature, false, RiskNone},
		{"id-MLDSA65-ECDSA-P256-SHA512", Signature, false, RiskNone},
		{"mlkem768x25519-sha256", Asymmetric, false, RiskNone},
		{"mlkem1024nistp384-sha384", Asymmetric, false, RiskNone},
		{"HMAC-SHA1", Hash, false, RiskLow},
		{"PBKDF2", Hash, false, RiskNone},
		{"Argon2id", Hash, false, RiskNone},
		{"DTLS 1.2", Protocol, false, RiskNone},
		{"DTLS 1.0", Protocol, false, RiskCritical},
		{"ffdhe2048", Asymmetric, true, RiskHigh},
		{"SM2", Asymmetric, true, RiskHigh},
		{"GOST R 34.10-2012", Signature, true, RiskHigh},
		{"HS256", Hash, false, RiskNone},
		{"ES256", Signature, true, RiskHigh},
	} {
		i := Classify(c.name)
		if i.Kind != c.kind || i.QuantumVulnerable != c.qv || i.Risk != c.risk {
			t.Errorf("%s: %s qv=%v %v, want %s qv=%v %v", c.name, i.Kind, i.QuantumVulnerable, i.Risk, c.kind, c.qv, c.risk)
		}
	}
}
