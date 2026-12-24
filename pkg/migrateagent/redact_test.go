// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"strings"
	"testing"
)

// Every secret shape a reviewer found reaching the model is redacted, put
// back unchanged, and nothing that is code gets a placeholder.
func TestRedactionMoreShapes(t *testing.T) {
	for _, c := range []struct{ name, src, secret string }{
		{"hmac key name", `signingKey = []byte("my-hmac-signing-key-2024")`, "my-hmac-signing-key-2024"},
		{"snake key name", `HMAC_KEY = b"supersecretvalue"`, "supersecretvalue"},
		{"key passphrase", `masterKey = "correct horse battery staple"`, "correct horse battery staple"},
		{"short base64", `aesKey = "q83vEjRWeJCrze8SNFZ4kA=="`, "q83vEjRWeJCrze8SNFZ4kA=="},
		{"short base64 any name", `var iv = "q83vEjRWeJCrze8SNFZ4kA=="`, "q83vEjRWeJCrze8SNFZ4kA=="},
		{"go byte array", `rawKey = []byte{0x8f, 0x1a, 0x22, 0x9c, 0x01, 0x77, 0xaa, 0x10, 0x8f, 0x1a, 0x22, 0x9c, 0x01, 0x77, 0xaa, 0x10}`, "0x8f, 0x1a, 0x22"},
		{"java byte array", "byte[] k = new byte[]{(byte) 0x8f, 0x1a, 0x22, (byte) 0x9c, 0x01, 0x77, (byte) 0xaa, 0x10,\n (byte) 0x8f, 0x1a, 0x22, 0x9c, 0x01, 0x77, 0x2a, 0x10};", "(byte) 0x8f, 0x1a"},
		{"python hex bytes", `k = b"\x8f\x1a\x22\x9c\x01\x77\xaa\x10\x8f\x1a\x22\x9c\x01\x77\xaa\x10"`, `\x8f\x1a\x22`},
		{"stripe live", `stripe = "sk_` + "live_" + `51HqLyjWDarjtT1zdp7dcXyz"`, "sk_" + "live_51HqLyjWDarjtT1zdp7dcXyz"},
		{"stripe restricted", `s := "rk_` + "test_" + `51HqLyjWDarjtT1zdp7"`, "rk_" + "test_51HqLyjWDarjtT1zdp7"},
		{"azure account key", `azure = "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;EndpointSuffix=core.windows.net"`, "Eby8vdM02xNOcqFlqUwJPLlmEtl"},
		{"azure sas key", `c = "Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=root;SharedAccessKey=abcDEF123ghiJKL456mno=;"`, "abcDEF123ghiJKL456mno="},
		{"slack webhook", `slackHook = "https://hooks.slack` + ".com" + `/services/T024BE7LD/B01ABCDEF12/abcDEFghiJKLmnoPQRstuVWX"`, "abcDEFghiJKLmnoPQRstuVWX"},
		{"discord webhook", `h = "https://discord.com/api/webhooks/123456789012345678/abcDEFghiJKLmnoPQRstuVWX"`, "abcDEFghiJKLmnoPQRstuVWX"},
		{"short dsn password", `dsn = "host=db user=app password=pw1 dbname=x"`, "pw1"},
		{"short url query password", `u = "jdbc:x://db/app?user=a&password=ab&ssl=1"`, "=ab&"},
		{"short quoted password", `password = "pw1"`, `"pw1"`},
		{"headerless pem body", "pemNoHeader = `MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\nNMoSfm76oqFvAp8Gy0iz5sxjZmSnXyCdPEovGhLa0VzMaQ8s+CLOyS56YyCFGeJZ`", "MzEfYyjiWA4R4"},
		{"pem body in java string", `String k = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj" +` + "\n" + `    "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu";`, "MzEfYyjiWA4R4"},
		{"sendgrid", `sendgrid = "SG` + ".ngeV" + `fQFYQlKU0ufo8x5d1A.TwL2iGABf9DHoTf-09kqeF8tAmbihYzrnopKc-1s5cr"`, "SG" + ".ngeVfQFYQlKU0ufo8x5d1A"},
		{"twilio key", `twilio = "SK` + "a1b2c3" + `d4e5f60718293a4b5c6d7e8f90"`, "SK" + "a1b2c3d4e5f60718293a4b5c6d7e8f90"},
		{"gcp key id", `gcp = {"type":"service_account","private_key_id":"1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"}`, "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"},
	} {
		r := NewRedactor()
		out := r.Redact(c.src)
		if strings.Contains(out, c.secret) {
			t.Errorf("%s: %q not redacted:\n%s", c.name, c.secret, out)
			continue
		}
		back, err := r.Restore(out, out)
		if err != nil || back != c.src {
			t.Errorf("%s: restore gave %q, %v", c.name, back, err)
		}
	}
}

// Code the model has to read or change keeps no placeholder: algorithm
// names, paths, environment variable names and identifiers.
func TestRedactionLeavesCode(t *testing.T) {
	for _, src := range []string{
		`keyAlg := "RSA-OAEP-256"`,
		`signingKey = "aes-256-gcm"`,
		`curveKey = "P-256"`,
		`jwtKey = "HS256"`,
		`privateKey = "secp256r1"`,
		`keyFile = "/etc/ssl/private/server.key"`,
		`tlsKey = "./certs/server.key"`,
		`apiKey = os.Getenv("API_KEY")`,
		`keyEnv = "SIGNING_KEY"`,
		`mapKey = "publicKeyPem"`,
		`kid := "ML-KEM-768"`,
		`password = os.Getenv("PW")`,
		`password = ""`,
		`buf := []byte{0x01, 0x02, 0x03}`,
		`url = "https://example.com/hooks"`,
		`var pwd = "${DB_PASS}"`,
		`tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}`,
	} {
		r := NewRedactor()
		if out := r.Redact(src); out != src {
			t.Errorf("code redacted: %q -> %q", src, out)
		}
	}
}

func TestPlainAndTerminalText(t *testing.T) {
	in := "ok\x1b[2K\x1b[1A\u202eevil\u200b\r\nnext\tline\x07\u009b"
	if got := PlainText(in); got != "ok[2K[1Aevil\nnext\tline" {
		t.Errorf("PlainText: %q", got)
	}
	if got := TerminalSafe(in); got != `ok\x1b[2K\x1b[1A\u202eevil\u200b`+"\r\nnext\tline"+`\x07\u009b` {
		t.Errorf("TerminalSafe: %q", got)
	}
	if got := TerminalSafe("bad\xffbyte"); got != `bad\xffbyte` {
		t.Errorf("TerminalSafe: %q", got)
	}
}
