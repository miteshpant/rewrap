package cmsx

import "testing"

// FuzzParse: any input is parsed, and decryption attempted, without
// panicking or unbounded allocation.
func FuzzParse(f *testing.F) {
	priv, pub, _ := GenerateKEMKey("ML-KEM-768")
	keys, _ := ParsePrivateKeys(priv)
	rs, _ := ParseRecipients(pub)
	der, _ := Encrypt([]byte("seed"), nil, rs)
	f.Add(der)
	f.Add([]byte{0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0x00, 0x00})
	f.Add([]byte("Content-Type: application/pkcs7-mime; smime-type=enveloped-data\n\nMIAGCSqGSIb3DQEHA6CAMIACAQA=\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data)
		if err != nil {
			return
		}
		m.Recipients()
		m.Decrypt(keys)
	})
}
