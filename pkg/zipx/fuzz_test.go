package zipx

import (
	"bytes"
	"io"
	"testing"
)

// FuzzUpgrade: any archive is upgraded or refused without panicking.
func FuzzUpgrade(f *testing.F) {
	var seed bytes.Buffer
	in := zipCryptoArchive(&testing.T{}, "pw", map[string][]byte{"a.txt": []byte("hello hello hello"), "b.bin": {1, 2, 3}}, map[string][]byte{"c": []byte("plain")})
	seed.Write(in)
	f.Add(seed.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		Upgrade(io.Discard, bytes.NewReader(data), int64(len(data)), []byte("pw"), nil)
	})
}
