package escrow

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

// Agent can open secrets sealed to its public key.
type Agent struct{ key *rsa.PrivateKey }

// NewAgent makes a new key pair.
func NewAgent() (*Agent, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Agent{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Agent) PublicKey() []byte {
	return x509.MarshalPKCS1PublicKey(&r.key.PublicKey)
}

// Deposit seals a secret (up to 64 bytes) to a public key from PublicKey.
func Deposit(pub, secret []byte) ([]byte, error) {
	rk, err := x509.ParsePKCS1PublicKey(pub)
	if err != nil {
		return nil, err
	}
	return rsa.EncryptPKCS1v15(rand.Reader, rk, secret)
}

// Withdraw opens what Deposit sealed.
func (r *Agent) Withdraw(blob []byte) ([]byte, error) {
	return rsa.DecryptPKCS1v15(rand.Reader, r.key, blob)
}
