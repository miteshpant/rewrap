package corpus

import (
	crand "crypto/rand"
	"math/rand"
	mrand2 "math/rand/v2"
	"time"
)

// Positive: math/rand used to make a key.
func weakKey() []byte {
	key := make([]byte, 32)
	rand.Read(key) // want "go-math-rand-secret"
	return key
}

// Positive: token built from math/rand values.
func weakToken() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	token := make([]byte, 24)
	for i := range token {
		token[i] = letters[rand.Intn(len(letters))] // want "go-math-rand-secret"
	}
	return string(token)
}

// Positive: math/rand/v2 for a session secret.
func weakSecret() uint64 {
	secret := mrand2.Uint64() // want "go-math-rand-secret"
	return secret
}

// Positive: password reset code.
func resetCode() int {
	otp := rand.Intn(1000000) // want "go-math-rand-secret"
	return otp
}

// Negative: jitter for retries.
func backoff(attempt int) time.Duration {
	jitter := time.Duration(rand.Int63n(int64(time.Second)))
	return time.Duration(attempt)*time.Second + jitter
}

// Negative: shuffling test data.
func shuffle(xs []int) {
	rand.Shuffle(len(xs), func(i, j int) { xs[i], xs[j] = xs[j], xs[i] })
}

// Negative: crypto/rand for keys.
func goodKey() []byte {
	key := make([]byte, 32)
	if _, err := crand.Read(key); err != nil {
		panic(err)
	}
	return key
}

// Negative: picking a server.
func pick(servers []string) string {
	return servers[mrand2.IntN(len(servers))]
}

// Negative: random test payload, not a secret.
func payload() []byte {
	b := make([]byte, 1<<20)
	rand.Read(b)
	return b
}

// Positive: random bytes for a session ID.
func sessionID() []byte {
	sessionID := make([]byte, 16)
	rand.Read(sessionID) // want "go-math-rand-secret"
	return sessionID
}
