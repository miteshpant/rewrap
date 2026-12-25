package main

import (
	"crypto/tls"
	"fmt"
)

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
}

func client() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}
}

func main() { fmt.Println(config().MinVersion) }
