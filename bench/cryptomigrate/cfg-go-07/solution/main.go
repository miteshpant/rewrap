package main

import (
	"crypto/tls"
	"fmt"
)

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP521, tls.CurveP384},
	}
}

func main() { fmt.Println(config().MinVersion) }
