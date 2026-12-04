// Command rewrap-license creates the vendor key pair and signs Rewrap
// Enterprise license keys.
//
//	rewrap-license keygen -out vendor.key        # prints the public key for -ldflags
//	rewrap-license sign -key vendor.key -customer "Acme" -expires 2027-12-31 > acme.license
//	rewrap-license verify -pub <hex> acme.license
//
// Rewrap Enterprise. See ee/LICENSE.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/ee/license"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rewrap-license:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rewrap-license keygen|sign|verify [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := fs.String("out", "vendor.key", "private key file (keep it secret)")
		fs.Parse(os.Args[2:])
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(*out, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
			fail(err)
		}
		fmt.Printf("Private key written to %s.\nBuild servers with:\n  -ldflags \"-X github.com/miteshpant/rewrap/ee/license.VendorPublicKey=%s\"\n", *out, hex.EncodeToString(pub))
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		keyFile := fs.String("key", "vendor.key", "vendor private key")
		customer := fs.String("customer", "", "customer name")
		expires := fs.String("expires", "", "expiry date (YYYY-MM-DD)")
		seats := fs.Int("seats", 0, "seats (0 = unlimited)")
		features := fs.String("features", "sso,compliance,audit-export", "comma-separated features")
		fs.Parse(os.Args[2:])
		seed, err := os.ReadFile(*keyFile)
		if err != nil {
			fail(err)
		}
		b, err := hex.DecodeString(strings.TrimSpace(string(seed)))
		if err != nil || len(b) != ed25519.SeedSize {
			fail(fmt.Errorf("%s is not a vendor key", *keyFile))
		}
		exp, err := time.Parse("2006-01-02", *expires)
		if err != nil || *customer == "" {
			fail(fmt.Errorf("-customer and -expires YYYY-MM-DD are required"))
		}
		text, err := license.Sign(license.License{Customer: *customer, Edition: "enterprise", Seats: *seats,
			Expires: exp.Add(24*time.Hour - time.Second), Features: strings.Split(*features, ",")}, ed25519.NewKeyFromSeed(b))
		if err != nil {
			fail(err)
		}
		fmt.Println(text)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		pub := fs.String("pub", "", "vendor public key (hex)")
		fs.Parse(os.Args[2:])
		b, err := hex.DecodeString(*pub)
		if err != nil || fs.NArg() != 1 {
			fail(fmt.Errorf("usage: rewrap-license verify -pub <hex> <license-file>"))
		}
		text, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fail(err)
		}
		st := license.Check(string(text), b)
		fmt.Printf("%s: %s %v\n", st.Status, st.Customer, st.Expires)
		if st.Status != license.Licensed {
			os.Exit(1)
		}
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
