// Package license verifies Rewrap Enterprise license keys: a JSON document
// signed with the vendor's Ed25519 key.
//
// Rewrap Enterprise. See ee/LICENSE.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// VendorPublicKey (hex Ed25519) is set at build time with
// -ldflags "-X github.com/miteshpant/rewrap/ee/license.VendorPublicKey=...".
// Without it every installation runs in evaluation mode.
var VendorPublicKey = ""

// Statuses.
const (
	Licensed   = "licensed"
	Evaluation = "evaluation"
	Expired    = "expired"
	Invalid    = "invalid"
)

const prefix = "rwl1."

// License is the signed document.
type License struct {
	Customer string    `json:"customer"`
	Edition  string    `json:"edition,omitempty"`
	Seats    int       `json:"seats,omitempty"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
	Features []string  `json:"features,omitempty"`
}

// Status is what the server reports.
type Status struct {
	Status   string     `json:"status"`
	Customer string     `json:"customer,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	Features []string   `json:"features,omitempty"`
	Message  string     `json:"message,omitempty"`
}

// Sign produces a license key.
func Sign(l License, priv ed25519.PrivateKey) (string, error) {
	if l.Issued.IsZero() {
		l.Issued = time.Now().UTC()
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, payload)
	return prefix + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks a license key against a public key.
func Verify(text string, pub ed25519.PublicKey) (*License, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(text), prefix)
	if !ok {
		return nil, errors.New("license: unknown format")
	}
	p, s, ok := strings.Cut(body, ".")
	if !ok {
		return nil, errors.New("license: malformed")
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := base64.RawURLEncoding.DecodeString(s)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("license: signature does not verify")
	}
	var l License
	if err := json.Unmarshal(payload, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// Check returns the status of a license key ("" means none).
func Check(text string, pub ed25519.PublicKey) Status {
	if strings.TrimSpace(text) == "" {
		return Status{Status: Evaluation, Message: "Evaluation mode: production use requires a license."}
	}
	l, err := Verify(text, pub)
	if err != nil {
		return Status{Status: Invalid, Message: err.Error()}
	}
	st := Status{Customer: l.Customer, Expires: &l.Expires, Features: l.Features}
	if time.Now().After(l.Expires) {
		st.Status, st.Message = Expired, "The license has expired."
		return st
	}
	st.Status = Licensed
	return st
}

func vendorKey() ed25519.PublicKey {
	b, err := hex.DecodeString(VendorPublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}

// Extension reports the license status at GET /api/v1/ee/license.
type Extension struct{ File string }

// Name implements server.Extension.
func (*Extension) Name() string { return "license" }

// Register implements server.Extension.
func (x *Extension) Register(s *server.Server) error {
	s.Route("GET /api/v1/ee/license", api.RoleViewer, func(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
		text := ""
		if x.File != "" {
			b, err := os.ReadFile(x.File)
			if err != nil {
				server.WriteJSON(w, 200, Status{Status: Invalid, Message: "license file unreadable"})
				return
			}
			text = string(b)
		}
		st := Check(text, vendorKey())
		if text != "" && vendorKey() == nil {
			st = Status{Status: Evaluation, Message: "This build has no vendor key; license keys cannot be verified."}
		}
		server.WriteJSON(w, 200, st)
	})
	return nil
}
