//go:build cgo

// Package hsm wraps RWP data keys with an AES-256 key held in a hardware
// security module through PKCS#11 (Thales Luna, Entrust nShield, Utimaco,
// AWS CloudHSM, YubiHSM 2, SoftHSM for testing). The key never leaves the
// HSM; wrapping uses CKM_AES_GCM with additional data "rewrap/v1".
//
// Enable it in a KMS config file:
//
//	{"pkcs11": {"module": "/usr/lib/softhsm/libsofthsm2.so", "token_label": "rewrap", "key_label": "rewrap-kek"}}
//
// with the user PIN in $REWRAP_HSM_PIN. Build the CLI or agent with -tags hsm (cgo required).
//
// SPDX-License-Identifier: Apache-2.0 (see ee/hsm/LICENSE).
package hsm

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/miekg/pkcs11"

	"github.com/miteshpant/rewrap/pkg/kms"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

func init() {
	kms.RegisterFactory("pkcs11", func(raw json.RawMessage) (kms.Provider, error) {
		var c Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		return Open(c)
	})
}

// Config selects the module, token and key.
type Config struct {
	Module     string `json:"module"`
	TokenLabel string `json:"token_label"`
	KeyLabel   string `json:"key_label"`
	PINEnv     string `json:"pin_env,omitempty"`    // default REWRAP_HSM_PIN
	CreateKey  bool   `json:"create_key,omitempty"` // generate the AES-256 key if missing
}

// HSM is a kms.Provider backed by PKCS#11.
type HSM struct {
	mu      sync.Mutex
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	kid     string
}

const aad = "rewrap/v1"

// Open loads the module, logs in and finds (or creates) the key.
func Open(c Config) (*HSM, error) {
	if c.Module == "" || c.TokenLabel == "" || c.KeyLabel == "" {
		return nil, errors.New("pkcs11: module, token_label and key_label are required")
	}
	env := c.PINEnv
	if env == "" {
		env = "REWRAP_HSM_PIN"
	}
	pin := os.Getenv(env)
	if pin == "" {
		return nil, fmt.Errorf("pkcs11: user PIN not set (%s)", env)
	}
	ctx := pkcs11.New(c.Module)
	if ctx == nil {
		return nil, fmt.Errorf("pkcs11: cannot load module %s", c.Module)
	}
	if err := ctx.Initialize(); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
		ctx.Destroy()
		return nil, fmt.Errorf("pkcs11: initialize: %w", err)
	}
	h := &HSM{ctx: ctx, kid: fmt.Sprintf("pkcs11:token=%s;object=%s", c.TokenLabel, c.KeyLabel)}
	slot, err := h.findSlot(c.TokenLabel)
	if err != nil {
		h.Close()
		return nil, err
	}
	if h.session, err = ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION); err != nil {
		h.Close()
		return nil, fmt.Errorf("pkcs11: open session: %w", err)
	}
	if err := ctx.Login(h.session, pkcs11.CKU_USER, pin); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
		h.Close()
		return nil, fmt.Errorf("pkcs11: login: %w", err)
	}
	if h.key, err = h.findKey(c.KeyLabel); err != nil {
		if !c.CreateKey {
			h.Close()
			return nil, err
		}
		if h.key, err = h.createKey(c.KeyLabel); err != nil {
			h.Close()
			return nil, err
		}
	}
	return h, nil
}

func (h *HSM) findSlot(label string) (uint, error) {
	slots, err := h.ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("pkcs11: slots: %w", err)
	}
	for _, s := range slots {
		ti, err := h.ctx.GetTokenInfo(s)
		if err == nil && ti.Label == label {
			return s, nil
		}
	}
	return 0, fmt.Errorf("pkcs11: no token labelled %q", label)
}

func (h *HSM) findKey(label string) (pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if err := h.ctx.FindObjectsInit(h.session, tmpl); err != nil {
		return 0, err
	}
	objs, _, err := h.ctx.FindObjects(h.session, 2)
	h.ctx.FindObjectsFinal(h.session)
	if err != nil {
		return 0, err
	}
	if len(objs) != 1 {
		return 0, fmt.Errorf("pkcs11: expected one AES key labelled %q, found %d", label, len(objs))
	}
	return objs[0], nil
}

func (h *HSM) createKey(label string) (pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, 32),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
	}
	k, err := h.ctx.GenerateKey(h.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)}, tmpl)
	if err != nil {
		return 0, fmt.Errorf("pkcs11: generate key: %w", err)
	}
	return k, nil
}

// Close logs out and unloads the module.
func (h *HSM) Close() {
	if h.ctx == nil {
		return
	}
	if h.session != 0 {
		h.ctx.Logout(h.session)
		h.ctx.CloseSession(h.session)
	}
	h.ctx.Finalize()
	h.ctx.Destroy()
	h.ctx = nil
}

// Type implements kms.Provider.
func (h *HSM) Type() string { return "kms:pkcs11" }

// Wrap implements rwp.Wrapper: wrapped = IV (12) || AES-GCM(ciphertext || tag).
func (h *HSM) Wrap(dek []byte) (rwp.Recipient, error) {
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return rwp.Recipient{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	params := pkcs11.NewGCMParams(iv, []byte(aad), 128)
	defer params.Free()
	if err := h.ctx.EncryptInit(h.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, params)}, h.key); err != nil {
		return rwp.Recipient{}, fmt.Errorf("pkcs11: encrypt: %w", err)
	}
	ct, err := h.ctx.Encrypt(h.session, dek)
	if err != nil {
		return rwp.Recipient{}, fmt.Errorf("pkcs11: encrypt: %w", err)
	}
	return rwp.Recipient{Type: h.Type(), KID: h.kid, Wrapped: append(iv, ct...)}, nil
}

// Unwrap implements rwp.Unwrapper.
func (h *HSM) Unwrap(r rwp.Recipient) ([]byte, error) {
	if r.Type != h.Type() || r.KID != h.kid {
		return nil, rwp.ErrNotForMe
	}
	if len(r.Wrapped) < 12+16 {
		return nil, errors.New("pkcs11: wrapped key too short")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	params := pkcs11.NewGCMParams(r.Wrapped[:12], []byte(aad), 128)
	defer params.Free()
	if err := h.ctx.DecryptInit(h.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, params)}, h.key); err != nil {
		return nil, fmt.Errorf("pkcs11: decrypt: %w", err)
	}
	pt, err := h.ctx.Decrypt(h.session, r.Wrapped[12:])
	if err != nil {
		return nil, fmt.Errorf("pkcs11: decrypt: %w", err)
	}
	return pt, nil
}
