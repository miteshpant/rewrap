//go:build windows

package winstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/miteshpant/rewrap/pkg/scan"
)

var (
	crypt32                = windows.NewLazySystemDLL("crypt32.dll")
	ncrypt                 = windows.NewLazySystemDLL("ncrypt.dll")
	procGetContextProperty = crypt32.NewProc("CertGetCertificateContextProperty")
	procNCryptGetProperty  = ncrypt.NewProc("NCryptGetProperty")
	procNCryptFreeObject   = ncrypt.NewProc("NCryptFreeObject")
)

const (
	certKeyProvInfoPropID = 2
	ncryptAllowExport     = 0x1
	ncryptAllowPlainExp   = 0x2
)

// cryptKeyProvInfo is CRYPT_KEY_PROV_INFO.
type cryptKeyProvInfo struct {
	ContainerName *uint16
	ProvName      *uint16
	ProvType      uint32
	Flags         uint32
	ProvParamN    uint32
	ProvParam     uintptr
	KeySpec       uint32
}

// Supported reports whether stores can be read on this system.
func Supported() bool { return true }

// ReadStore returns the certificates in a system store, read-only.
func ReadStore(store string) ([]Entry, error) {
	loc, name, err := ParseStore(store)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.CERT_STORE_READONLY_FLAG | windows.CERT_STORE_OPEN_EXISTING_FLAG)
	if loc == "LocalMachine" {
		flags |= windows.CERT_SYSTEM_STORE_LOCAL_MACHINE
	} else {
		flags |= windows.CERT_SYSTEM_STORE_CURRENT_USER
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, flags, uintptr(unsafe.Pointer(n)))
	if err != nil {
		return nil, fmt.Errorf("winstore: open %s: %w", store, err)
	}
	defer windows.CertCloseStore(h, 0)
	var out []Entry
	var ctx *windows.CertContext
	for {
		ctx, err = windows.CertEnumCertificatesInStore(h, ctx)
		if err != nil {
			if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return out, fmt.Errorf("winstore: read %s: %w", store, err)
		}
		if ctx == nil {
			break
		}
		der := append([]byte{}, unsafe.Slice(ctx.EncodedCert, ctx.Length)...)
		e := Entry{Store: loc + `\` + name, DER: der}
		e.HasKey, e.Provider = keyProvider(ctx)
		if e.HasKey {
			e.Exportable = exportable(ctx)
		}
		out = append(out, e)
	}
	return out, nil
}

// keyProvider reads CERT_KEY_PROV_INFO_PROP_ID: whether the certificate
// has an associated private key, and the provider that holds it. The key
// itself is not opened.
func keyProvider(ctx *windows.CertContext) (bool, string) {
	var size uint32
	r, _, _ := procGetContextProperty.Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&size)))
	if r == 0 || size < uint32(unsafe.Sizeof(cryptKeyProvInfo{})) {
		return false, ""
	}
	buf := make([]byte, size)
	r, _, _ = procGetContextProperty.Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfoPropID, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return true, ""
	}
	info := (*cryptKeyProvInfo)(unsafe.Pointer(&buf[0]))
	return true, windows.UTF16PtrToString(info.ProvName)
}

// exportable opens the CNG key handle silently (no prompt, no use of the
// key) and reads its export policy. "" when it cannot tell: a legacy
// CryptoAPI key, or no permission to open a machine key.
func exportable(ctx *windows.CertContext) string {
	var key windows.Handle
	var spec uint32
	var mustFree bool
	err := windows.CryptAcquireCertificatePrivateKey(ctx,
		windows.CRYPT_ACQUIRE_SILENT_FLAG|windows.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, nil, &key, &spec, &mustFree)
	if err != nil || spec != windows.CERT_NCRYPT_KEY_SPEC {
		return ""
	}
	if mustFree {
		defer procNCryptFreeObject.Call(uintptr(key))
	}
	prop, _ := windows.UTF16PtrFromString("Export Policy")
	var policy, got uint32
	r, _, _ := procNCryptGetProperty.Call(uintptr(key), uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&policy)), 4, uintptr(unsafe.Pointer(&got)), 0)
	if r != 0 {
		return ""
	}
	if policy&(ncryptAllowExport|ncryptAllowPlainExp) != 0 {
		return "yes"
	}
	return "no"
}

// Scan reads the stores (DefaultStores when none) and returns a result.
// A store that does not exist or cannot be opened is reported as an error
// in the result; the others are still read.
func Scan(_ context.Context, stores []string, o scan.Options) (*scan.Result, error) {
	if len(stores) == 0 {
		stores = DefaultStores
	}
	host, _ := os.Hostname()
	var entries []Entry
	var errs []string
	for _, s := range stores {
		es, err := ReadStore(s)
		if err != nil {
			errs = append(errs, err.Error())
		}
		entries = append(entries, es...)
	}
	res := ScanEntries(host, "Windows certificate stores", entries, o)
	for _, e := range errs {
		res.AddError(e)
	}
	if len(errs) > 0 {
		res.Finish()
	}
	return res, nil
}
