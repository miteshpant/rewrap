//go:build hsm && cgo

package main

// Builds with -tags hsm (cgo enabled) add the PKCS#11 HSM provider to
// --kms-config / kms_config ("pkcs11" section). See ee/LICENSE.
import _ "github.com/miteshpant/rewrap/ee/hsm"
