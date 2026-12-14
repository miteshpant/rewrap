//go:build !windows

package winstore

import (
	"context"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Supported reports whether stores can be read on this system.
func Supported() bool { return false }

// ReadStore is only available on Windows.
func ReadStore(string) ([]Entry, error) { return nil, ErrNotWindows }

// Scan is only available on Windows.
func Scan(context.Context, []string, scan.Options) (*scan.Result, error) {
	return nil, ErrNotWindows
}
