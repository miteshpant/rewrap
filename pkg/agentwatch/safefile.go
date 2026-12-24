// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"errors"
	"io"
	"os"
)

// maxConfig caps what is read of one config or settings file.
const maxConfig = 4 << 20

var errNotRegular = errors.New("not a regular file")

// openRegular opens a file from a user's home for reading, refusing
// anything but a regular file: a FIFO or device named mcp.json in a cloned
// repository would otherwise block the scan for ever. It opens without
// blocking first, so a file swapped for a FIFO after a check cannot hang
// it either.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	clearNonblock(f)
	return f, nil
}

// readRegular reads a regular file of at most max bytes.
func readRegular(path string, max int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("larger than agentwatch reads")
	}
	// A byte-order mark, as Windows editors write: JSON and TOML readers
	// refuse it, which would hide the whole file.
	return bytes.TrimPrefix(b, utf8BOM), nil
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}
