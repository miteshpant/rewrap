//go:build !unix

package store

import (
	"fmt"
	"os"
)

func fileVersion(fi os.FileInfo) (string, error) {
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano()), nil
}

func copyOwner(os.FileInfo, string) error { return nil }

func syncDir(string) error { return nil }
