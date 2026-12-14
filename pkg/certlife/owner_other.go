//go:build !unix

package certlife

import "os"

const noFollow = 0

func keepOwner(*os.File, os.FileInfo) error { return nil }
