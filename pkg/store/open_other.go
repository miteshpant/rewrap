//go:build !unix

package store

import "os"

const openFlags = os.O_RDONLY
