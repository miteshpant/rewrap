// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/miteshpant/rewrap/pkg/sources"
)

// Path adds a local folder or file (a share mounted on this machine) as a
// path source, by its absolute path. It must exist.
func (f *Finder) Path(p string) error {
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		return fmt.Errorf("path %s: %w", p, err)
	}
	f.Add(sources.Source{Type: sources.TypePath, Location: abs, FoundBy: "path"})
	return nil
}
