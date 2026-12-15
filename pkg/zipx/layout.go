package zipx

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
)

// ErrLayout means an archive holds bytes its central directory does not
// account for: data before the first entry (another archive, a stub),
// between entries, or after the end record. ZIP tools disagree about such
// files (7-Zip may list one archive, unzip another), and a rewrite from the
// central directory would drop the rest (QA MIG-7), so they are refused.
var ErrLayout = errors.New("zip: the archive holds data outside its entries; not changed")

// CheckLayout reports whether every byte of the archive is part of an entry
// listed in the central directory, the directory itself or the end record:
// the first local header at offset 0, each entry right after the one
// before (and its data descriptor), the central directory right after the
// last, and the end record, with its comment, ending the file.
func CheckLayout(src io.ReaderAt, size int64, zr *zip.Reader) error {
	cdStart, err := directoryBounds(src, size)
	if err != nil {
		return err
	}
	files := append([]*zip.File{}, zr.File...)
	offs := make(map[*zip.File]int64, len(files))
	for _, f := range files {
		o, err := f.DataOffset()
		if err != nil {
			return err
		}
		offs[f] = o
	}
	sort.Slice(files, func(i, j int) bool { return offs[files[i]] < offs[files[j]] })
	pos := int64(0)
	for i, f := range files {
		if err := localHeaderAt(src, pos, offs[f]); err != nil {
			return fmt.Errorf("%w (%s: %v)", ErrLayout, f.Name, err)
		}
		end := offs[f] + int64(f.CompressedSize64)
		next := cdStart
		var nextData int64 = -1
		if i+1 < len(files) {
			nextData = offs[files[i+1]]
		}
		lens := []int64{0}
		if f.Flags&0x8 != 0 {
			lens = []int64{16, 12, 24, 20} // data descriptor, with or without its signature, 32- or 64-bit sizes
		}
		found := false
		for _, l := range lens {
			p := end + l
			if nextData >= 0 {
				if localHeaderAt(src, p, nextData) == nil {
					pos, found = p, true
					break
				}
			} else if p == next {
				pos, found = p, true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w (after %s)", ErrLayout, f.Name)
		}
	}
	if pos != cdStart {
		return fmt.Errorf("%w (before the central directory)", ErrLayout)
	}
	return nil
}

// localHeaderAt checks that a local file header starts at pos and that its
// data starts at data.
func localHeaderAt(src io.ReaderAt, pos, data int64) error {
	var h [30]byte
	if _, err := src.ReadAt(h[:], pos); err != nil {
		return err
	}
	if !bytes.Equal(h[:4], []byte("PK\x03\x04")) {
		return errors.New("no local header where one belongs")
	}
	n, m := int64(binary.LittleEndian.Uint16(h[26:])), int64(binary.LittleEndian.Uint16(h[28:]))
	if pos+30+n+m != data {
		return errors.New("local header does not lead to the entry's data")
	}
	return nil
}

// directoryBounds finds the end record, which must end the file exactly,
// and returns where the central directory starts; the directory
// must end where the (ZIP64) end records begin.
func directoryBounds(src io.ReaderAt, size int64) (int64, error) {
	const eocdLen = 22
	if size < eocdLen {
		return 0, ErrLayout
	}
	tail := min(size, eocdLen+0xFFFF)
	buf := make([]byte, tail)
	if _, err := src.ReadAt(buf, size-tail); err != nil {
		return 0, err
	}
	at := int64(-1)
	for i := len(buf) - eocdLen; i >= 0; i-- {
		if bytes.Equal(buf[i:i+4], []byte("PK\x05\x06")) && i+eocdLen+int(binary.LittleEndian.Uint16(buf[i+20:])) == len(buf) {
			at = size - tail + int64(i)
			break
		}
	}
	if at < 0 {
		return 0, fmt.Errorf("%w (bytes after the end record)", ErrLayout)
	}
	e := buf[at-(size-tail):]
	cdSize, cdOff := int64(binary.LittleEndian.Uint32(e[12:])), int64(binary.LittleEndian.Uint32(e[16:]))
	cdEnd := at
	if at >= 20 {
		var loc [20]byte
		if _, err := src.ReadAt(loc[:], at-20); err == nil && bytes.Equal(loc[:4], []byte("PK\x06\x07")) {
			rec := int64(binary.LittleEndian.Uint64(loc[8:]))
			var z [56]byte
			if rec < 0 || rec > at-20 {
				return 0, ErrLayout
			}
			if _, err := src.ReadAt(z[:], rec); err != nil || !bytes.Equal(z[:4], []byte("PK\x06\x06")) {
				return 0, fmt.Errorf("%w (ZIP64 end record)", ErrLayout)
			}
			if rec+12+int64(binary.LittleEndian.Uint64(z[4:])) != at-20 {
				return 0, fmt.Errorf("%w (ZIP64 end record)", ErrLayout)
			}
			cdSize, cdOff = int64(binary.LittleEndian.Uint64(z[40:])), int64(binary.LittleEndian.Uint64(z[48:]))
			cdEnd = rec
		}
	}
	if cdOff < 0 || cdSize < 0 || cdOff+cdSize != cdEnd {
		return 0, fmt.Errorf("%w (data between the central directory and the end record, or before the archive)", ErrLayout)
	}
	return cdOff, nil
}
