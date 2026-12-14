package cmsx

import (
	"bytes"
	"errors"
)

// maxDepth bounds nesting while normalizing.
const maxDepth = 64

// toDER converts BER (indefinite lengths, constructed strings, as OpenSSL
// and S/MIME agents stream them) to DER, which encoding/asn1 requires.
// Constructed OCTET/BIT/character strings are flattened to primitive ones.
// Sets are not re-sorted: nothing here signs or compares them.
func toDER(in []byte) ([]byte, error) {
	var out bytes.Buffer
	rest, err := berElement(in, &out, 0)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimRight(rest, "\x00")) != 0 {
		return nil, errors.New("cms: trailing data")
	}
	return out.Bytes(), nil
}

// berHeader parses a tag and length. length -1 means indefinite.
func berHeader(in []byte) (tag []byte, constructed bool, length int, rest []byte, err error) {
	if len(in) < 2 {
		return nil, false, 0, nil, errors.New("cms: truncated")
	}
	i := 1
	if in[0]&0x1f == 0x1f { // high tag number
		for i < len(in) && in[i]&0x80 != 0 {
			i++
		}
		i++
		if i >= len(in) || i > 6 {
			return nil, false, 0, nil, errors.New("cms: bad tag")
		}
	}
	tag, constructed = in[:i], in[0]&0x20 != 0
	l := in[i]
	i++
	switch {
	case l < 0x80:
		length = int(l)
	case l == 0x80:
		if !constructed {
			return nil, false, 0, nil, errors.New("cms: indefinite primitive")
		}
		length = -1
	default:
		n := int(l & 0x7f)
		if n > 4 || i+n > len(in) {
			return nil, false, 0, nil, errors.New("cms: bad length")
		}
		for _, b := range in[i : i+n] {
			length = length<<8 | int(b)
		}
		i += n
		if length < 0 {
			return nil, false, 0, nil, errors.New("cms: bad length")
		}
	}
	if length > len(in)-i {
		return nil, false, 0, nil, errors.New("cms: truncated")
	}
	return tag, constructed, length, in[i:], nil
}

func putLength(out *bytes.Buffer, n int) {
	switch {
	case n < 0x80:
		out.WriteByte(byte(n))
	case n < 0x100:
		out.Write([]byte{0x81, byte(n)})
	case n < 0x10000:
		out.Write([]byte{0x82, byte(n >> 8), byte(n)})
	case n < 0x1000000:
		out.Write([]byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)})
	default:
		out.Write([]byte{0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	}
}

// stringTag reports universal string types whose constructed BER form is
// flattened (OCTET STRING, BIT STRING is left alone: rare here).
func stringTag(t byte) bool {
	switch t & 0x1f {
	case 0x04, 0x0c, 0x13, 0x16, 0x1e:
		return t&0xc0 == 0
	}
	return false
}

func berElement(in []byte, out *bytes.Buffer, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, errors.New("cms: nested too deeply")
	}
	tag, constructed, length, rest, err := berHeader(in)
	if err != nil {
		return nil, err
	}
	if !constructed {
		out.Write(tag)
		putLength(out, length)
		out.Write(rest[:length])
		return rest[length:], nil
	}
	var body bytes.Buffer
	var after []byte
	if length >= 0 {
		content := rest[:length]
		for len(content) > 0 {
			if content, err = berElement(content, &body, depth+1); err != nil {
				return nil, err
			}
		}
		after = rest[length:]
	} else {
		content := rest
		for {
			if len(content) >= 2 && content[0] == 0 && content[1] == 0 {
				after = content[2:]
				break
			}
			if len(content) == 0 {
				return nil, errors.New("cms: missing end of contents")
			}
			if content, err = berElement(content, &body, depth+1); err != nil {
				return nil, err
			}
		}
	}
	if len(tag) == 1 && stringTag(tag[0]) {
		// Constructed string: concatenate the (now DER) primitive pieces.
		flat, err := concatPieces(body.Bytes())
		if err != nil {
			return nil, err
		}
		out.WriteByte(tag[0] &^ 0x20)
		putLength(out, len(flat))
		out.Write(flat)
		return after, nil
	}
	out.Write(tag)
	putLength(out, body.Len())
	out.Write(body.Bytes())
	return after, nil
}

func concatPieces(b []byte) ([]byte, error) {
	var flat []byte
	for len(b) > 0 {
		_, constructed, length, rest, err := berHeader(b)
		if err != nil {
			return nil, err
		}
		if constructed {
			inner, err := concatPieces(rest[:length])
			if err != nil {
				return nil, err
			}
			flat = append(flat, inner...)
		} else {
			flat = append(flat, rest[:length]...)
		}
		b = rest[length:]
	}
	return flat, nil
}
