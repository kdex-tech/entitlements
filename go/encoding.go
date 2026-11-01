package entitlements

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const upperHex = "0123456789ABCDEF"

// ErrInvalidResourceName is returned by EncodeResourceName for a name that has
// no canonical encoding: the empty name, which would encode to the wildcard
// spelling, and a string that is not well-formed UTF-8, which would let two
// distinct names share one encoding and so one grant.
var ErrInvalidResourceName = errors.New("entitlements: resource name must be non-empty, well-formed UTF-8")

// EncodeResourceName returns the canonical encoding of a resourceName or
// context name (SPEC.md, Encoding): each must-encode byte of the name's UTF-8
// form becomes %XX with upper-case hex, and every other byte, including '/',
// '@' and '*', stays raw. A name that is exactly "*" encodes as "%2A", so a
// literal can never become a wildcard. The empty name and a string that is not
// well-formed UTF-8 have no encoding: they return ErrInvalidResourceName.
//
// The library never decodes a name: matching compares bytes, so every writer
// of a grant or requirement must produce this form.
func EncodeResourceName(name string) (string, error) {
	if name == "" || !utf8.ValidString(name) {
		return "", ErrInvalidResourceName
	}
	if name == "*" {
		return "%2A", nil
	}
	return encodeBytes([]byte(name)), nil
}

// IsCanonicalResourceName reports whether s is exactly what EncodeResourceName
// produces for some name: it percent-decodes cleanly to a non-empty,
// well-formed UTF-8 name and re-encodes to itself. A wildcard ("*" or "") is
// not a name, so it is not canonical; "%2A" is.
func IsCanonicalResourceName(s string) bool {
	decoded, ok := percentDecode(s)
	if !ok {
		return false
	}
	enc, err := EncodeResourceName(string(decoded))
	return err == nil && enc == s
}

func encodeBytes(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if mustEncode(c) {
			sb.WriteByte('%')
			sb.WriteByte(upperHex[c>>4])
			sb.WriteByte(upperHex[c&0x0F])
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// mustEncode is the canonical must-encode byte set: controls and space,
// '%', ':', '{', '}', DEL, and every non-ASCII byte.
func mustEncode(c byte) bool {
	return c <= 0x20 || c == '%' || c == ':' || c == '{' || c == '}' || c >= 0x7F
}

// percentDecode decodes %XX escapes (either hex case). It fails on a '%' not
// followed by two hex digits.
func percentDecode(s string) ([]byte, bool) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, false
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			return nil, false
		}
		out = append(out, hi<<4|lo)
		i += 2
	}
	return out, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
