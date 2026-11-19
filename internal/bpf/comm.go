package bpf

import (
	"bytes"
	"strings"
	"unicode"
)

// sanitizeComm turns raw kernel comm bytes (attacker-controllable via
// prctl) into a valid, printable UTF-8 string.
func sanitizeComm(b []byte) string {
	if n := bytes.IndexByte(b, 0); n >= 0 {
		b = b[:n]
	}
	s := strings.ToValidUTF8(string(b), "�")
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}
