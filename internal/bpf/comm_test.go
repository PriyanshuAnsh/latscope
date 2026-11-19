package bpf

import "testing"

func TestSanitizeComm(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"nginx\x00\x00junk", "nginx"},
		{"nginx", "nginx"},
		{"\xff\xfe", "�"},
		{"a\xffb", "a�b"},
		{"a\tb\x7f\n", "a?b??"},
		{"", ""},
	} {
		if got := sanitizeComm([]byte(c.in)); got != c.want {
			t.Errorf("sanitizeComm(%q)=%q want %q", c.in, got, c.want)
		}
	}
}
