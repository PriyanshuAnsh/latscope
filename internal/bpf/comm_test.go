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
		{"a\u009bb", "a?b"},
		{"x\u202ey", "x?y"},
		{"0123456789abcdef", "0123456789abcdef"},
	} {
		if got := sanitizeComm([]byte(c.in)); got != c.want {
			t.Errorf("sanitizeComm(%q)=%q want %q", c.in, got, c.want)
		}
	}
}
