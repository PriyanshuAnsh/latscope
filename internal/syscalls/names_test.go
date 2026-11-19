package syscalls

import "testing"

func TestNames(t *testing.T) {
	if tableAMD64[0] != "read" || tableAMD64[59] != "execve" {
		t.Fatal("amd64 table wrong")
	}
	if tableARM64[63] != "read" || tableARM64[221] != "execve" {
		t.Fatal("arm64 table wrong")
	}
	if got := Name(99999); got != "sys_99999" {
		t.Fatalf("got %q", got)
	}
	for id, n := range table {
		got, ok := ID(n)
		if !ok {
			t.Fatalf("ID(%q) missing", n)
		}
		if Name(got) != n {
			t.Fatalf("roundtrip %q", n)
		}
		_ = id
	}
}
