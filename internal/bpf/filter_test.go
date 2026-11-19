package bpf

import (
	"strings"
	"testing"
)

func commString(f latscopeFilter) string {
	var b []byte
	for _, c := range f.Comm {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func TestBuildFilter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cfg       Config
		comm      string
		commLen   uint32
		tgid      uint32
		cgroup    uint64
		allowOn   uint32
		ids       []uint32
		errSubstr string
	}{
		{name: "empty", cfg: Config{}},
		{name: "short comm", cfg: Config{CommPrefix: "redis"}, comm: "redis", commLen: 5},
		{name: "comm truncated to 15", cfg: Config{CommPrefix: "abcdefghijklmnopqrst"},
			comm: "abcdefghijklmno", commLen: 15},
		{name: "exactly 15", cfg: Config{CommPrefix: "abcdefghijklmno"},
			comm: "abcdefghijklmno", commLen: 15},
		{name: "tgid set", cfg: Config{Tgid: 4242}, tgid: 4242},
		{name: "cgroup passthrough", cfg: Config{CgroupID: 0xdeadbeefcafe}, cgroup: 0xdeadbeefcafe},
		{name: "allowlist", cfg: Config{Syscalls: []uint32{0, 1, 511}}, allowOn: 1, ids: []uint32{0, 1, 511}},
		{name: "id out of range", cfg: Config{Syscalls: []uint32{1, 512}}, errSubstr: "out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, ids, err := buildFilter(tc.cfg)
			if tc.errSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("err = %v, want containing %q", err, tc.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := commString(f); got != tc.comm || f.CommLen != tc.commLen {
				t.Errorf("comm = %q len %d, want %q len %d", got, f.CommLen, tc.comm, tc.commLen)
			}
			if f.Comm[commLen-1] != 0 {
				t.Errorf("comm not NUL-terminated: %v", f.Comm)
			}
			if f.Tgid != tc.tgid {
				t.Errorf("tgid = %d, want %d", f.Tgid, tc.tgid)
			}
			if f.CgroupId != tc.cgroup {
				t.Errorf("cgroup = %#x, want %#x", f.CgroupId, tc.cgroup)
			}
			if f.AllowlistOn != tc.allowOn {
				t.Errorf("allowlist_on = %d, want %d", f.AllowlistOn, tc.allowOn)
			}
			if len(ids) != len(tc.ids) {
				t.Fatalf("ids = %v, want %v", ids, tc.ids)
			}
			for i := range ids {
				if ids[i] != tc.ids[i] {
					t.Fatalf("ids = %v, want %v", ids, tc.ids)
				}
			}
		})
	}
}
