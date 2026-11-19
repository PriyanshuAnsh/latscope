package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Ino)
}

func fakeCgroupRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu io memory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "system.slice", "redis.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCgroupIDAt(t *testing.T) {
	root := fakeCgroupRoot(t)
	want := inode(t, filepath.Join(root, "system.slice", "redis.service"))

	for _, tc := range []struct {
		name, path, errSubstr string
	}{
		{name: "relative", path: "system.slice/redis.service"},
		{name: "absolute under root", path: filepath.Join(root, "system.slice", "redis.service")},
		{name: "dotdot traversal", path: "../etc", errSubstr: "not under"},
		{name: "absolute outside root", path: "/etc", errSubstr: "not under"},
		{name: "nonexistent", path: "system.slice/nope.service", errSubstr: "stat cgroup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := cgroupIDAt(root, tc.path)
			if tc.errSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("err = %v, want containing %q", err, tc.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id != want {
				t.Fatalf("id = %d, want %d", id, want)
			}
		})
	}
}

func TestCgroupIDAtRequiresV2(t *testing.T) {
	root := t.TempDir() // no cgroup.controllers
	if err := os.Mkdir(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := cgroupIDAt(root, "a")
	if err == nil || !strings.Contains(err.Error(), "cgroup v2 required") {
		t.Fatalf("err = %v, want cgroup v2 required", err)
	}
}

func TestNothingToTrace(t *testing.T) {
	f := probeFlags{noTCP: true, noSyscalls: true}
	_, err := f.config()
	if err == nil || err.Error() != "nothing to trace: both --no-tcp and --no-syscalls set" {
		t.Fatalf("err = %v", err)
	}
	for _, f := range []probeFlags{{noTCP: true}, {noSyscalls: true}, {}} {
		if _, err := f.config(); err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
	}
}

func TestHostPIDNamespace(t *testing.T) {
	for _, tc := range []struct {
		link string
		host bool
		ok   bool
	}{
		{"pid:[4026531836]", true, true},
		{"pid:[4026532830]", false, true},
		{"garbage", false, false},
		{"", false, false},
	} {
		host, ok := isHostPIDNS(tc.link)
		if host != tc.host || ok != tc.ok {
			t.Errorf("isHostPIDNS(%q) = %v,%v want %v,%v", tc.link, host, ok, tc.host, tc.ok)
		}
	}
}
