package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "latscope dev\n"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestVersionRejectsArgs(t *testing.T) {
	cmd := newRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"version", "extra"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for extra positional arg")
	}
}

func TestUnknownSyscallFlag(t *testing.T) {
	cmd := newRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"run", "--syscalls=read,bogus"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), `unknown syscall "bogus"`) {
		t.Fatalf("got %v", err)
	}
}

func TestTopSharedFlags(t *testing.T) {
	root := newRootCmd()
	for _, name := range []string{"run", "top"} {
		cmd, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		f := cmd.Flags().Lookup("max-series")
		if f == nil || f.DefValue != "5000" {
			t.Fatalf("%s --max-series = %+v, want default 5000", name, f)
		}
	}
	top, _, _ := root.Find([]string{"top"})
	if f := top.Flags().Lookup("log-file"); f == nil || f.DefValue != "" {
		t.Fatalf("top --log-file = %+v", f)
	}
}
