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
