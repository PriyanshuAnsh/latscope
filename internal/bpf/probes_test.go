package bpf

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestWrapPerm(t *testing.T) {
	if wrapPerm(nil) != nil {
		t.Fatal("nil should stay nil")
	}

	eperm := fmt.Errorf("load bpf objects: %w", unix.EPERM)
	got := wrapPerm(eperm)
	if !errors.Is(got, ErrPermission) || !errors.Is(got, unix.EPERM) {
		t.Fatalf("EPERM: got %v, want ErrPermission wrapping EPERM", got)
	}

	verr := fmt.Errorf("load bpf objects: %w",
		&ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"R1 invalid mem access 'scalar'"}})
	got = wrapPerm(verr)
	if got != verr || errors.Is(got, ErrPermission) {
		t.Fatalf("verifier error: got %v, want unchanged", got)
	}
	if !strings.Contains(fmt.Sprintf("%+v", got), "invalid mem access") {
		t.Fatalf("verifier log missing from %%+v: %+v", got)
	}

	other := errors.New("boom")
	if wrapPerm(other) != other {
		t.Fatal("other error should pass through unchanged")
	}
	if eacces := fmt.Errorf("x: %w", unix.EACCES); wrapPerm(eacces) != eacces {
		t.Fatal("plain EACCES should not map to ErrPermission")
	}
}
