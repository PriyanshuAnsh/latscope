//go:build integration

package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "latscope")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func TestRunServesMetrics(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "run", "--listen", "127.0.0.1:19090", "--interval", "1s")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer cmd.Process.Kill()

	time.Sleep(2500 * time.Millisecond)

	resp, err := http.Get("http://127.0.0.1:19090/metrics")
	if err != nil {
		t.Fatalf("get: %v\nstderr: %s", err, stderr.String())
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "latscope_syscall_latency_seconds_bucket") {
		t.Fatalf("no syscall histogram in:\n%.2000s", body)
	}
	if resp, err = http.Get("http://127.0.0.1:19090/healthz"); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "ok" || resp.StatusCode != 200 {
		t.Fatalf("healthz: %d %q", resp.StatusCode, b)
	}
	resp.Body.Close()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit: %v\nstderr: %s", err, stderr.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("did not exit within 2s of SIGTERM\nstderr: %s", stderr.String())
	}
}

func TestRunWithoutPrivileges(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
		bin, "run", "--listen", "127.0.0.1:19091")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("want exit 1, got %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "requires root or CAP_BPF+CAP_PERFMON") {
		t.Fatalf("stderr: %s", stderr.String())
	}
}
