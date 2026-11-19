//go:build integration

package bpf

import (
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PriyanshuAnsh/latscope/internal/model"
	"github.com/PriyanshuAnsh/latscope/internal/syscalls"
)

func mustID(t *testing.T, name string) uint32 {
	t.Helper()
	id, ok := syscalls.ID(name)
	if !ok {
		t.Fatalf("unknown syscall %q", name)
	}
	return id
}

func load(t *testing.T, cfg Config) *Probes {
	t.Helper()
	p, err := Load(cfg)
	if err != nil {
		t.Fatalf("Load: %+v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func read(t *testing.T, p *Probes) model.Snapshot {
	t.Helper()
	s, err := p.Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return s
}

func runSleeps(t *testing.T, n int, dur string) {
	t.Helper()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := exec.Command("sleep", dur).Run(); err != nil {
				t.Errorf("sleep: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestSyscallNanosleep(t *testing.T) {
	tgid := uint32(os.Getpid())
	p := load(t, Config{EnableSyscalls: true, Tgid: tgid})

	ts := unix.NsecToTimespec((10 * time.Millisecond).Nanoseconds())
	for i := 0; i < 20; i++ {
		// Use clock_nanosleep: the Go runtime's own sleeps (sysmon's
		// usleep) issue nanosleep from this tgid and would skew the hist.
		// Async-preemption signals can interrupt the sleep; resume.
		req := ts
		for {
			var rem unix.Timespec
			err := unix.ClockNanosleep(unix.CLOCK_MONOTONIC, 0, &req, &rem)
			if err == nil {
				break
			}
			if err != unix.EINTR {
				t.Fatal(err)
			}
			req = rem
		}
	}
	s := read(t, p)

	h := s.Syscalls[model.SyscallKey{Tgid: tgid, SyscallID: mustID(t, "clock_nanosleep")}]
	if h.Count < 20 {
		t.Fatalf("count = %d, want >= 20", h.Count)
	}
	if q := h.Quantile(0.5); q < 8*time.Millisecond || q > 33*time.Millisecond {
		t.Fatalf("p50 = %v, want in [8ms, 33ms]", q)
	}
	if h.SumNs < uint64(200*time.Millisecond) {
		t.Fatalf("sum = %v, want >= 200ms", time.Duration(h.SumNs))
	}
	if s.Comms[tgid] == "" {
		t.Fatalf("no comm for tgid %d", tgid)
	}
	t.Logf("clock_nanosleep: count=%d p50=%v sum=%v comm=%q", h.Count, h.Quantile(0.5), time.Duration(h.SumNs), s.Comms[tgid])
}

func TestAllowlist(t *testing.T) {
	tgid := uint32(os.Getpid())
	getppid, getpid := mustID(t, "getppid"), mustID(t, "getpid")
	p := load(t, Config{EnableSyscalls: true, Tgid: tgid, Syscalls: []uint32{getppid}})

	for i := 0; i < 100; i++ {
		unix.Getppid()
		unix.Getpid()
	}
	s := read(t, p)
	if c := s.Syscalls[model.SyscallKey{Tgid: tgid, SyscallID: getppid}].Count; c < 100 {
		t.Fatalf("getppid count = %d, want >= 100", c)
	}
	if _, ok := s.Syscalls[model.SyscallKey{Tgid: tgid, SyscallID: getpid}]; ok {
		t.Fatal("getpid recorded despite allowlist")
	}
	for k := range s.Syscalls {
		if k.SyscallID != getppid {
			t.Fatalf("unexpected syscall %s recorded", syscalls.Name(k.SyscallID))
		}
	}
}

func TestCommFilter(t *testing.T) {
	self := uint32(os.Getpid())
	p := load(t, Config{EnableSyscalls: true, CommPrefix: "sleep"})

	done := make(chan error, 1)
	go func() { done <- exec.Command("sleep", "0.2").Run() }()
	for i := 0; i < 100; i++ {
		unix.Getppid()
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s := read(t, p)

	found := false
	for k := range s.Syscalls {
		if k.Tgid == self {
			t.Fatalf("test process (tgid %d) recorded despite comm filter", self)
		}
		if s.Comms[k.Tgid] == "sleep" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no syscalls attributed to comm \"sleep\"; comms=%v", s.Comms)
	}
}

func TestMapFullDrops(t *testing.T) {
	p := load(t, Config{EnableSyscalls: true, MaxEntries: 4})
	runSleeps(t, 16, "0.05")
	s := read(t, p)
	if s.Dropped["sys_hist"] == 0 && s.Dropped["comms"] == 0 {
		t.Fatalf("expected drops with MaxEntries=4, got %v", s.Dropped)
	}
	if len(s.Syscalls) > 4 || len(s.Comms) > 4 {
		t.Fatalf("maps exceeded max entries: %d hists, %d comms", len(s.Syscalls), len(s.Comms))
	}
	t.Logf("dropped: %v", s.Dropped)
}

func TestNoLeakOnExit(t *testing.T) {
	p := load(t, Config{EnableSyscalls: true, CommPrefix: "sleep"})
	runSleeps(t, 16, "0.05")
	time.Sleep(50 * time.Millisecond)
	n, err := p.debugStartLen()
	if err != nil {
		t.Fatal(err)
	}
	if n > 2 {
		t.Fatalf("start map has %d entries after children exited, want <= 2", n)
	}
}

func hasTgid(s model.Snapshot, tgid uint32) (keys bool, comm bool) {
	for k := range s.Syscalls {
		if k.Tgid == tgid {
			keys = true
		}
	}
	_, comm = s.Comms[tgid]
	return
}

func TestEvict(t *testing.T) {
	p := load(t, Config{EnableSyscalls: true})
	cmd := exec.Command("sh", "-c", "cat /proc/self/stat >/dev/null; sleep 0.05")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	child := uint32(cmd.ProcessState.Pid())

	if k, c := hasTgid(read(t, p), child); !k || !c {
		t.Fatalf("child %d missing before evict: keys=%v comm=%v", child, k, c)
	}
	if err := p.Evict([]uint32{child}); err != nil {
		t.Fatalf("Evict: %v", err)
	}
	if k, c := hasTgid(read(t, p), child); k || c {
		t.Fatalf("child %d remains after evict: keys=%v comm=%v", child, k, c)
	}
	if err := p.Evict([]uint32{child}); err != nil {
		t.Fatalf("second Evict: %v", err)
	}
}
