//go:build integration

package bpf

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/PriyanshuAnsh/latscope/internal/model"
)

// listenTCP starts a loopback listener whose accepted connections are passed
// to handle (in their own goroutine) or closed if handle is nil.
func listenTCP(t *testing.T, handle func(net.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if handle == nil {
				c.Close()
				continue
			}
			go handle(c)
		}
	}()
	return ln
}

func dialN(t *testing.T, addr string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		c.Close()
	}
}

func TestConnectLatencyClient(t *testing.T) {
	self := uint32(os.Getpid())
	// Syscall probes off: comms for TCP tgids must come from owner
	// registration alone.
	p := load(t, Config{EnableTCP: true, Tgid: self})
	ln := listenTCP(t, nil)

	dialN(t, ln.Addr().String(), 10)
	s := read(t, p)

	h := s.Connect[self]
	if h.Count < 10 {
		t.Fatalf("connect count = %d, want >= 10 (connect map: %v)", h.Count, s.Connect)
	}
	if q := h.Quantile(0.5); q >= 10*time.Millisecond {
		t.Fatalf("connect p50 = %v, want < 10ms", q)
	}
	if s.Comms[self] == "" {
		t.Fatalf("no comm for tgid %d from owner registration; comms=%v", self, s.Comms)
	}
	for tg := range s.Connect {
		if tg != self {
			t.Fatalf("connect recorded for tgid %d despite tgid filter", tg)
		}
	}
	t.Logf("connect: count=%d p50=%v comm=%q features=%+v", h.Count, h.Quantile(0.5), s.Comms[self], p.Features())
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestConnectFailure(t *testing.T) {
	self := uint32(os.Getpid())
	p := load(t, Config{EnableTCP: true, Tgid: self})
	addr := closedPort(t)
	for i := 0; i < 3; i++ {
		if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			c.Close()
			t.Fatalf("dial %s unexpectedly succeeded", addr)
		}
	}
	s := read(t, p)
	if n := s.ConnectFail[self]; n < 3 {
		t.Fatalf("connect failures = %d, want >= 3", n)
	}
	if n := s.Connect[self].Count; n != 0 {
		t.Fatalf("failed connects recorded as latency: count=%d", n)
	}
}

func TestAcceptAttribution(t *testing.T) {
	self := uint32(os.Getpid())
	p := load(t, Config{EnableTCP: true, Tgid: self})
	if !p.Features().Accept || !p.Features().RTT {
		// CI sets LATSCOPE_REQUIRE_FENTRY=1 so a missing fentry is a failure, not a silent skip.
		if os.Getenv("LATSCOPE_REQUIRE_FENTRY") != "" {
			t.Fatalf("fentry/fexit required but unavailable: features=%+v reason=%v", p.Features(), p.fentryErr)
		}
		t.Skipf("fentry/fexit unavailable: features=%+v reason=%v", p.Features(), p.fentryErr)
	}

	const down, up = 64 << 10, 4 << 10
	srvErr := make(chan error, 1)
	ln := listenTCP(t, func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		// Several rounds spaced past the 100ms sampling window.
		for i := 0; i < 3; i++ {
			if _, err := c.Write(make([]byte, down)); err != nil {
				srvErr <- fmt.Errorf("write: %w", err)
				return
			}
			if _, err := io.ReadFull(c, make([]byte, up)); err != nil {
				srvErr <- fmt.Errorf("read: %w", err)
				return
			}
		}
		srvErr <- nil
	})
	port := ln.Addr().(*net.TCPAddr).Port

	script := fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/%d
for i in 1 2 3; do
  head -c %d <&3 >/dev/null
  sleep 0.15
  head -c %d /dev/zero >&3
done
exec 3>&-`, port, down, up)
	cmd := exec.Command("bash", "-c", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("client: %v\n%s", err, out)
	}
	child := uint32(cmd.ProcessState.Pid())
	select {
	case err := <-srvErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not finish")
	}

	s := read(t, p)
	if n := s.RTT[self].Count; n < 1 {
		t.Fatalf("rtt samples for accepting tgid %d = %d, want >= 1 (rtt map: %v)", self, n, s.RTT)
	}
	for _, tg := range []uint32{child, 0} {
		if _, ok := s.RTT[tg]; ok {
			t.Fatalf("rtt recorded for tgid %d despite tgid filter", tg)
		}
		if _, ok := s.Connect[tg]; ok {
			t.Fatalf("connect recorded for tgid %d despite tgid filter", tg)
		}
	}
	t.Logf("rtt: count=%d p50=%v", s.RTT[self].Count, s.RTT[self].Quantile(0.5))
}

func TestRetransmitsWithNetem(t *testing.T) {
	if out, err := exec.Command("tc", "qdisc", "add", "dev", "lo", "root", "netem", "loss", "30%").CombinedOutput(); err != nil {
		t.Skipf("tc netem unavailable: %v: %s", err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		if out, err := exec.Command("tc", "qdisc", "del", "dev", "lo", "root").CombinedOutput(); err != nil {
			t.Errorf("tc qdisc del: %v: %s", err, out)
		}
	})

	self := uint32(os.Getpid())
	p := load(t, Config{EnableTCP: true, Tgid: self})

	const size = 2 << 20
	ln := listenTCP(t, func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(60 * time.Second))
		io.Copy(io.Discard, c)
	})
	var c net.Conn
	var err error
	for i := 0; i < 5; i++ { // the SYN itself may be lost repeatedly
		if c, err = net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Full delivery under 30% loss can stall for a long time in RTO
	// backoff; retransmits are what we assert, so poll for them.
	var s model.Snapshot
	for deadline := time.Now().Add(30 * time.Second); ; {
		s = read(t, p)
		if s.Retrans[self] > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if s.Retrans[self] == 0 {
		t.Fatalf("no retransmits recorded for tgid %d (retrans map: %v)", self, s.Retrans)
	}
	t.Logf("retransmits: %d", s.Retrans[self])
}

func TestFentryDisabled(t *testing.T) {
	self := uint32(os.Getpid())
	p := load(t, Config{EnableTCP: true, Tgid: self, DisableFentry: true})
	if f := p.Features(); f != (Features{}) {
		t.Fatalf("features = %+v, want all false", f)
	}
	ln := listenTCP(t, func(c net.Conn) {
		defer c.Close()
		c.Write(make([]byte, 16<<10))
	})
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, c)
		c.Close()
	}
	s := read(t, p)
	if n := s.Connect[self].Count; n < 10 {
		t.Fatalf("connect count = %d, want >= 10", n)
	}
	if len(s.RTT) != 0 {
		t.Fatalf("rtt map not empty with fentry disabled: %v", s.RTT)
	}
}

func TestTCPEvict(t *testing.T) {
	self := uint32(os.Getpid())
	p := load(t, Config{EnableTCP: true, Tgid: self})
	ln := listenTCP(t, nil)
	dialN(t, ln.Addr().String(), 2)
	addr := closedPort(t)
	if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		c.Close()
	}

	// A still-open socket keeps an owner entry; Evict must purge it so
	// later events on the socket don't recreate state for the tgid.
	open, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	s := read(t, p)
	if s.Connect[self].Count == 0 || s.ConnectFail[self] == 0 {
		t.Fatalf("missing data before evict: connect=%d fail=%d", s.Connect[self].Count, s.ConnectFail[self])
	}
	owners, err := p.ownerTgids()
	if err != nil {
		t.Fatal(err)
	}
	if owners[self] == 0 {
		t.Fatalf("no owner entry for open socket before evict: %v", owners)
	}
	if err := p.Evict([]uint32{self}); err != nil {
		t.Fatalf("Evict: %v", err)
	}
	if owners, err = p.ownerTgids(); err != nil {
		t.Fatal(err)
	}
	if owners[self] != 0 {
		t.Fatalf("owner entries for tgid %d remain after evict: %v", self, owners)
	}
	s = read(t, p)
	_, c := s.Connect[self]
	_, f := s.ConnectFail[self]
	_, r := s.RTT[self]
	_, x := s.Retrans[self]
	_, m := s.Comms[self]
	if c || f || r || x || m {
		t.Fatalf("tgid %d remains after evict: connect=%v fail=%v rtt=%v retrans=%v comm=%v", self, c, f, r, x, m)
	}
}
