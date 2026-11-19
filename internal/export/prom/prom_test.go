package prom

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/model"
)

func fakeView(pid string) func() []collector.Series {
	var h model.Hist
	h.Buckets[11] = 3
	h.Count = 3
	h.SumNs = 3000
	return func() []collector.Series {
		return []collector.Series{
			{Kind: collector.KindSyscall, Labels: collector.Labels{Comm: "redis", Syscall: "read", PID: pid}, Total: h},
			{Kind: collector.KindRetrans, Labels: collector.Labels{Comm: "redis", PID: pid}, Counter: 5},
		}
	}
}

func scrape(t *testing.T, c prometheus.Collector) string {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestPromOutput(t *testing.T) {
	c := New(fakeView(""), false)
	want := `
# HELP latscope_tcp_retransmits_total TCP retransmitted segments per process.
# TYPE latscope_tcp_retransmits_total counter
latscope_tcp_retransmits_total{comm="redis"} 5
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "latscope_tcp_retransmits_total"); err != nil {
		t.Fatal(err)
	}
	s := scrape(t, c)
	for _, w := range []string{
		`latscope_syscall_latency_seconds_bucket{comm="redis",syscall="read",le="4.096e-06"} 3`,
		`latscope_syscall_latency_seconds_sum{comm="redis",syscall="read"} 3e-06`,
		`latscope_syscall_latency_seconds_count{comm="redis",syscall="read"} 3`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
}

func TestPerPIDLabel(t *testing.T) {
	out := scrape(t, New(fakeView("42"), true))
	if !strings.Contains(out, `pid="42"`) {
		t.Fatalf("no pid label:\n%s", out)
	}
}

func TestInvalidLabelDoesNotPanic(t *testing.T) {
	var h model.Hist
	h.Buckets[11], h.Count, h.SumNs = 1, 1, 1000
	view := func() []collector.Series {
		return []collector.Series{
			{Kind: collector.KindSyscall, Labels: collector.Labels{Comm: "\xff", Syscall: "read"}, Total: h},
			{Kind: collector.KindRetrans, Labels: collector.Labels{Comm: "\xff"}, Counter: 1},
			{Kind: collector.KindRetrans, Labels: collector.Labels{Comm: "ok"}, Counter: 7},
		}
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(New(view, false))
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError}).
		ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `latscope_tcp_retransmits_total{comm="ok"} 7`) {
		t.Fatalf("valid series missing:\n%s", rec.Body.String())
	}
}

// A torn per-CPU read can leave Count below the bucket total; +Inf (the
// count) must never be below the last finite bucket.
func TestHistCountNotBelowBuckets(t *testing.T) {
	var h model.Hist
	h.Buckets[11], h.Buckets[20] = 3, 2
	h.Count, h.SumNs = 4, 5000 // torn: buckets sum to 5
	view := func() []collector.Series {
		return []collector.Series{{Kind: collector.KindSyscall, Labels: collector.Labels{Comm: "a", Syscall: "read"}, Total: h}}
	}
	s := scrape(t, New(view, false))
	for _, w := range []string{
		`latscope_syscall_latency_seconds_bucket{comm="a",syscall="read",le="+Inf"} 5`,
		`latscope_syscall_latency_seconds_count{comm="a",syscall="read"} 5`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
}
