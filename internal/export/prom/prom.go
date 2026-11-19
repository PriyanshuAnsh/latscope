// Package prom exposes collector series as Prometheus metrics.
package prom

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/PriyanshuAnsh/latscope/internal/collector"
)

type exporter struct {
	view   func() []collector.Series
	perPID bool

	syscall, connect, rtt         *prometheus.Desc
	retrans, connectFail, dropped *prometheus.Desc
}

// New returns a Collector that renders view() on every scrape.
func New(view func() []collector.Series, perPID bool) prometheus.Collector {
	base := []string{"comm"}
	if perPID {
		base = append(base, "pid")
	}
	sc := append([]string{"comm", "syscall"}, base[1:]...)
	d := func(name, help string, labels []string) *prometheus.Desc {
		return prometheus.NewDesc(name, help, labels, nil)
	}
	return &exporter{
		view: view, perPID: perPID,
		syscall:     d("latscope_syscall_latency_seconds", "Syscall latency per process and syscall.", sc),
		connect:     d("latscope_tcp_connect_latency_seconds", "TCP connect() latency per process.", base),
		rtt:         d("latscope_tcp_rtt_seconds", "TCP smoothed round-trip time samples per process.", base),
		retrans:     d("latscope_tcp_retransmits_total", "TCP retransmitted segments per process.", base),
		connectFail: d("latscope_tcp_connect_failures_total", "Failed TCP connect() attempts per process.", base),
		dropped:     d("latscope_events_dropped_total", "Events dropped because a BPF map was full.", []string{"map"}),
	}
}

func (e *exporter) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{e.syscall, e.connect, e.rtt, e.retrans, e.connectFail, e.dropped} {
		ch <- d
	}
}

func (e *exporter) Collect(ch chan<- prometheus.Metric) {
	for _, s := range e.view() {
		l := []string{s.Labels.Comm}
		if s.Kind == collector.KindSyscall {
			l = append(l, s.Labels.Syscall)
		}
		if e.perPID {
			l = append(l, s.Labels.PID)
		}
		switch s.Kind {
		case collector.KindSyscall:
			ch <- hist(e.syscall, s, l)
		case collector.KindConnect:
			ch <- hist(e.connect, s, l)
		case collector.KindRTT:
			ch <- hist(e.rtt, s, l)
		case collector.KindRetrans:
			ch <- counter(e.retrans, s.Counter, l)
		case collector.KindConnectFail:
			ch <- counter(e.connectFail, s.Counter, l)
		case collector.KindDropped:
			ch <- counter(e.dropped, s.Counter, []string{s.Labels.Map})
		}
	}
}

// hist and counter never panic: a bad label (e.g. invalid UTF-8) yields an
// invalid metric that fails only that series' scrape, not the agent.
//
// The count is max(Count, sum of buckets): per-CPU slots are read without a
// lock, so a torn read can leave Count below the buckets, and +Inf (the
// count) must not be below the last finite bucket.
func hist(d *prometheus.Desc, s collector.Series, l []string) prometheus.Metric {
	count := s.Total.Count
	var sum uint64
	for _, b := range s.Total.Buckets {
		sum += b
	}
	count = max(count, sum)
	m, err := prometheus.NewConstHistogram(d, count, s.Total.SumSeconds(), s.Total.PromBuckets(), l...)
	if err != nil {
		return prometheus.NewInvalidMetric(d, err)
	}
	return m
}

func counter(d *prometheus.Desc, v uint64, l []string) prometheus.Metric {
	m, err := prometheus.NewConstMetric(d, prometheus.CounterValue, float64(v), l...)
	if err != nil {
		return prometheus.NewInvalidMetric(d, err)
	}
	return m
}
