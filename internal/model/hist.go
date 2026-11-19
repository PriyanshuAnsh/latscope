// Package model holds the in-memory data model shared by the collector,
// aggregator and exporters.
package model

import (
	"math"
	"time"
)

// Slots is the number of log2 buckets in a Hist.
const Slots = 64

// Hist is a log2 latency histogram. Slot i holds observations in
// [2^i, 2^(i+1)) ns; slot 0 also holds 0ns.
//
// The field order and types are part of the kernel ABI: Hist is read
// directly from eBPF per-CPU maps as raw bytes. Do not reorder.
type Hist struct {
	Buckets [Slots]uint64
	Count   uint64
	SumNs   uint64
}

// Add accumulates o into h.
func (h *Hist) Add(o Hist) {
	for i := range h.Buckets {
		h.Buckets[i] += o.Buckets[i]
	}
	h.Count += o.Count
	h.SumNs += o.SumNs
}

func satSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// Sub returns h - prev, saturating at zero per field.
func (h Hist) Sub(prev Hist) Hist {
	var r Hist
	for i := range h.Buckets {
		r.Buckets[i] = satSub(h.Buckets[i], prev.Buckets[i])
	}
	r.Count = satSub(h.Count, prev.Count)
	r.SumNs = satSub(h.SumNs, prev.SumNs)
	return r
}

// Less reports whether h looks like a counter reset relative to prev.
func (h Hist) Less(prev Hist) bool { return h.Count < prev.Count }

// Quantile returns the upper bound of the slot containing the q-th
// observation, or 0 if the histogram is empty.
func (h Hist) Quantile(q float64) time.Duration {
	var total uint64
	for _, b := range h.Buckets {
		total += b
	}
	if total == 0 {
		return 0
	}
	if q < 0 {
		q = 0
	}
	if q > 1 {
		q = 1
	}
	target := uint64(math.Ceil(q * float64(total)))
	if target == 0 {
		target = 1
	}
	var cum uint64
	for i, b := range h.Buckets {
		cum += b
		if cum >= target {
			if i >= 62 {
				return time.Duration(math.MaxInt64)
			}
			return time.Duration(uint64(1) << uint(i+1))
		}
	}
	return time.Duration(math.MaxInt64)
}

// PromBounds are the Prometheus bucket upper bounds in seconds:
// 2^(k+11) ns for k=0..23 (2.048µs .. ~17.18s).
var PromBounds = func() []float64 {
	b := make([]float64, 24)
	for k := range b {
		b[k] = float64(uint64(1)<<uint(k+11)) / 1e9
	}
	return b
}()

// PromBuckets returns cumulative counts keyed by PromBounds; bound k
// counts slots 0..k+10.
func (h Hist) PromBuckets() map[float64]uint64 {
	m := make(map[float64]uint64, len(PromBounds))
	var cum uint64
	slot := 0
	for k, bound := range PromBounds {
		for ; slot <= k+10; slot++ {
			cum += h.Buckets[slot]
		}
		m[bound] = cum
	}
	return m
}

// SumSeconds returns the total observed latency in seconds.
func (h Hist) SumSeconds() float64 { return float64(h.SumNs) / 1e9 }
