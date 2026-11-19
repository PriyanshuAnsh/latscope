package model

import (
	"testing"
	"time"
)

func TestQuantile(t *testing.T) {
	var h Hist
	h.Buckets[10] = 90
	h.Buckets[20] = 10
	h.Count = 100
	if got := h.Quantile(0.5); got != 2048*time.Nanosecond {
		t.Fatalf("p50=%v", got)
	}
	if got := h.Quantile(0.99); got != 2097152*time.Nanosecond {
		t.Fatalf("p99=%v", got)
	}
	if got := (Hist{}).Quantile(0.5); got != 0 {
		t.Fatalf("empty=%v", got)
	}
}

func TestSubSaturates(t *testing.T) {
	if c := (Hist{Count: 5}).Sub(Hist{Count: 7}).Count; c != 0 {
		t.Fatalf("count=%d", c)
	}
	d := Hist{Count: 9, SumNs: 10}.Sub(Hist{Count: 4, SumNs: 3})
	if d.Count != 5 || d.SumNs != 7 {
		t.Fatalf("d=%+v", d)
	}
}

func TestLess(t *testing.T) {
	if !(Hist{Count: 1}).Less(Hist{Count: 2}) || (Hist{Count: 2}).Less(Hist{Count: 2}) {
		t.Fatal("Less wrong")
	}
}

func TestPromBuckets(t *testing.T) {
	var h Hist
	h.Buckets[5] = 3
	h.Buckets[11] = 2
	h.Buckets[40] = 1
	h.Count = 6
	if len(PromBounds) != 24 {
		t.Fatalf("len=%d", len(PromBounds))
	}
	pb := h.PromBuckets()
	if pb[PromBounds[0]] != 3 || pb[PromBounds[1]] != 5 || pb[PromBounds[23]] != 5 {
		t.Fatalf("pb=%v", pb)
	}
	if PromBounds[0] != 2.048e-6 {
		t.Fatalf("bound0=%v", PromBounds[0])
	}
}

func TestAdd(t *testing.T) {
	a := Hist{Count: 1, SumNs: 2}
	a.Buckets[3] = 4
	b := Hist{Count: 10, SumNs: 20}
	b.Buckets[3] = 5
	b.Buckets[4] = 6
	a.Add(b)
	if a.Count != 11 || a.SumNs != 22 || a.Buckets[3] != 9 || a.Buckets[4] != 6 {
		t.Fatalf("a=%+v", a)
	}
}

func TestSumSeconds(t *testing.T) {
	if s := (Hist{SumNs: 1_500_000_000}).SumSeconds(); s != 1.5 {
		t.Fatalf("s=%v", s)
	}
}
