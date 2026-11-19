package bpf

import (
	"testing"
	"unsafe"

	"github.com/PriyanshuAnsh/latscope/internal/model"
)

func TestSumPerCPU(t *testing.T) {
	var a, b model.Hist
	a.Buckets[3], a.Count, a.SumNs = 1, 1, 10
	b.Buckets[3], b.Count, b.SumNs = 2, 2, 20
	got := sumPerCPU([]model.Hist{a, b})
	if got.Buckets[3] != 3 || got.Count != 3 || got.SumNs != 30 {
		t.Fatalf("got slot3=%d count=%d sum=%d", got.Buckets[3], got.Count, got.SumNs)
	}
	for i, v := range got.Buckets {
		if i != 3 && v != 0 {
			t.Fatalf("slot %d = %d, want 0", i, v)
		}
	}
}

func TestSumPerCPUEmpty(t *testing.T) {
	if got := sumPerCPU(nil); got != (model.Hist{}) {
		t.Fatalf("got %+v", got)
	}
}

// model.Hist is read raw from the kernel; it must match struct hist.
func TestHistLayoutMatchesKernel(t *testing.T) {
	var k latscopeHist
	var m model.Hist
	if unsafe.Sizeof(k) != unsafe.Sizeof(m) || unsafe.Sizeof(m) != 528 {
		t.Fatalf("size: kernel %d, model %d, want 528", unsafe.Sizeof(k), unsafe.Sizeof(m))
	}
	if unsafe.Offsetof(k.Count) != unsafe.Offsetof(m.Count) || unsafe.Offsetof(k.SumNs) != unsafe.Offsetof(m.SumNs) {
		t.Fatal("field offsets differ between latscopeHist and model.Hist")
	}
}
