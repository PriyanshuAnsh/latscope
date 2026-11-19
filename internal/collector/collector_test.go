package collector_test

import (
	"errors"
	"testing"
	"time"

	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/model"
	"github.com/PriyanshuAnsh/latscope/internal/syscalls"
)

type fakeSrc struct {
	snaps    []model.Snapshot
	i        int
	evicted  [][]uint32
	evictErr error
}

func (f *fakeSrc) Read() (model.Snapshot, error) {
	s := f.snaps[f.i]
	if f.i < len(f.snaps)-1 {
		f.i++
	}
	return s, nil
}

type evictSrc struct{ *fakeSrc }

func (e evictSrc) Evict(t []uint32) error {
	e.fakeSrc.evicted = append(e.fakeSrc.evicted, append([]uint32(nil), t...))
	return e.evictErr
}

func h(n uint64) model.Hist { return model.Hist{Count: n, SumNs: n * 1000} }

func readID(t *testing.T) uint32 {
	t.Helper()
	id, ok := syscalls.ID("read")
	if !ok {
		t.Fatal("no read")
	}
	return id
}

func snap(t *testing.T, comms map[uint32]string, counts map[uint32]uint64) model.Snapshot {
	s := model.Snapshot{
		Syscalls: map[model.SyscallKey]model.Hist{}, Comms: comms,
		Connect: map[uint32]model.Hist{}, RTT: map[uint32]model.Hist{},
		Retrans: map[uint32]uint64{}, ConnectFail: map[uint32]uint64{},
		Dropped: map[string]uint64{},
	}
	for tg, n := range counts {
		s.Syscalls[model.SyscallKey{Tgid: tg, SyscallID: readID(t)}] = h(n)
	}
	return s
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func find(v []collector.Series, k collector.Kind, l collector.Labels) *collector.Series {
	for i := range v {
		if v[i].Kind == k && v[i].Labels == l {
			return &v[i]
		}
	}
	return nil
}

func newC(src collector.Source, o collector.Options) (*collector.Collector, *clock) {
	ck := &clock{t: time.Unix(1000, 0)}
	o.Now = ck.now
	if o.Alive == nil {
		o.Alive = func(uint32) bool { return true }
	}
	return collector.New(src, o), ck
}

func TestAggregatesByComm(t *testing.T) {
	comms := map[uint32]string{10: "nginx", 11: "nginx"}
	src := &fakeSrc{snaps: []model.Snapshot{snap(t, comms, map[uint32]uint64{10: 3, 11: 4})}}
	c, _ := newC(src, collector.Options{})
	if err := c.Poll(); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	s := find(v, collector.KindSyscall, collector.Labels{Comm: "nginx", Syscall: "read"})
	if len(v) != 1 || s == nil || s.Total.Count != 7 {
		t.Fatalf("got %+v", v)
	}
	c2, _ := newC(src, collector.Options{PerPID: true})
	c2.Poll()
	v = c2.View()
	if len(v) != 2 || find(v, collector.KindSyscall, collector.Labels{Comm: "nginx", PID: "10", Syscall: "read"}) == nil ||
		find(v, collector.KindSyscall, collector.Labels{Comm: "nginx", PID: "11", Syscall: "read"}) == nil {
		t.Fatalf("got %+v", v)
	}
}

func TestDeltaAcrossPolls(t *testing.T) {
	cm := map[uint32]string{10: "a"}
	src := &fakeSrc{snaps: []model.Snapshot{snap(t, cm, map[uint32]uint64{10: 5}), snap(t, cm, map[uint32]uint64{10: 8})}}
	c, _ := newC(src, collector.Options{})
	c.Poll()
	c.Poll()
	s := c.View()[0]
	if s.Total.Count != 8 || s.Recent.Count != 3 {
		t.Fatalf("%+v", s)
	}
}

func TestPidReuseReset(t *testing.T) {
	cm := map[uint32]string{10: "a"}
	src := &fakeSrc{snaps: []model.Snapshot{snap(t, cm, map[uint32]uint64{10: 100}), snap(t, cm, map[uint32]uint64{10: 4})}}
	c, _ := newC(src, collector.Options{})
	c.Poll()
	c.Poll()
	if s := c.View()[0]; s.Total.Count != 104 || s.Recent.Count != 4 {
		t.Fatalf("%+v", s)
	}
}

func TestExitedProcessKeepsTotal(t *testing.T) {
	cm := map[uint32]string{10: "a"}
	src := &fakeSrc{snaps: []model.Snapshot{snap(t, cm, map[uint32]uint64{10: 100}), snap(t, cm, nil)}}
	alive := true
	c, ck := newC(src, collector.Options{StaleTTL: time.Minute, Alive: func(uint32) bool { return alive }})
	c.Poll()
	alive = false
	c.Poll() // clock starts
	if c.PrevLen() == 0 {
		t.Fatal("dropped before TTL")
	}
	ck.t = ck.t.Add(time.Minute + time.Second)
	c.Poll()
	if c.PrevLen() != 0 {
		t.Fatalf("prev %d", c.PrevLen())
	}
	if s := c.View()[0]; s.Total.Count != 100 || s.Recent.Count != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestCardinalityOverflow(t *testing.T) {
	cm := map[uint32]string{1: "a", 2: "b", 3: "c"}
	two := map[uint32]uint64{1: 1, 2: 1}
	three := map[uint32]uint64{1: 1, 2: 1, 3: 5}
	src := &fakeSrc{snaps: []model.Snapshot{snap(t, cm, two), snap(t, cm, three), snap(t, cm, three)}}
	c, _ := newC(src, collector.Options{MaxSeries: 2})
	for i := 0; i < 3; i++ {
		if err := c.Poll(); err != nil {
			t.Fatal(err)
		}
		v := c.View()
		if i == 0 {
			if len(v) != 2 || find(v, collector.KindSyscall, collector.Labels{Comm: "[other]", Syscall: "read"}) != nil {
				t.Fatalf("poll 1: %+v", v)
			}
			continue
		}
		o := find(v, collector.KindSyscall, collector.Labels{Comm: "[other]", Syscall: "read"})
		if len(v) != 3 || o == nil || o.Total.Count != 5 {
			t.Fatalf("poll %d: %+v", i+1, v)
		}
	}
}

func TestUnattributed(t *testing.T) {
	s := snap(t, nil, nil)
	s.Retrans[0] = 2
	src := &fakeSrc{snaps: []model.Snapshot{s}}
	c, _ := newC(src, collector.Options{})
	c.Poll()
	r := find(c.View(), collector.KindRetrans, collector.Labels{Comm: "[unattributed]"})
	if r == nil || r.Counter != 2 {
		t.Fatalf("%+v", c.View())
	}
}

func TestMissingCommAndDropped(t *testing.T) {
	s := snap(t, nil, map[uint32]uint64{7: 1})
	s.Dropped["sys_hist"] = 3
	src := &fakeSrc{snaps: []model.Snapshot{s}}
	c, _ := newC(src, collector.Options{})
	c.Poll()
	v := c.View()
	if find(v, collector.KindSyscall, collector.Labels{Comm: "pid:7", Syscall: "read"}) == nil {
		t.Fatalf("%+v", v)
	}
	if d := find(v, collector.KindDropped, collector.Labels{Map: "sys_hist"}); d == nil || d.Counter != 3 {
		t.Fatalf("%+v", v)
	}
}

func TestEvictsDeadTgidsFromSource(t *testing.T) {
	cm := map[uint32]string{10: "a", 11: "b"}
	src := &fakeSrc{snaps: []model.Snapshot{
		snap(t, cm, map[uint32]uint64{10: 100, 11: 1}),
		snap(t, cm, map[uint32]uint64{10: 100, 11: 1}), // dead 10 still in kernel
		snap(t, cm, map[uint32]uint64{10: 100, 11: 1}),
		snap(t, cm, map[uint32]uint64{11: 1}), // evicted
	}}
	alive := func(tg uint32) bool { return tg != 10 }
	c, ck := newC(evictSrc{src}, collector.Options{StaleTTL: time.Minute, Alive: alive})
	for i := 0; i < 2; i++ { // 2nd poll starts clock, no eviction
		if err := c.Poll(); err != nil {
			t.Fatal(err)
		}
	}
	if len(src.evicted) != 0 {
		t.Fatalf("early evict %v", src.evicted)
	}
	ck.t = ck.t.Add(time.Minute + time.Second)
	c.Poll()
	if len(src.evicted) != 1 || len(src.evicted[0]) != 1 || src.evicted[0][0] != 10 {
		t.Fatalf("evicted %v", src.evicted)
	}
	if err := c.Poll(); err != nil {
		t.Fatal(err)
	}
	if len(src.evicted) != 1 {
		t.Fatalf("re-evicted %v", src.evicted)
	}
	s := find(c.View(), collector.KindSyscall, collector.Labels{Comm: "a", Syscall: "read"})
	if s.Total.Count != 100 {
		t.Fatalf("%+v", s)
	}
}

func TestEvictFailureKeepsPrevNoDoubleCount(t *testing.T) {
	cm := map[uint32]string{10: "a"}
	sn := snap(t, cm, map[uint32]uint64{10: 100})
	src := &fakeSrc{snaps: []model.Snapshot{sn}, evictErr: errors.New("boom")}
	c, ck := newC(evictSrc{src}, collector.Options{StaleTTL: time.Minute, Alive: func(uint32) bool { return false }})
	c.Poll()
	ck.t = ck.t.Add(time.Minute + time.Second)
	if err := c.Poll(); err != nil {
		t.Fatal(err)
	}
	c.Poll()
	if s := c.View()[0]; s.Total.Count != 100 {
		t.Fatalf("double counted: %+v", s)
	}
}

func TestEvictThenPidReuseCountsFull(t *testing.T) {
	cm := map[uint32]string{10: "a"}
	src := &fakeSrc{snaps: []model.Snapshot{
		snap(t, cm, map[uint32]uint64{10: 100}),
		snap(t, cm, map[uint32]uint64{10: 100}),
		snap(t, cm, map[uint32]uint64{10: 100}),
		snap(t, cm, map[uint32]uint64{10: 150}), // new process, same tgid, from zero; > old so only a dropped prev gives full count
	}}
	alive := false
	c, ck := newC(evictSrc{src}, collector.Options{StaleTTL: time.Minute, Alive: func(uint32) bool { return alive }})
	c.Poll()
	c.Poll()
	ck.t = ck.t.Add(time.Minute + time.Second)
	c.Poll() // evicts
	alive = true
	c.Poll()
	if s := c.View()[0]; s.Total.Count != 250 {
		t.Fatalf("%+v", s)
	}
}
