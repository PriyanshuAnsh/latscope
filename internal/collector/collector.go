// Package collector accumulates cumulative kernel snapshots into monotonic
// per-label series, with bounded cardinality and eviction of dead processes.
package collector

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/PriyanshuAnsh/latscope/internal/model"
	"github.com/PriyanshuAnsh/latscope/internal/syscalls"
)

// Source yields cumulative snapshots.
type Source interface {
	Read() (model.Snapshot, error)
}

// Evicter is optionally implemented by a Source that can delete kernel state
// for exited processes. It is called only after their final delta is counted.
type Evicter interface{ Evict(tgids []uint32) error }

type Kind int

const (
	KindSyscall Kind = iota
	KindConnect
	KindRTT
	KindRetrans
	KindConnectFail
	KindDropped
)

const (
	unattributed = "[unattributed]"
	other        = "[other]"
)

// Labels identify a series. PID is empty unless Options.PerPID.
type Labels struct{ Comm, PID, Syscall, Map string }

// Series is a monotonic accumulation. Recent is the last poll's delta.
type Series struct {
	Kind          Kind
	Labels        Labels
	Total, Recent model.Hist
	Counter       uint64
	RecentCounter uint64

	lastActive time.Time // last poll with a non-zero delta (or creation)
}

type Options struct {
	PerPID    bool
	MaxSeries int // <=0 means unlimited
	// StaleTTL is how long a dead tgid's state is kept before eviction. In
	// comm mode, series idle for more than ageOutFactor*StaleTTL are also
	// removed (<= 0 disables age-out).
	StaleTTL time.Duration
	Alive    func(tgid uint32) bool // default: /proc/<tgid> exists
	Now      func() time.Time
}

// ageOutFactor * StaleTTL is the idle time after which a comm-mode series
// is removed.
const ageOutFactor = 10

type rawKey struct {
	kind Kind
	tgid uint32
	id   uint32 // syscall id
	name string // dropped map name
}

type prevVal struct {
	h model.Hist
	c uint64
}

type seriesKey struct {
	kind Kind
	l    Labels
}

type Collector struct {
	src Source
	o   Options

	mu        sync.Mutex
	prev      map[rawKey]prevVal
	series    map[seriesKey]*Series
	deadSince map[uint32]time.Time
	now       time.Time // time of the current Poll
}

func New(src Source, o Options) *Collector {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Alive == nil {
		o.Alive = func(tgid uint32) bool {
			_, err := os.Stat("/proc/" + strconv.FormatUint(uint64(tgid), 10))
			return err == nil
		}
	}
	return &Collector{
		src: src, o: o,
		prev:      map[rawKey]prevVal{},
		series:    map[seriesKey]*Series{},
		deadSince: map[uint32]time.Time{},
	}
}

// Poll reads one snapshot and folds it into the series.
func (c *Collector) Poll() error {
	snap, err := c.src.Read()
	if err != nil {
		return fmt.Errorf("read source: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.o.Now()

	for _, s := range c.series {
		s.Recent, s.RecentCounter = model.Hist{}, 0
	}
	inSnap := map[uint32]bool{}
	for k, cur := range snap.Syscalls {
		inSnap[k.Tgid] = true
		c.addHist(rawKey{kind: KindSyscall, tgid: k.Tgid, id: k.SyscallID}, snap.Comms, cur)
	}
	for tg, cur := range snap.Connect {
		inSnap[tg] = true
		c.addHist(rawKey{kind: KindConnect, tgid: tg}, snap.Comms, cur)
	}
	for tg, cur := range snap.RTT {
		inSnap[tg] = true
		c.addHist(rawKey{kind: KindRTT, tgid: tg}, snap.Comms, cur)
	}
	for tg, cur := range snap.Retrans {
		inSnap[tg] = true
		c.addCounter(rawKey{kind: KindRetrans, tgid: tg}, snap.Comms, cur)
	}
	for tg, cur := range snap.ConnectFail {
		inSnap[tg] = true
		c.addCounter(rawKey{kind: KindConnectFail, tgid: tg}, snap.Comms, cur)
	}
	for name, cur := range snap.Dropped {
		c.addCounter(rawKey{kind: KindDropped, name: name}, snap.Comms, cur)
	}
	c.expire(inSnap)
	c.ageOut()
	return nil
}

func (c *Collector) labels(k rawKey, comms map[uint32]string) Labels {
	var l Labels
	switch k.kind {
	case KindDropped:
		return Labels{Map: k.name}
	case KindSyscall:
		l.Syscall = syscalls.Name(k.id)
	}
	switch comm, ok := comms[k.tgid]; {
	case k.tgid == 0:
		l.Comm = unattributed
	case ok && comm != "":
		l.Comm = comm
	default:
		l.Comm = "pid:" + strconv.FormatUint(uint64(k.tgid), 10)
	}
	if c.o.PerPID {
		l.PID = strconv.FormatUint(uint64(k.tgid), 10)
	}
	return l
}

// get returns the series for k, creating it unless create is false (then
// it may return nil). Zero deltas don't create series, so an aged-out
// series of a still-running but idle process stays gone.
func (c *Collector) get(k rawKey, comms map[uint32]string, create bool) *Series {
	l := c.labels(k, comms)
	sk := seriesKey{k.kind, l}
	s, ok := c.series[sk]
	if ok {
		return s
	}
	if !create && k.kind != KindDropped {
		return nil
	}
	if c.o.MaxSeries > 0 && len(c.series) >= c.o.MaxSeries && k.kind != KindDropped {
		l = Labels{Comm: other, Syscall: l.Syscall}
		sk = seriesKey{k.kind, l}
		if s, ok = c.series[sk]; ok {
			return s
		}
	}
	s = &Series{Kind: k.kind, Labels: l, lastActive: c.now}
	c.series[sk] = s
	return s
}

func (c *Collector) addHist(k rawKey, comms map[uint32]string, cur model.Hist) {
	p := c.prev[k].h
	d := cur
	if !cur.Less(p) {
		d = cur.Sub(p)
	}
	c.prev[k] = prevVal{h: cur}
	s := c.get(k, comms, d.Count > 0)
	if s == nil {
		return
	}
	s.Total.Add(d)
	s.Recent.Add(d)
	if d.Count > 0 {
		s.lastActive = c.now
	}
}

func (c *Collector) addCounter(k rawKey, comms map[uint32]string, cur uint64) {
	p := c.prev[k].c
	d := cur
	if cur >= p {
		d = cur - p
	}
	c.prev[k] = prevVal{c: cur}
	s := c.get(k, comms, d > 0)
	if s == nil {
		return
	}
	s.Counter += d
	s.RecentCounter += d
	if d > 0 {
		s.lastActive = c.now
	}
}

// expire drops prev state for tgids dead longer than StaleTTL and evicts
// their kernel entries. Called after this poll's deltas were accumulated, so
// no counts are lost. A tgid still present in the snapshot is only dropped
// once the source confirmed eviction, otherwise its next poll would be
// counted in full a second time.
func (c *Collector) expire(inSnap map[uint32]bool) {
	tgids := map[uint32]bool{}
	for k := range c.prev {
		if k.kind != KindDropped && k.tgid != 0 {
			tgids[k.tgid] = true
		}
	}
	now := c.now
	var stale []uint32
	for tg := range tgids {
		if c.o.Alive(tg) {
			delete(c.deadSince, tg)
			continue
		}
		since, ok := c.deadSince[tg]
		if !ok {
			c.deadSince[tg] = now
			continue
		}
		if now.Sub(since) > c.o.StaleTTL {
			stale = append(stale, tg)
		}
	}
	for tg := range c.deadSince {
		if !tgids[tg] {
			delete(c.deadSince, tg)
		}
	}
	if len(stale) == 0 {
		return
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i] < stale[j] })

	ev, canEvict := c.src.(Evicter)
	evicted := false
	if canEvict {
		if err := ev.Evict(stale); err != nil {
			slog.Warn("evict dead tgids failed", "count", len(stale), "err", err)
		} else {
			evicted = true
		}
	}
	drop := map[uint32]bool{}
	for _, tg := range stale {
		if evicted || !inSnap[tg] {
			drop[tg] = true
			delete(c.deadSince, tg)
		}
	}
	for k := range c.prev {
		if k.kind != KindDropped && drop[k.tgid] {
			delete(c.prev, k)
		}
	}
	// Per-pid series of an evicted tgid can never grow again (a reused
	// tgid starts a new series from zero), so free their cardinality slots.
	if c.o.PerPID {
		pids := make(map[string]bool, len(drop))
		for tg := range drop {
			pids[strconv.FormatUint(uint64(tg), 10)] = true
		}
		for k, s := range c.series {
			if s.Labels.PID != "" && pids[s.Labels.PID] {
				delete(c.series, k)
			}
		}
	}
}

// ageOut removes comm-mode series idle for more than ageOutFactor*StaleTTL,
// freeing their cardinality slots. A comm that becomes active again starts
// a new series from zero (a counter reset for Prometheus). The
// [unattributed], [other] and dropped series are never removed.
func (c *Collector) ageOut() {
	if c.o.PerPID || c.o.StaleTTL <= 0 {
		return
	}
	limit := ageOutFactor * c.o.StaleTTL
	for k, s := range c.series {
		if s.Kind == KindDropped || s.Labels.Comm == unattributed || s.Labels.Comm == other {
			continue
		}
		if s.Recent.Count == 0 && s.RecentCounter == 0 && c.now.Sub(s.lastActive) > limit {
			delete(c.series, k)
		}
	}
}

// Run polls every interval until ctx is done.
func (c *Collector) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := c.Poll(); err != nil {
			slog.Error("collector poll", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// View returns a sorted copy of all series.
func (c *Collector) View() []Series {
	c.mu.Lock()
	out := make([]Series, 0, len(c.series))
	for _, s := range c.series {
		out = append(out, *s)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Labels.Comm != b.Labels.Comm {
			return a.Labels.Comm < b.Labels.Comm
		}
		if a.Labels.PID != b.Labels.PID {
			return a.Labels.PID < b.Labels.PID
		}
		if a.Labels.Syscall != b.Labels.Syscall {
			return a.Labels.Syscall < b.Labels.Syscall
		}
		return a.Labels.Map < b.Labels.Map
	})
	return out
}
