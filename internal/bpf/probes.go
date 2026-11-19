package bpf

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/PriyanshuAnsh/latscope/internal/model"
)

// ErrPermission is returned by Load when the kernel refuses BPF operations.
var ErrPermission = errors.New("latscope requires root or CAP_BPF+CAP_PERFMON")

// DefaultMaxEntries is used for sized maps when Config.MaxEntries is 0.
const DefaultMaxEntries = 10240

const (
	maxSyscallID = 512 // size of the in-kernel allow map
	commLen      = 16  // TASK_COMM_LEN
)

// dropNames maps enum drop_idx (common.h) to the name reported in
// Snapshot.Dropped.
var dropNames = [...]string{"start", "sys_hist", "comms", "owner", "connect_start", "rtt_last", "tcp_hist"}

// Program names in latscope.bpf.c, grouped by feature.
var syscallProgs = []string{"handle_sys_enter", "handle_sys_exit", "handle_sched_exit"}

// Config selects what to trace and how.
type Config struct {
	Tgid       uint32
	CommPrefix string
	CgroupID   uint64
	Syscalls   []uint32 // empty = all

	EnableSyscalls, EnableTCP bool
	DisableFentry             bool // force fallback (tests)
	MaxEntries                uint32
}

// Features reports optional capabilities that could be enabled.
type Features struct{ RTT, Accept bool }

// Probes owns the loaded eBPF objects and their attachments.
type Probes struct {
	maps     latscopeMaps
	coll     *ebpf.Collection // programs (unassigned leftovers)
	links    []link.Link
	features Features
}

// Load loads, configures and attaches the eBPF programs selected by cfg.
func Load(cfg Config) (*Probes, error) {
	filter, allowIDs, err := buildFilter(cfg)
	if err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, wrapPerm(fmt.Errorf("remove memlock rlimit: %w", err))
	}

	spec, err := loadLatscope()
	if err != nil {
		return nil, fmt.Errorf("load bpf spec: %w", err)
	}
	maxEntries := cfg.MaxEntries
	if maxEntries == 0 {
		maxEntries = DefaultMaxEntries
	}
	for _, name := range []string{"start", "sys_hist", "comms"} {
		spec.Maps[name].MaxEntries = maxEntries
	}
	if !cfg.EnableSyscalls {
		for _, name := range syscallProgs {
			delete(spec.Programs, name)
		}
	}
	// TCP (Task 6): set map sizes, drop fentry programs when DisableFentry
	// or unsupported, and record availability in Features.

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, wrapPerm(fmt.Errorf("load bpf objects: %w", err))
	}
	p := &Probes{coll: coll}
	if err := coll.Assign(&p.maps); err != nil {
		p.Close()
		return nil, fmt.Errorf("assign bpf maps: %w", err)
	}
	if err := p.configure(filter, allowIDs); err != nil {
		p.Close()
		return nil, err
	}

	if cfg.EnableSyscalls {
		for _, tp := range []struct{ group, name, prog string }{
			{"sched", "sched_process_exit", "handle_sched_exit"},
			{"raw_syscalls", "sys_exit", "handle_sys_exit"},
			{"raw_syscalls", "sys_enter", "handle_sys_enter"},
		} {
			l, err := link.Tracepoint(tp.group, tp.name, coll.Programs[tp.prog], nil)
			if err != nil {
				p.Close()
				return nil, wrapPerm(fmt.Errorf("attach %s/%s: %w", tp.group, tp.name, err))
			}
			p.links = append(p.links, l)
		}
	}
	// TCP (Task 6): attach here when cfg.EnableTCP.
	return p, nil
}

func buildFilter(cfg Config) (latscopeFilter, []uint32, error) {
	var f latscopeFilter
	f.Tgid = cfg.Tgid
	f.CgroupId = cfg.CgroupID
	prefix := cfg.CommPrefix
	if len(prefix) > commLen-1 {
		prefix = prefix[:commLen-1] // kernel comm is truncated to 15 bytes
	}
	f.CommLen = uint32(len(prefix))
	for i := 0; i < len(prefix); i++ {
		f.Comm[i] = int8(prefix[i])
	}
	for _, id := range cfg.Syscalls {
		if id >= maxSyscallID {
			return f, nil, fmt.Errorf("syscall id %d out of range (max %d)", id, maxSyscallID-1)
		}
	}
	if len(cfg.Syscalls) > 0 {
		f.AllowlistOn = 1
	}
	return f, cfg.Syscalls, nil
}

func (p *Probes) configure(f latscopeFilter, allowIDs []uint32) error {
	for _, id := range allowIDs {
		if err := p.maps.Allow.Update(id, uint8(1), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("set allowlist: %w", err)
		}
	}
	if err := p.maps.FilterCfg.Update(uint32(0), f, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("set filter: %w", err)
	}
	return nil
}

// wrapPerm marks missing-privilege failures (EPERM) as ErrPermission.
// Verifier rejections pass through unchanged: they often carry EACCES (or
// even EPERM) but are program bugs, not missing privileges, and callers need
// the verifier log (%+v).
func wrapPerm(err error) error {
	var verr *ebpf.VerifierError
	if err == nil || errors.As(err, &verr) {
		return err
	}
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%w: %w", ErrPermission, err)
	}
	return err
}

// Read returns cumulative (since Load) per-CPU-summed histograms and counters.
func (p *Probes) Read() (model.Snapshot, error) {
	s := model.Snapshot{
		Syscalls:    map[model.SyscallKey]model.Hist{},
		Connect:     map[uint32]model.Hist{},
		RTT:         map[uint32]model.Hist{},
		Retrans:     map[uint32]uint64{},
		ConnectFail: map[uint32]uint64{},
		Comms:       map[uint32]string{},
		Dropped:     map[string]uint64{},
	}

	var key latscopeSysKey
	var vals []model.Hist
	it := p.maps.SysHist.Iterate()
	for it.Next(&key, &vals) {
		s.Syscalls[model.SyscallKey{Tgid: key.Tgid, SyscallID: key.Id}] = sumPerCPU(vals)
	}
	if err := it.Err(); err != nil {
		return s, fmt.Errorf("read sys_hist: %w", err)
	}

	var tgid uint32
	var comm [commLen]byte
	cit := p.maps.Comms.Iterate()
	for cit.Next(&tgid, &comm) {
		n := bytes.IndexByte(comm[:], 0)
		if n < 0 {
			n = len(comm)
		}
		s.Comms[tgid] = string(comm[:n])
	}
	if err := cit.Err(); err != nil {
		return s, fmt.Errorf("read comms: %w", err)
	}

	for i, name := range dropNames {
		var v uint64
		if err := p.maps.Dropped.Lookup(uint32(i), &v); err != nil {
			return s, fmt.Errorf("read dropped[%s]: %w", name, err)
		}
		s.Dropped[name] = v
	}
	return s, nil
}

// Evict deletes all kernel state keyed by the given tgids (sys_hist and comms
// today; Task 6 adds the TCP maps here). Missing entries are ignored. Call it
// only after the final Read that should count these tgids.
func (p *Probes) Evict(tgids []uint32) error {
	if len(tgids) == 0 {
		return nil
	}
	set := make(map[uint32]struct{}, len(tgids))
	for _, t := range tgids {
		set[t] = struct{}{}
	}

	var errs []error
	var (
		key  latscopeSysKey
		vals []model.Hist
		dead []latscopeSysKey
	)
	it := p.maps.SysHist.Iterate()
	for it.Next(&key, &vals) {
		if _, ok := set[key.Tgid]; ok {
			dead = append(dead, key)
		}
	}
	if err := it.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan sys_hist: %w", err))
	}
	for _, k := range dead {
		if err := p.maps.SysHist.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("delete sys_hist: %w", err))
		}
	}
	for t := range set {
		if err := p.maps.Comms.Delete(t); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("delete comms[%d]: %w", t, err))
		}
	}
	return errors.Join(errs...)
}

// Features reports which optional TCP capabilities are active.
func (p *Probes) Features() Features { return p.features }

// Close detaches all programs and releases kernel objects.
func (p *Probes) Close() error {
	var errs []error
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	p.links = nil
	errs = append(errs, p.maps.Close())
	if p.coll != nil {
		p.coll.Close()
		p.coll = nil
	}
	return errors.Join(errs...)
}
