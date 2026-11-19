package bpf

import (
	"errors"
	"fmt"
	"log/slog"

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
var (
	syscallProgs = []string{"handle_sys_enter", "handle_sys_exit", "handle_sched_exit"}
	tcpProgs     = []string{"handle_inet_sock_set_state", "handle_tcp_retransmit_skb"}
	// fentryProgs need BPF trampolines (fentry/fexit). They are loaded as a
	// separate collection sharing the main maps, so kernels without
	// trampoline support still load everything else.
	fentryProgs = []string{"handle_inet_csk_accept", "handle_tcp_rcv_established"}
)

// Sized maps, by feature. They get Config.MaxEntries (tcpHistMaps: a
// quarter of it), or 1 when their feature is disabled: the preallocated
// per-CPU hash maps cost MaxEntries x value size per possible CPU even
// when no program uses them. comms is written by both features.
var (
	syscallMaps = []string{"start", "sys_hist"}
	tcpMaps     = []string{"owner", "connect_start", "rtt_last", "tcp_retrans", "tcp_connect_fail"}
	// tcpHistMaps are keyed by tgid only (one entry per process, not per
	// process x syscall), so they need far fewer entries.
	tcpHistMaps = []string{"tcp_connect_hist", "tcp_rtt_hist"}
)

// minTCPHistEntries is the floor for tcpHistMaps.
const minTCPHistEntries = 1024

// mapSizes returns MaxEntries for every sized map under cfg.
func mapSizes(cfg Config) map[string]uint32 {
	n := cfg.MaxEntries
	if n == 0 {
		n = DefaultMaxEntries
	}
	size := func(on bool, v uint32) uint32 {
		if on {
			return v
		}
		return 1
	}
	out := map[string]uint32{"comms": size(cfg.EnableSyscalls || cfg.EnableTCP, n)}
	for _, name := range syscallMaps {
		out[name] = size(cfg.EnableSyscalls, n)
	}
	for _, name := range tcpMaps {
		out[name] = size(cfg.EnableTCP, n)
	}
	for _, name := range tcpHistMaps {
		out[name] = size(cfg.EnableTCP, max(minTCPHistEntries, n/4))
	}
	return out
}

// fentryWarning is logged once, by Load, when TCP is enabled but the
// fentry/fexit programs are not active.
const fentryWarning = "fentry unavailable: RTT and accept-side attribution disabled"

// errFentryDisabled is the fentryErr reason when Config.DisableFentry is set.
var errFentryDisabled = errors.New("disabled by config")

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
	maps      latscopeMaps
	coll      *ebpf.Collection // programs (unassigned leftovers)
	fcoll     *ebpf.Collection // fentry/fexit programs; nil if not active
	links     []link.Link
	features  Features
	fentryErr error // why fentry/fexit programs are not active (nil if they are)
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
	// Before the fentry spec is copied below, so the shared maps match.
	for name, n := range mapSizes(cfg) {
		spec.Maps[name].MaxEntries = n
	}
	if !cfg.EnableSyscalls {
		for _, name := range syscallProgs {
			delete(spec.Programs, name)
		}
	}
	// Split off the fentry/fexit programs before loading: on kernels
	// without trampolines they would fail the whole collection.
	var fspec *ebpf.CollectionSpec
	if cfg.EnableTCP && !cfg.DisableFentry {
		fspec = spec.Copy()
		fspec.Programs = map[string]*ebpf.ProgramSpec{}
		for _, name := range fentryProgs {
			fspec.Programs[name] = spec.Programs[name]
		}
	}
	for _, name := range fentryProgs {
		delete(spec.Programs, name)
	}
	if !cfg.EnableTCP {
		for _, name := range tcpProgs {
			delete(spec.Programs, name)
		}
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, wrapPerm(fmt.Errorf("load bpf objects: %w", err))
	}
	p := &Probes{coll: coll}
	if fspec != nil {
		// Before Assign, which moves the maps out of coll.Maps.
		p.fcoll, p.fentryErr = loadFentry(fspec, coll.Maps)
	}
	if err := coll.Assign(&p.maps); err != nil {
		p.Close()
		return nil, fmt.Errorf("assign bpf maps: %w", err)
	}
	if err := p.configure(filter, allowIDs); err != nil {
		p.Close()
		return nil, err
	}

	var tps []struct{ group, name, prog string }
	if cfg.EnableSyscalls {
		tps = append(tps, []struct{ group, name, prog string }{
			{"sched", "sched_process_exit", "handle_sched_exit"},
			{"raw_syscalls", "sys_exit", "handle_sys_exit"},
			{"raw_syscalls", "sys_enter", "handle_sys_enter"},
		}...)
	}
	if cfg.EnableTCP {
		tps = append(tps, []struct{ group, name, prog string }{
			{"sock", "inet_sock_set_state", "handle_inet_sock_set_state"},
			{"tcp", "tcp_retransmit_skb", "handle_tcp_retransmit_skb"},
		}...)
	}
	for _, tp := range tps {
		l, err := link.Tracepoint(tp.group, tp.name, coll.Programs[tp.prog], nil)
		if err != nil {
			p.Close()
			return nil, wrapPerm(fmt.Errorf("attach %s/%s: %w", tp.group, tp.name, err))
		}
		p.links = append(p.links, l)
	}

	if cfg.EnableTCP {
		if cfg.DisableFentry {
			p.fentryErr = errFentryDisabled
		}
		if p.fentryErr == nil {
			p.fentryErr = p.attachFentry()
		}
		if p.fentryErr == nil {
			p.features = Features{RTT: true, Accept: true}
		} else {
			if p.fcoll != nil {
				p.fcoll.Close()
				p.fcoll = nil
			}
			slog.Warn(fentryWarning, "reason", p.fentryErr)
		}
	}
	return p, nil
}

// loadFentry loads the fentry/fexit programs, reusing the already-created
// maps of the main collection.
func loadFentry(spec *ebpf.CollectionSpec, maps map[string]*ebpf.Map) (*ebpf.Collection, error) {
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: maps})
	if err != nil {
		return nil, fmt.Errorf("load fentry programs: %w", err)
	}
	return coll, nil
}

// attachFentry attaches all fentry/fexit programs, or none: on error the
// links created so far are closed.
func (p *Probes) attachFentry() error {
	var links []link.Link
	for _, name := range fentryProgs {
		l, err := link.AttachTracing(link.TracingOptions{Program: p.fcoll.Programs[name]})
		if err != nil {
			for _, l := range links {
				l.Close()
			}
			return fmt.Errorf("attach %s: %w", name, err)
		}
		links = append(links, l)
	}
	p.links = append(p.links, links...)
	return nil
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

	for _, m := range []struct {
		name string
		m    *ebpf.Map
		out  map[uint32]model.Hist
	}{
		{"tcp_connect_hist", p.maps.TcpConnectHist, s.Connect},
		{"tcp_rtt_hist", p.maps.TcpRttHist, s.RTT},
	} {
		if err := readHists(m.m, m.out); err != nil {
			return s, fmt.Errorf("read %s: %w", m.name, err)
		}
	}
	for _, m := range []struct {
		name string
		m    *ebpf.Map
		out  map[uint32]uint64
	}{
		{"tcp_retrans", p.maps.TcpRetrans, s.Retrans},
		{"tcp_connect_fail", p.maps.TcpConnectFail, s.ConnectFail},
	} {
		if err := readCounters(m.m, m.out); err != nil {
			return s, fmt.Errorf("read %s: %w", m.name, err)
		}
	}

	// TCP owner registration also writes comms (in process context), so
	// TCP-only tgids are covered even without syscall probes.
	var tgid uint32
	var comm [commLen]byte
	cit := p.maps.Comms.Iterate()
	for cit.Next(&tgid, &comm) {
		s.Comms[tgid] = sanitizeComm(comm[:])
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

// Evict deletes all kernel state keyed by the given tgids (sys_hist, comms,
// the per-tgid TCP maps and owner entries of their sockets). Missing entries are ignored. Call it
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
	// Owner entries of sockets the tgid still holds (or that children
	// inherited) would otherwise attribute later events to it again.
	var (
		sk       uint64
		o        latscopeOwner
		deadSock []uint64
	)
	oit := p.maps.Owner.Iterate()
	for oit.Next(&sk, &o) {
		if _, ok := set[o.Tgid]; ok {
			deadSock = append(deadSock, sk)
		}
	}
	if err := oit.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan owner: %w", err))
	}
	for _, k := range deadSock {
		if err := p.maps.Owner.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("delete owner: %w", err))
		}
	}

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
	for _, m := range []struct {
		name string
		m    *ebpf.Map
	}{
		{"comms", p.maps.Comms},
		{"tcp_connect_hist", p.maps.TcpConnectHist},
		{"tcp_rtt_hist", p.maps.TcpRttHist},
		{"tcp_retrans", p.maps.TcpRetrans},
		{"tcp_connect_fail", p.maps.TcpConnectFail},
	} {
		for t := range set {
			if err := m.m.Delete(t); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("delete %s[%d]: %w", m.name, t, err))
			}
		}
	}
	return errors.Join(errs...)
}

// readHists sums a tgid -> per-CPU struct hist map into out.
func readHists(m *ebpf.Map, out map[uint32]model.Hist) error {
	var tgid uint32
	var vals []model.Hist
	it := m.Iterate()
	for it.Next(&tgid, &vals) {
		out[tgid] = sumPerCPU(vals)
	}
	return it.Err()
}

// readCounters sums a tgid -> per-CPU u64 map into out.
func readCounters(m *ebpf.Map, out map[uint32]uint64) error {
	var tgid uint32
	var vals []uint64
	it := m.Iterate()
	for it.Next(&tgid, &vals) {
		var sum uint64
		for _, v := range vals {
			sum += v
		}
		out[tgid] = sum
	}
	return it.Err()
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
	if p.fcoll != nil {
		p.fcoll.Close()
		p.fcoll = nil
	}
	return errors.Join(errs...)
}
