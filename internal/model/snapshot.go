package model

// SyscallKey identifies a (process, syscall) pair.
type SyscallKey struct {
	Tgid, SyscallID uint32
}

// Snapshot is a point-in-time copy of all collected metrics.
type Snapshot struct {
	Syscalls     map[SyscallKey]Hist
	Connect, RTT map[uint32]Hist // keyed by tgid; tgid 0 = unattributed
	Retrans      map[uint32]uint64
	ConnectFail  map[uint32]uint64
	Comms        map[uint32]string
	Dropped      map[string]uint64 // map name -> count
}
