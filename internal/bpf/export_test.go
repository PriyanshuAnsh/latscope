package bpf

// debugStartLen counts in-flight entries in the start map.
func (p *Probes) debugStartLen() (int, error) {
	var (
		k uint32
		v [16]byte
		n int
	)
	it := p.maps.Start.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	return n, it.Err()
}

// mapMaxEntries reports the kernel MaxEntries of the sized maps.
func (p *Probes) mapMaxEntries() map[string]uint32 {
	out := map[string]uint32{}
	for name, m := range map[string]interface{ MaxEntries() uint32 }{
		"start": p.maps.Start, "sys_hist": p.maps.SysHist, "comms": p.maps.Comms,
		"owner": p.maps.Owner, "connect_start": p.maps.ConnectStart, "rtt_last": p.maps.RttLast,
		"tcp_connect_hist": p.maps.TcpConnectHist, "tcp_rtt_hist": p.maps.TcpRttHist,
		"tcp_retrans": p.maps.TcpRetrans, "tcp_connect_fail": p.maps.TcpConnectFail,
	} {
		out[name] = m.MaxEntries()
	}
	return out
}

// ownerTgids counts owner map entries per tgid.
func (p *Probes) ownerTgids() (map[uint32]int, error) {
	out := map[uint32]int{}
	var (
		sk uint64
		o  latscopeOwner
	)
	it := p.maps.Owner.Iterate()
	for it.Next(&sk, &o) {
		out[o.Tgid]++
	}
	return out, it.Err()
}
