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
