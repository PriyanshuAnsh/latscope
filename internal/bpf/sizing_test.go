package bpf

import "testing"

func TestMapSizes(t *testing.T) {
	all := append(append(append([]string{"comms"}, syscallMaps...), tcpMaps...), tcpHistMaps...)
	if len(all) != 10 {
		t.Fatalf("expected 10 sized maps, got %v", all)
	}
	sys := mapSizes(Config{EnableSyscalls: true, MaxEntries: 2048})
	tcp := mapSizes(Config{EnableTCP: true, MaxEntries: 8192})
	def := mapSizes(Config{EnableSyscalls: true, EnableTCP: true})
	for _, tc := range []struct {
		name          string
		sys, tcp, def uint32
	}{
		{"start", 2048, 1, 10240},
		{"sys_hist", 2048, 1, 10240},
		{"comms", 2048, 8192, 10240},
		{"owner", 1, 8192, 10240},
		{"connect_start", 1, 8192, 10240},
		{"rtt_last", 1, 8192, 10240},
		{"tcp_retrans", 1, 8192, 10240},
		{"tcp_connect_fail", 1, 8192, 10240},
		{"tcp_connect_hist", 1, 2048, 2560},
		{"tcp_rtt_hist", 1, 2048, 2560},
	} {
		if sys[tc.name] != tc.sys || tcp[tc.name] != tc.tcp || def[tc.name] != tc.def {
			t.Errorf("%s: got sys=%d tcp=%d def=%d, want %d %d %d",
				tc.name, sys[tc.name], tcp[tc.name], def[tc.name], tc.sys, tc.tcp, tc.def)
		}
	}
	if n := mapSizes(Config{EnableTCP: true, MaxEntries: 64})["tcp_rtt_hist"]; n != minTCPHistEntries {
		t.Errorf("tcp hist floor: got %d", n)
	}
}
