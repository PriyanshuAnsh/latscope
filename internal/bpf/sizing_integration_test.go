//go:build integration

package bpf

import "testing"

func TestMapSizing(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want map[string]uint32
	}{
		{
			name: "syscalls only",
			cfg:  Config{EnableSyscalls: true, MaxEntries: 2048},
			want: map[string]uint32{
				"start": 2048, "sys_hist": 2048, "comms": 2048,
				"owner": 1, "connect_start": 1, "rtt_last": 1,
				"tcp_connect_hist": 1, "tcp_rtt_hist": 1, "tcp_retrans": 1, "tcp_connect_fail": 1,
			},
		},
		{
			name: "tcp only",
			cfg:  Config{EnableTCP: true, MaxEntries: 8192},
			want: map[string]uint32{
				"start": 1, "sys_hist": 1, "comms": 8192,
				"owner": 8192, "connect_start": 8192, "rtt_last": 8192,
				"tcp_connect_hist": 2048, "tcp_rtt_hist": 2048, "tcp_retrans": 8192, "tcp_connect_fail": 8192,
			},
		},
		{
			name: "both, default size",
			cfg:  Config{EnableSyscalls: true, EnableTCP: true},
			want: map[string]uint32{
				"start": 10240, "sys_hist": 10240, "comms": 10240,
				"owner": 10240, "connect_start": 10240, "rtt_last": 10240,
				"tcp_connect_hist": 2560, "tcp_rtt_hist": 2560, "tcp_retrans": 10240, "tcp_connect_fail": 10240,
			},
		},
		{
			name: "tcp hist floor",
			cfg:  Config{EnableTCP: true, MaxEntries: 2000},
			want: map[string]uint32{
				"start": 1, "sys_hist": 1, "comms": 2000,
				"owner": 2000, "connect_start": 2000, "rtt_last": 2000,
				"tcp_connect_hist": 1024, "tcp_rtt_hist": 1024, "tcp_retrans": 2000, "tcp_connect_fail": 2000,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := load(t, tc.cfg)
			got := p.mapMaxEntries()
			for name, want := range tc.want {
				if got[name] != want {
					t.Errorf("%s MaxEntries = %d, want %d", name, got[name], want)
				}
			}
		})
	}
}
