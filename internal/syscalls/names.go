// Package syscalls maps Linux syscall numbers to names.
package syscalls

//go:generate go run ./gen

import (
	"runtime"
	"strconv"
)

var (
	table  = tableFor(runtime.GOARCH)
	byName = reverse(table)
)

func tableFor(goarch string) map[uint32]string {
	switch goarch {
	case "amd64":
		return tableAMD64
	case "arm64":
		return tableARM64
	}
	return map[uint32]string{}
}

func reverse(t map[uint32]string) map[string]uint32 {
	m := make(map[string]uint32, len(t))
	for id, n := range t {
		if old, ok := m[n]; !ok || id < old {
			m[n] = id
		}
	}
	return m
}

// Name returns the syscall name for id on the host arch, or "sys_<id>".
func Name(id uint32) string {
	if n, ok := table[id]; ok {
		return n
	}
	return "sys_" + strconv.FormatUint(uint64(id), 10)
}

// ID returns the syscall number for name on the host arch.
func ID(name string) (uint32, bool) {
	id, ok := byName[name]
	return id, ok
}
