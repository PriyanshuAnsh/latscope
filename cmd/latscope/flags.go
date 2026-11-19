package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/PriyanshuAnsh/latscope/internal/bpf"
	"github.com/PriyanshuAnsh/latscope/internal/syscalls"
)

const cgroupRoot = "/sys/fs/cgroup"

// probeFlags are the flags that select what the BPF probes trace.
type probeFlags struct {
	pid               uint32
	comm, cgroup      string
	syscalls          string
	noTCP, noSyscalls bool
	maxEntries        uint32
	maxSeries         int // collector cardinality cap (shared by run and top)
}

func (f *probeFlags) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.Uint32Var(&f.pid, "pid", 0, "only trace this process (tgid)")
	fl.StringVar(&f.comm, "comm", "", "only trace processes whose name starts with this prefix")
	fl.StringVar(&f.cgroup, "cgroup", "", "only trace this cgroup v2 (path under /sys/fs/cgroup)")
	fl.StringVar(&f.syscalls, "syscalls", "", "comma-separated syscall names to trace (default: all)")
	fl.BoolVar(&f.noTCP, "no-tcp", false, "disable TCP probes")
	fl.BoolVar(&f.noSyscalls, "no-syscalls", false, "disable syscall probes")
	fl.Uint32Var(&f.maxEntries, "max-entries", 10240, "capacity of the sized BPF maps")
	fl.IntVar(&f.maxSeries, "max-series", 5000, "maximum number of series kept")
}

// config validates the flags and builds the probe configuration.
func (f *probeFlags) config() (bpf.Config, error) {
	cfg := bpf.Config{
		Tgid:           f.pid,
		CommPrefix:     f.comm,
		EnableSyscalls: !f.noSyscalls,
		EnableTCP:      !f.noTCP,
		MaxEntries:     f.maxEntries,
	}
	if f.noTCP && f.noSyscalls {
		return cfg, errors.New("nothing to trace: both --no-tcp and --no-syscalls set")
	}
	if f.syscalls != "" {
		for _, name := range strings.Split(f.syscalls, ",") {
			name = strings.TrimSpace(name)
			id, ok := syscalls.ID(name)
			if !ok {
				return cfg, fmt.Errorf("unknown syscall %q", name)
			}
			cfg.Syscalls = append(cfg.Syscalls, id)
		}
	}
	if f.cgroup != "" {
		id, err := cgroupIDAt(cgroupRoot, f.cgroup)
		if err != nil {
			return cfg, err
		}
		cfg.CgroupID = id
	}
	return cfg, nil
}

// cgroupIDAt resolves a cgroup v2 directory (absolute under root, or
// relative to it) to its id, which is the directory's inode number.
func cgroupIDAt(root, path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(root, "cgroup.controllers"), &st); err != nil {
		return 0, fmt.Errorf("cgroup v2 required (no %s): %w", filepath.Join(root, "cgroup.controllers"), err)
	}
	root = filepath.Clean(root)
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path = filepath.Clean(path)
	if path != root && !strings.HasPrefix(path, root+"/") {
		return 0, fmt.Errorf("cgroup %q is not under %s", path, root)
	}
	if err := unix.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("stat cgroup %q: %w", path, err)
	}
	return st.Ino, nil
}
