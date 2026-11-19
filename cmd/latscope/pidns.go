package main

import (
	"log/slog"
	"os"
	"strconv"
	"strings"
)

// initPIDNSIno is the fixed inode number of the kernel's initial PID
// namespace (PROC_PID_INIT_INO in include/linux/proc_ns.h).
const initPIDNSIno = 0xEFFFFFFC

const pidNSWarning = "not in host PID namespace: process liveness checks will evict host processes; run with --pid=host"

// isHostPIDNS parses a /proc/<pid>/ns/pid link target ("pid:[N]") and
// reports whether it names the initial (host) PID namespace. ok is false
// if the link could not be parsed.
//
// Comparing /proc/self/ns/pid with /proc/1/ns/pid does not work: in a
// normal container PID 1 is the container's own init, in the same namespace.
func isHostPIDNS(link string) (host, ok bool) {
	s, found := strings.CutPrefix(link, "pid:[")
	if !found {
		return false, false
	}
	s, found = strings.CutSuffix(s, "]")
	if !found {
		return false, false
	}
	ino, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return false, false
	}
	return ino == initPIDNSIno, true
}

// warnIfNotHostPIDNS logs pidNSWarning when latscope runs in a nested PID
// namespace (for example a container without --pid=host).
func warnIfNotHostPIDNS() {
	link, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return // not Linux, or /proc unavailable: nothing to check
	}
	if host, ok := isHostPIDNS(link); ok && !host {
		slog.Warn(pidNSWarning)
	}
}
