/* SPDX-License-Identifier: GPL-2.0 */
/* Single compilation unit for all latscope eBPF programs: shared maps in
 * common.h are one instance for the whole object. */
#include "common.h"

#include "syscalls.bpf.c"
/* Task 6: #include "tcp.bpf.c" */

char LICENSE[] SEC("license") = "GPL";
