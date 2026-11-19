package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type hist -type filter -type sys_key latscope c/latscope.bpf.c -- -I./c -O2 -g -Wall
