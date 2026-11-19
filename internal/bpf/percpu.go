package bpf

import "github.com/PriyanshuAnsh/latscope/internal/model"

// sumPerCPU folds per-CPU histogram values (one per possible CPU) into one.
func sumPerCPU(vals []model.Hist) model.Hist {
	var h model.Hist
	for _, v := range vals {
		h.Add(v)
	}
	return h
}
