package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"

	"github.com/PriyanshuAnsh/latscope/internal/bpf"
	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/export/prom"
)

func newRunCmd() *cobra.Command {
	var (
		pf        probeFlags
		listen    string
		interval  time.Duration
		perPID    bool
		maxSeries int
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the agent and serve Prometheus metrics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if interval <= 0 {
				return errors.New("--interval must be positive")
			}
			cfg, err := pf.config()
			if err != nil {
				return err
			}
			probes, err := bpf.Load(cfg)
			if err != nil {
				return err
			}
			defer probes.Close()
			return serve(probes, listen, interval, collector.Options{
				PerPID: perPID, MaxSeries: maxSeries, StaleTTL: 60 * time.Second,
			}, cfg)
		},
	}
	pf.register(cmd)
	cmd.Flags().StringVar(&listen, "listen", ":9090", "address for the /metrics endpoint")
	cmd.Flags().DurationVar(&interval, "interval", 5*time.Second, "BPF map polling interval")
	cmd.Flags().BoolVar(&perPID, "per-pid", false, "add a pid label to series")
	cmd.Flags().IntVar(&maxSeries, "max-series", 5000, "maximum number of series kept")
	return cmd
}

func serve(probes *bpf.Probes, listen string, interval time.Duration, opts collector.Options, cfg bpf.Config) error {
	if cfg.EnableTCP {
		if f := probes.Features(); !f.RTT || !f.Accept {
			slog.Warn("optional TCP features unavailable", "rtt", f.RTT, "accept", f.Accept)
		}
	}
	col := collector.New(probes, opts)

	reg := prometheus.NewRegistry()
	reg.MustRegister(prom.New(col.View, opts.PerPID))
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	})
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.ListenAndServe() }()
	pollDone := make(chan struct{})
	go func() { defer close(pollDone); col.Run(ctx, interval) }()

	var err error
	select {
	case <-ctx.Done():
	case err = <-srvErr:
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if serr := srv.Shutdown(sctx); serr != nil && err == nil {
		err = serr
	}
	<-pollDone
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}
