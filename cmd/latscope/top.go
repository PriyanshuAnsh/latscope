package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/PriyanshuAnsh/latscope/internal/bpf"
	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/tui"
)

func newTopCmd() *cobra.Command {
	var (
		pf       probeFlags
		interval time.Duration
		perPID   bool
		logFile  string
	)
	cmd := &cobra.Command{
		Use:   "top",
		Short: "Live terminal view of per-process latency",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if interval <= 0 {
				return errors.New("--interval must be positive")
			}
			cfg, err := pf.config()
			if err != nil {
				return err
			}
			// Logs would corrupt the alt screen: send them to --log-file
			// (or nowhere) while the TUI runs.
			logOut := io.Discard
			if logFile != "" {
				f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return fmt.Errorf("open log file: %w", err)
				}
				defer f.Close()
				logOut = f
			}
			warnIfNotHostPIDNS()
			probes, err := bpf.Load(cfg)
			if err != nil {
				return err
			}
			defer probes.Close()

			prevLog := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logOut, nil)))
			defer slog.SetDefault(prevLog)

			col := collector.New(probes, collector.Options{
				PerPID: perPID, MaxSeries: pf.maxSeries, StaleTTL: 60 * time.Second,
			})
			ctx, cancel := context.WithCancel(cmd.Context())
			done := make(chan struct{})
			go func() { defer close(done); col.Run(ctx, interval) }()
			defer func() { cancel(); <-done }()

			_, err = tea.NewProgram(tui.NewModel(col.View, interval), tea.WithAltScreen()).Run()
			return err
		},
	}
	pf.register(cmd)
	cmd.Flags().DurationVar(&interval, "interval", time.Second, "BPF map polling and refresh interval")
	cmd.Flags().BoolVar(&perPID, "per-pid", false, "show one row per pid")
	cmd.Flags().StringVar(&logFile, "log-file", "", "write logs here while the TUI runs (default: discard)")
	return cmd
}
