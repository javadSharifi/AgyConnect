package cli

import (
	"encoding/json"
	"fmt"

	"github.com/javadSharifi/AgyConnect/v2/internal/proxy"
	"github.com/spf13/cobra"
)

func newTrafficCmd(opts *rootOpts) *cobra.Command {
	var (
		limit  int
		filter string
		asJSON bool
		clear  bool
		pause  bool
		resume bool
	)

	cmd := &cobra.Command{
		Use:   "traffic",
		Short: "Inspect, filter, pause, or clear captured Antigravity proxy traffic",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			if pause {
				if err := proxy.SetTrafficPaused(paths, true); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Antigravity traffic capture paused.")
				return nil
			}
			if resume {
				if err := proxy.SetTrafficPaused(paths, false); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Antigravity traffic capture pause cleared. Recording requires a capture-enabled proxy.")
				return nil
			}
			if clear {
				if err := proxy.ClearTrafficLog(paths); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Antigravity traffic log cleared.")
				return nil
			}
			matched, err := proxy.TailTrafficLogFiltered(paths, limit, filter)
			if err != nil {
				return err
			}
			if asJSON {
				b, _ := json.MarshalIndent(matched, "", "  ")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Traffic file: %s (paused=%v, entries=%d)\n", paths.TrafficLogFile(), proxy.IsTrafficPaused(paths), len(matched))
			for _, e := range matched {
				target := e.Host
				if e.Path != "" {
					target += e.Path
				} else if e.Port > 0 {
					target = fmt.Sprintf("%s:%d", e.Host, e.Port)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[%s] %-12s %3d %-7s %s (%dms)\n", e.Timestamp, e.Kind, e.Status, e.Method, target, e.LatencyMs)
				if e.ReqBody != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  REQ : %s\n", e.ReqBody)
				}
				if e.RespBody != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  RESP: %s\n", e.RespBody)
				}
				if e.Error != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ERR : %s\n", e.Error)
				}
			}
			return nil
		},
	}

	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum number of recent entries to display")
	cmd.Flags().StringVar(&filter, "filter", "", "Case-insensitive filter over host, path, kind, or body")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output matched entries as JSON")
	cmd.Flags().BoolVar(&clear, "clear", false, "Clear the captured traffic log")
	cmd.Flags().BoolVar(&pause, "pause", false, "Pause traffic capture")
	cmd.Flags().BoolVar(&resume, "resume", false, "Resume traffic capture")
	return cmd
}
