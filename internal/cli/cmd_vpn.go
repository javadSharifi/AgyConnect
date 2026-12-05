package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
	"github.com/spf13/cobra"
)

func newScanCmd(opts *rootOpts) *cobra.Command {
	var source, baseSpec, outFile, format string
	var antiDPI, connect bool
	var limit, concurrency, timeoutSec, topN int

	cmd := &cobra.Command{
		Use:   "scan [input]",
		Short: "Scan V2Ray/proxy links or clean IPs and optionally enable built-in VPN",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			inputSpec := ""
			if len(args) > 0 {
				inputSpec = args[0]
			}
			rawText, err := checker.LoadInputText(cmd.Context(), inputSpec, source, "", nil, baseSpec, paths)
			if err != nil {
				return err
			}
			if limit > 0 {
				links := checker.ExtractLinks(rawText, false, baseSpec != "")
				if len(links) > limit {
					rawText = strings.Join(links[:limit], "\n")
				}
			}

			var prof *checker.AntiDpiProfile
			if antiDPI {
				prof = &checker.AntiDpiProfile{Fingerprint: "chrome", ALPN: []string{"h2", "http/1.1"}, Finalmask: checker.DefaultFinalmask}
			}
			results, err := checker.ScanConfigs(cmd.Context(), rawText, checker.ScanOptions{
				BaseText:    baseSpec,
				Profile:     prof,
				XrayBin:     checker.FindXrayBinary(paths),
				Concurrency: concurrency,
				Timeout:     time.Duration(timeoutSec) * time.Second,
				OnProgress: func(done, total int, res checker.ConfigResult) {
					fmt.Printf("[%d/%d] %-7s %4dms  %s\n", done, total, res.Status, res.LatencyMs, res.Name)
				},
			})
			if err != nil {
				return err
			}

			if outFile != "" {
				exp, err := checker.ExportResults(results, format, baseSpec, prof, "xray", true)
				if err != nil {
					return err
				}
				if err := config.AtomicWriteFile(outFile, []byte(exp), 0o644); err != nil {
					return err
				}
			}

			if connect {
				var entries []vpn.ServerEntry
				for _, r := range results {
					if r.Status == "ok" || r.Status == "reachable" {
						entries = append(entries, vpn.ResultToServerEntry(r))
					}
				}
				if len(entries) == 0 {
					return fmt.Errorf("no healthy configs to connect")
				}
				if topN > 0 {
					entries = vpn.BenchmarkTopServers(cmd.Context(), entries, vpn.BenchmarkOptions{
						Paths: paths, BaseText: baseSpec, AntiDPI: antiDPI, TopN: topN,
					})
				}
				exe, _ := os.Executable()
				return vpn.ActivateVPNPool(cmd.Context(), paths, entries, baseSpec, antiDPI, false, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&source, "source", "default", "Free subscription source (top100, verified, fast, secure, all, heavy, vless, vmess, trojan, ss)")
	cmd.Flags().StringVar(&baseSpec, "base", "", "Base config for chained or clean-IP scans")
	cmd.Flags().BoolVar(&antiDPI, "anti-dpi", true, "Apply Chrome uTLS + fragmentation profile")
	cmd.Flags().IntVar(&limit, "limit", 0, "Max configs to scan")
	cmd.Flags().IntVar(&concurrency, "concurrency", 12, "Scan worker concurrency")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 10, "Per-probe timeout in seconds")
	cmd.Flags().BoolVar(&connect, "connect", false, "Activate built-in VPN with healthy results")
	cmd.Flags().IntVar(&topN, "top", 5, "Benchmark top N healthy servers before connecting")
	cmd.Flags().StringVar(&outFile, "out", "", "Write exported results to file")
	cmd.Flags().StringVar(&format, "format", "links", "Export format (links, base64, json, xray)")
	return cmd
}

func newVPNCmd(opts *rootOpts) *cobra.Command {
	vpnCmd := &cobra.Command{Use: "vpn", Short: "Manage built-in VPN pool"}

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show VPN pool and runtime status",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			st, _ := vpn.LoadVPNState(paths)
			rt, _ := vpn.LoadVPNRuntime(paths)
			fmt.Printf("Enabled: %v | Status: %s | Server: %s | Pool: %d\n", st.Enabled, rt.Status, rt.ServerName, len(st.Servers))
			for i, s := range st.Servers {
				mark := " "
				if rt.Running && i == rt.ActiveIndex {
					mark = "*"
				}
				fmt.Printf(" %s %d. %s (%s) %s\n", mark, i+1, s.Name, s.Protocol, vpn.FormatSpeed(s.SpeedKbps))
			}
			return nil
		},
	})

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "setup [input]",
		Short: "Save links/subscription into VPN pool and connect",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			spec := ""
			if len(args) > 0 {
				spec = args[0]
			}
			raw, err := checker.LoadInputText(cmd.Context(), spec, "default", "", nil, "", paths)
			if err != nil {
				return err
			}
			links := checker.ExtractLinks(raw, false, false)
			var entries []vpn.ServerEntry
			for _, l := range links {
				entries = append(entries, vpn.LinkToServerEntry(l, ""))
			}
			exe, _ := os.Executable()
			return vpn.ActivateVPNPool(cmd.Context(), paths, entries, "", true, false, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
		},
	})

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "switch <1-based-index>",
		Short: "Switch active VPN server by 1-based index",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			idx, err := strconv.Atoi(args[0])
			if err != nil || idx < 1 {
				return fmt.Errorf("invalid 1-based server index %q", args[0])
			}
			exe, _ := os.Executable()
			return vpn.SwitchVPNServer(cmd.Context(), paths, idx-1, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
		},
	})

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "next",
		Short: "Fail over to the next server in the VPN pool",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			exe, _ := os.Executable()
			return vpn.FailoverNextServer(cmd.Context(), paths, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
		},
	})

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "off",
		Short: "Disable built-in VPN",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			exe, _ := os.Executable()
			return vpn.DisableBuiltinVPN(cmd.Context(), paths, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
		},
	})

	vpnCmd.AddCommand(&cobra.Command{
		Use:   "clear",
		Short: "Disable built-in VPN and clear saved pool",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			exe, _ := os.Executable()
			return vpn.ClearSavedVPNPool(cmd.Context(), paths, &launcher.ProxyDaemonAdapter{Paths: paths, ExePath: exe})
		},
	})

	return vpnCmd
}
