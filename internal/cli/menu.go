package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
	"github.com/spf13/cobra"
)

type ipProbeSnapshot struct {
	Probed  bool
	IP      string
	Country string
	AgyOK   bool
	Err     string
}

type menuRunner struct {
	ctx     context.Context
	opts    *rootOpts
	paths   *config.Paths
	in      *bufio.Reader
	out     io.Writer
	pause   func()
	probeIP func() ipProbeSnapshot
	ipSnap  ipProbeSnapshot
}

func newMenuCmd(opts *rootOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "menu",
		Short: "Open interactive numbered CLI menu",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			return runInteractiveMenu(cmd.Context(), paths, opts, os.Stdin, os.Stdout)
		},
	}
}

func runInteractiveMenu(ctx context.Context, paths *config.Paths, opts *rootOpts, in io.Reader, out io.Writer) error {
	m := &menuRunner{
		ctx:   ctx,
		opts:  opts,
		paths: paths,
		in:    bufio.NewReader(in),
		out:   out,
	}
	m.pause = func() {
		_, _ = fmt.Fprint(m.out, "\nPress Enter to continue...")
		_, _ = m.in.ReadString('\n')
	}
	if isInteractiveTTY() {
		m.probeIP = m.fetchIPSnapshot
		m.ipSnap = m.probeIP()
	}
	return m.mainLoop()
}

func configResultToIPSnapshot(res checker.ConfigResult) ipProbeSnapshot {
	snap := ipProbeSnapshot{
		Probed: true,
		AgyOK:  res.Status == "ok" || res.Status == "reachable",
		Err:    res.Err,
	}
	if res.Geo != nil {
		snap.IP = res.Geo.IP
		if res.Geo.CountryCode != "" {
			snap.Country = res.Geo.CountryCode
		} else {
			snap.Country = res.Geo.Country
		}
	}
	return snap
}

func (m *menuRunner) fetchIPSnapshot() ipProbeSnapshot {
	proxyRaw := vpn.GetActiveProxyURL(m.paths)
	var proxyCfg *netutil.ProxyConfig
	if proxyRaw != "" {
		var err error
		proxyCfg, err = netutil.ParseProxyURL(proxyRaw)
		if err != nil {
			return ipProbeSnapshot{Probed: true, Err: err.Error()}
		}
	}
	ctx, cancel := context.WithTimeout(m.ctx, 8*time.Second)
	defer cancel()
	return configResultToIPSnapshot(checker.CheckConnection(ctx, proxyCfg, checker.ScanOptions{Timeout: 8 * time.Second}))
}

func (m *menuRunner) refreshIPSnapshot() {
	if m.probeIP != nil {
		m.ipSnap = m.probeIP()
	}
}

func (m *menuRunner) readLine(prompt string) (string, bool) {
	_, _ = fmt.Fprint(m.out, prompt)
	line, err := m.in.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", false
	}
	return strings.TrimSpace(line), true
}

func (m *menuRunner) clearScreen() {
	if isInteractiveTTY() {
		_, _ = fmt.Fprint(m.out, "\x1b[H\x1b[2J")
	} else {
		fmt.Fprintln(m.out)
	}
}

func (m *menuRunner) printHeader(title string) {
	m.clearScreen()
	port := launcher.FindHealthyPort(m.opts.port, m.paths, true)
	rt, _ := vpn.LoadVPNRuntime(m.paths)

	proxyStr := fmt.Sprintf("%sstopped%s", ansiRed, ansiReset)
	if port > 0 {
		proxyStr = fmt.Sprintf("%srunning (:%d)%s", ansiGreen, port, ansiReset)
	}
	vpnStr := fmt.Sprintf("%soff%s", ansiDim, ansiReset)
	if rt.Running && rt.ServerName != "" {
		vpnStr = fmt.Sprintf("%s%s (%s)%s", ansiGreen, rt.Status, rt.ServerName, ansiReset)
	} else if rt.Status != "" && rt.Status != "disabled" {
		vpnStr = fmt.Sprintf("%s%s%s", ansiAmber, rt.Status, ansiReset)
	}

	ipStr := "press 'r' to check"
	if m.ipSnap.Probed {
		if m.ipSnap.IP != "" {
			geo := m.ipSnap.IP
			if m.ipSnap.Country != "" {
				geo = fmt.Sprintf("%s (%s)", m.ipSnap.IP, m.ipSnap.Country)
			}
			reach := fmt.Sprintf("%sBlocked%s", ansiRed, ansiReset)
			if m.ipSnap.AgyOK {
				reach = fmt.Sprintf("%sOK%s", ansiGreen, ansiReset)
			}
			ipStr = fmt.Sprintf("%s | Google/Agy: %s", geo, reach)
		} else if m.ipSnap.Err != "" {
			ipStr = fmt.Sprintf("%sunavailable (%s)%s", ansiRed, m.ipSnap.Err, ansiReset)
		} else {
			ipStr = fmt.Sprintf("%sunavailable%s", ansiRed, ansiReset)
		}
	}

	healthStr := fmt.Sprintf("%sOK%s", ansiGreen, ansiReset)
	var issues []string
	for _, d := range launcher.RunDiagnostics(m.paths, m.opts.port) {
		if !d.OK {
			issues = append(issues, d.Name)
		}
	}
	if rt.LastError != "" {
		issues = append(issues, "vpn: "+rt.LastError)
	}
	if len(issues) > 0 {
		healthStr = fmt.Sprintf("%s%s%s", ansiRed, strings.Join(issues, ", "), ansiReset)
	}

	acctStr := "0 saved | not signed in"
	if mgr, err := m.makeAccountManager(); err == nil {
		if active, list, err := mgr.ListAccounts(); err == nil {
			if active.SignedIn {
				acctStr = fmt.Sprintf("%d saved | Active: %s %s", len(list), active.Email, formatAccountQuotaBadge(active.Quota))
			} else {
				acctStr = fmt.Sprintf("%d saved | not signed in", len(list))
			}
		}
	}

	fmt.Fprintf(m.out, "%s=== AgyConnect %s — %s ===%s\n", ansiBold+ansiCyan, config.Version, title, ansiReset)
	fmt.Fprintf(m.out, "Proxy    : %s  |  VPN: %s\n", proxyStr, vpnStr)
	fmt.Fprintf(m.out, "Exit IP  : %s\n", ipStr)
	fmt.Fprintf(m.out, "Health   : %s\n", healthStr)
	fmt.Fprintf(m.out, "Accounts : %s\n", acctStr)
	fmt.Fprintln(m.out, strings.Repeat("-", 62))
}

func (m *menuRunner) mainLoop() error {
	for {
		if m.ctx.Err() != nil {
			return nil
		}
		m.printHeader("Main Menu")
		fmt.Fprintln(m.out, "  1. Quick Connect (Scan & Connect Fastest VPN)")
		fmt.Fprintln(m.out, "  2. VPN Servers (Switch / Next / Off / Setup)")
		fmt.Fprintln(m.out, "  3. Accounts (Switch / 5h & Weekly % / Best Credit)")
		fmt.Fprintln(m.out, "  4. Proxy & IP (Start / Stop / Check IP / Doctor)")
		fmt.Fprintln(m.out, "  5. Run Command via Proxy (exec -- agy)")
		fmt.Fprintln(m.out, "  6. Web UI (--no-browser)")
		fmt.Fprintln(m.out, "  7. Smart RTL (Persian / Arabic / Hebrew)")
		fmt.Fprintln(m.out, "  r. Refresh   0. Exit")
		fmt.Fprintln(m.out)

		choice, ok := m.readLine("Select [0-7, r]: ")
		if !ok {
			return nil
		}
		switch strings.ToLower(choice) {
		case "":
			continue
		case "r":
			m.refreshIPSnapshot()
		case "0", "q", "exit":
			return nil
		case "1":
			m.runScanFlow("default", true)
			m.refreshIPSnapshot()
		case "2":
			m.vpnMenu()
		case "3":
			m.switchAccountMenu()
		case "4":
			m.proxyMenu()
		case "5":
			m.execPrompt()
		case "6":
			m.runAction(func() error {
				webCtx, cancelWeb := context.WithCancel(m.ctx)
				defer cancelWeb()
				sigCh := make(chan os.Signal, 1)
				signal.Notify(sigCh, os.Interrupt)
				defer signal.Stop(sigCh)
				go func() {
					select {
					case <-sigCh:
						cancelWeb()
					case <-webCtx.Done():
					}
				}()
				cmd := newWebCmd(m.opts)
				cmd.SetArgs([]string{"--no-browser"})
				return cmd.ExecuteContext(webCtx)
			})
		case "7":
			m.rtlMenu()
		default:
			fmt.Fprintf(m.out, "%sInvalid choice: %s%s\n", ansiAmber, choice, ansiReset)
			m.pause()
		}
	}
}

func (m *menuRunner) proxyMenu() {
	for {
		if m.ctx.Err() != nil {
			return
		}
		m.printHeader("Proxy & IP")
		svc := launcher.ServiceStatus(m.paths)
		svcLabel := fmt.Sprintf("off (%s)", svc.Kind)
		if svc.Enabled {
			svcLabel = fmt.Sprintf("%son (%s)%s", ansiGreen, svc.Kind, ansiReset)
		}
		fmt.Fprintln(m.out, "  1. Start Proxy Daemon (up)")
		fmt.Fprintln(m.out, "  2. Stop Proxy & VPN (down)")
		fmt.Fprintln(m.out, "  3. Check IP & Google Reachability")
		fmt.Fprintln(m.out, "  4. Run Diagnostics (doctor)")
		fmt.Fprintf(m.out, "  5. Auto-Start Service [%s]\n", svcLabel)
		fmt.Fprintln(m.out, "  0. Back")
		fmt.Fprintln(m.out)

		choice, ok := m.readLine("Select [0-5]: ")
		if !ok || choice == "0" || strings.EqualFold(choice, "b") {
			return
		}
		switch choice {
		case "", "r":
			m.refreshIPSnapshot()
		case "1":
			m.runAction(func() error {
				if err := launcher.AcquireSingleInstance(m.ctx, m.paths, m.opts.port); err != nil {
					return err
				}
				defer launcher.ReleaseSingleInstance()
				exe, _ := os.Executable()
				port, err := launcher.StartProxyDaemon(m.ctx, m.paths, m.opts.port, exe)
				if err != nil {
					return err
				}
				fmt.Fprintf(m.out, "Proxy running on 127.0.0.1:%d\n", port)
				return nil
			})
		case "2":
			m.runAction(func() error {
				if err := launcher.StopProxyDaemon(m.paths, m.opts.port); err != nil {
					return err
				}
				fmt.Fprintln(m.out, "Proxy and VPN stopped.")
				return nil
			})
			m.refreshIPSnapshot()
		case "3":
			m.runAction(func() error {
				proxyRaw := vpn.GetActiveProxyURL(m.paths)
				var proxyCfg *netutil.ProxyConfig
				var err error
				if proxyRaw != "" {
					proxyCfg, err = netutil.ParseProxyURL(proxyRaw)
					if err != nil {
						return err
					}
				}
				res := checker.CheckConnection(m.ctx, proxyCfg, checker.ScanOptions{Timeout: 10 * time.Second})
				m.ipSnap = configResultToIPSnapshot(res)
				b, _ := json.MarshalIndent(res, "", "  ")
				fmt.Fprintln(m.out, string(b))
				return nil
			})
		case "4":
			m.runAction(func() error {
				for _, d := range launcher.RunDiagnostics(m.paths, m.opts.port) {
					state := "OK"
					if !d.OK {
						state = d.Code
					}
					fmt.Fprintf(m.out, "[%s] %-16s %s\n", state, d.Name, d.Summary)
				}
				return nil
			})
		case "5":
			m.runAction(func() error {
				cur := launcher.ServiceStatus(m.paths)
				if cur.Enabled {
					if err := launcher.DisableService(m.paths); err != nil {
						return err
					}
					fmt.Fprintf(m.out, "Auto-start service disabled (%s).\n", cur.Kind)
					return nil
				}
				exe, err := os.Executable()
				if err != nil {
					return err
				}
				if err := launcher.EnableService(m.paths, exe); err != nil {
					return err
				}
				fmt.Fprintf(m.out, "Auto-start service enabled (%s).\n", cur.Kind)
				return nil
			})
		default:
			fmt.Fprintf(m.out, "%sInvalid choice: %s%s\n", ansiAmber, choice, ansiReset)
			m.pause()
		}
	}
}

func (m *menuRunner) vpnMenu() {
	for {
		if m.ctx.Err() != nil {
			return
		}
		st, _ := vpn.LoadVPNState(m.paths)
		rt, _ := vpn.LoadVPNRuntime(m.paths)
		m.printHeader("VPN Servers")

		if len(st.Servers) == 0 {
			fmt.Fprintln(m.out, "  (Pool is empty)")
		} else {
			for i, s := range st.Servers {
				mark := " "
				if rt.Running && i == rt.ActiveIndex {
					mark = "*"
				}
				fmt.Fprintf(m.out, " %s %2d. %-26s (%s) %s\n", mark, i+1, s.Name, s.Protocol, vpn.FormatSpeed(s.SpeedKbps))
			}
		}
		fmt.Fprintln(m.out)
		fmt.Fprintln(m.out, "    s. Setup from Link / Subscription URL")
		fmt.Fprintln(m.out, "    n. Next Server (failover)   o. Turn Off VPN")
		fmt.Fprintln(m.out, "    0. Back")
		fmt.Fprintln(m.out)

		choice, ok := m.readLine("Select [server #, s, n, o, 0]: ")
		if !ok || choice == "0" || choice == "" {
			return
		}
		switch strings.ToLower(choice) {
		case "s":
			spec, ok := m.readLine("Enter vless/vmess/trojan/ss link, file path, or subscription URL: ")
			if !ok || spec == "" {
				continue
			}
			m.runAction(func() error {
				raw, err := checker.LoadInputText(m.ctx, spec, "default", "", nil, "", m.paths)
				if err != nil {
					if rawProxy := vpn.GetActiveProxyURL(m.paths); rawProxy != "" {
						if pCfg, pErr := netutil.ParseProxyURL(rawProxy); pErr == nil {
							if retryRaw, retryErr := checker.LoadInputText(m.ctx, spec, "default", "", pCfg, "", m.paths); retryErr == nil {
								raw, err = retryRaw, nil
							}
						}
					}
				}
				if err != nil {
					return err
				}
				links := checker.ExtractLinks(raw, false, false)
				var entries []vpn.ServerEntry
				for _, l := range links {
					entries = append(entries, vpn.LinkToServerEntry(l, ""))
				}
				if len(entries) == 0 {
					return fmt.Errorf("no valid proxy links found")
				}
				exe, _ := os.Executable()
				return vpn.ActivateVPNPool(m.ctx, m.paths, entries, "", true, true, &launcher.ProxyDaemonAdapter{Paths: m.paths, ExePath: exe})
			})
			m.refreshIPSnapshot()
			continue
		case "n":
			m.runAction(func() error {
				exe, _ := os.Executable()
				return vpn.FailoverNextServer(m.ctx, m.paths, &launcher.ProxyDaemonAdapter{Paths: m.paths, ExePath: exe})
			})
			m.refreshIPSnapshot()
			continue
		case "o":
			m.runAction(func() error {
				exe, _ := os.Executable()
				return vpn.DisableBuiltinVPN(m.ctx, m.paths, &launcher.ProxyDaemonAdapter{Paths: m.paths, ExePath: exe})
			})
			m.refreshIPSnapshot()
			continue
		}

		idx, err := strconv.Atoi(choice)
		if err != nil || idx < 1 || idx > len(st.Servers) {
			fmt.Fprintf(m.out, "%sInvalid choice: %s%s\n", ansiAmber, choice, ansiReset)
			m.pause()
			continue
		}
		m.runAction(func() error {
			exe, _ := os.Executable()
			return vpn.SwitchVPNServer(m.ctx, m.paths, idx-1, &launcher.ProxyDaemonAdapter{Paths: m.paths, ExePath: exe})
		})
		m.refreshIPSnapshot()
	}
}

func (m *menuRunner) runScanFlow(source string, connect bool) {
	m.runAction(func() error {
		fmt.Fprintf(m.out, "Loading %q preset...\n", source)
		rawText, err := checker.LoadInputText(m.ctx, "", source, "", nil, "", m.paths)
		if err != nil {
			return err
		}
		prof := &checker.AntiDpiProfile{
			Fingerprint: "chrome",
			ALPN:        []string{"h2", "http/1.1"},
			Finalmask:   checker.DefaultFinalmask,
		}
		maxOK := 0
		if connect {
			maxOK = 10
		}
		results, err := checker.ScanConfigs(m.ctx, rawText, checker.ScanOptions{
			Profile:     prof,
			XrayBin:     checker.FindXrayBinary(m.paths),
			Concurrency: 12,
			Timeout:     10 * time.Second,
			MaxOK:       maxOK,
			OnProgress: func(done, total int, res checker.ConfigResult) {
				fmt.Fprintf(m.out, "[%d/%d] %-7s %4dms  %s\n", done, total, res.Status, res.LatencyMs, res.Name)
			},
		})
		if err != nil {
			return err
		}
		if !connect {
			return nil
		}
		var entries []vpn.ServerEntry
		for _, r := range results {
			if r.Status == "ok" || r.Status == "reachable" {
				entries = append(entries, vpn.ResultToServerEntry(r))
			}
		}
		if len(entries) == 0 {
			return fmt.Errorf("no healthy configs to connect")
		}
		entries = vpn.BenchmarkTopServers(m.ctx, entries, vpn.BenchmarkOptions{
			Paths: m.paths, AntiDPI: true, TopN: 5,
		})
		exe, _ := os.Executable()
		return vpn.ActivateVPNPool(m.ctx, m.paths, entries, "", true, true, &launcher.ProxyDaemonAdapter{Paths: m.paths, ExePath: exe})
	})
}

func (m *menuRunner) makeAccountManager() (*accounts.Manager, error) {
	exe, _ := os.Executable()
	ctrl := &launcher.AppControllerAdapter{Paths: m.paths, PreferredPort: m.opts.port, ExePath: exe}
	return accounts.NewManager(m.paths, nil, nil, ctrl)
}

func (m *menuRunner) newQuotaClient() *accounts.QuotaClient {
	var httpClient *http.Client
	if raw := vpn.GetActiveProxyURL(m.paths); raw != "" {
		if proxyCfg, err := netutil.ParseProxyURL(raw); err == nil && proxyCfg != nil {
			httpClient = netutil.NewHTTPClient(proxyCfg, 15*time.Second, nil)
		}
	}
	if httpClient == nil {
		httpClient = netutil.NewHTTPClient(nil, 15*time.Second, nil)
	}
	return accounts.NewQuotaClient(httpClient)
}

type quotaWindowSummary struct {
	Has5h    bool
	Pct5h    int
	HasWeek  bool
	PctWeek  int
	HasError bool
}

func extractQuotaSummary(snap *accounts.QuotaSnapshot) quotaWindowSummary {
	var out quotaWindowSummary
	if snap == nil {
		return out
	}
	if snap.Error != "" {
		out.HasError = true
	}
	for _, g := range snap.Groups {
		for _, b := range g.Buckets {
			if b.Synthetic {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(b.Window)) {
			case "5h":
				if !out.Has5h || b.RemainingPercent < out.Pct5h {
					out.Pct5h = b.RemainingPercent
					out.Has5h = true
				}
			case "weekly":
				if !out.HasWeek || b.RemainingPercent < out.PctWeek {
					out.PctWeek = b.RemainingPercent
					out.HasWeek = true
				}
			}
		}
	}
	return out
}

func formatAccountQuotaBadge(snap *accounts.QuotaSnapshot) string {
	q := extractQuotaSummary(snap)
	p5 := "?"
	if q.Has5h {
		p5 = fmt.Sprintf("%d%%", q.Pct5h)
	}
	pw := "?"
	if q.HasWeek {
		pw = fmt.Sprintf("%d%%", q.PctWeek)
	}
	if !q.Has5h && !q.HasWeek && q.HasError {
		return "[quota err]"
	}
	badge := fmt.Sprintf("[5h: %s | Weekly: %s]", p5, pw)
	if snap != nil && (snap.VerificationWarning || (q.Has5h && !q.HasWeek)) {
		badge += " ⚠ verify"
	}
	return badge
}

func accountCreditScore(snap *accounts.QuotaSnapshot) (ok bool, primary int, secondary int) {
	if snap == nil || snap.ReauthReq || snap.IdentityConflict || snap.VerificationWarning {
		return false, -1, -1
	}
	q := extractQuotaSummary(snap)
	// Accounts without a weekly quota likely require verification and must not be auto-switched to.
	if !q.HasWeek {
		return false, -1, -1
	}
	if q.Has5h {
		if q.Pct5h == 0 {
			return false, -1, -1
		}
		minPct := q.Pct5h
		if q.PctWeek < minPct {
			minPct = q.PctWeek
		}
		return true, minPct, q.Pct5h + q.PctWeek
	}
	return true, q.PctWeek / 2, q.PctWeek
}

func bestCreditAccountIndex(list []accounts.AccountSummary) int {
	bestIdx := -1
	bestPrimary := -1
	bestSecondary := -1
	for i, a := range list {
		ok, primary, secondary := accountCreditScore(a.Quota)
		if !ok {
			continue
		}
		if primary > bestPrimary || (primary == bestPrimary && secondary > bestSecondary) {
			bestIdx = i
			bestPrimary = primary
			bestSecondary = secondary
		}
	}
	return bestIdx
}

func (m *menuRunner) switchToBestAccount(mgr *accounts.Manager, refreshFirst bool) error {
	var (
		list []accounts.AccountSummary
		err  error
	)
	qc := m.newQuotaClient()
	if qc.HTTP != nil {
		defer qc.HTTP.CloseIdleConnections()
	}
	if refreshFirst {
		fmt.Fprintln(m.out, "Refreshing live quotas for all saved accounts...")
		_, list, err = mgr.RefreshAllQuotas(m.ctx, qc)
	} else {
		_, list, err = mgr.RefreshStaleQuotas(m.ctx, qc, 2*time.Minute)
	}
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return fmt.Errorf("no saved accounts")
	}
	bestIdx := bestCreditAccountIndex(list)
	if bestIdx < 0 && !refreshFirst {
		fmt.Fprintln(m.out, "Refreshing live quotas for all saved accounts...")
		if _, refreshed, refErr := mgr.RefreshAllQuotas(m.ctx, qc); refErr == nil && len(refreshed) > 0 {
			list = refreshed
			bestIdx = bestCreditAccountIndex(list)
		}
	}
	if bestIdx < 0 {
		return fmt.Errorf("no eligible account with weekly quota available (accounts without weekly limit may require verification); press 'r' to refresh quotas first")
	}
	target := list[bestIdx]
	if target.Active {
		fmt.Fprintf(m.out, "Already on the highest-credit account %q (%s) %s\n", target.Name, target.Email, formatAccountQuotaBadge(target.Quota))
		return nil
	}
	res, err := mgr.SwitchAccount(m.ctx, target.Name, true, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(m.out, "Switched to highest-credit account %q (%s) %s\n", res.SwitchedTo, res.Email, formatAccountQuotaBadge(target.Quota))
	if res.Warning != "" {
		fmt.Fprintf(m.out, "%sWarning: %s%s\n", ansiAmber, res.Warning, ansiReset)
	}
	return nil
}

func (m *menuRunner) switchAccountMenu() {
	for {
		if m.ctx.Err() != nil {
			return
		}
		mgr, err := m.makeAccountManager()
		if err != nil {
			fmt.Fprintf(m.out, "%sError: %v%s\n", ansiRed, err, ansiReset)
			m.pause()
			return
		}
		_, list, err := mgr.ListAccounts()
		if err != nil {
			fmt.Fprintf(m.out, "%sError: %v%s\n", ansiRed, err, ansiReset)
			m.pause()
			return
		}
		m.printHeader("Accounts & Switch")
		if len(list) == 0 {
			fmt.Fprintln(m.out, "  (No saved accounts)")
		} else {
			bestIdx := bestCreditAccountIndex(list)
			for i, a := range list {
				mark := " "
				if a.Active {
					mark = "*"
				}
				bestTag := ""
				if i == bestIdx {
					bestTag = fmt.Sprintf(" %s★ BEST%s", ansiGreen, ansiReset)
				}
				fmt.Fprintf(m.out, " %s %2d. %-18s %-24s %s%s\n", mark, i+1, a.Name, a.Email, formatAccountQuotaBadge(a.Quota), bestTag)
			}
			fmt.Fprintln(m.out)
			if bestIdx >= 0 {
				b := list[bestIdx]
				fmt.Fprintf(m.out, "    b. Quick Switch to Highest Credit (%s %s)\n", b.Name, formatAccountQuotaBadge(b.Quota))
			} else {
				fmt.Fprintln(m.out, "    b. Quick Switch to Highest Credit (fetches live quotas)")
			}
		}
		fmt.Fprintln(m.out, "    r. Refresh Live Quotas      s. Save Current Account")
		fmt.Fprintln(m.out, "    0. Back")
		fmt.Fprintln(m.out)

		choice, ok := m.readLine(fmt.Sprintf("Select [0-%d, b, r, s]: ", len(list)))
		if !ok || choice == "0" || choice == "" {
			return
		}
		switch strings.ToLower(choice) {
		case "b":
			m.runAction(func() error {
				return m.switchToBestAccount(mgr, false)
			})
			return
		case "r":
			m.runAction(func() error {
				qc := m.newQuotaClient()
				_, _, err := mgr.RefreshAllQuotas(m.ctx, qc)
				if qc.HTTP != nil {
					qc.HTTP.CloseIdleConnections()
				}
				return err
			})
			continue
		case "s":
			name, ok := m.readLine("Profile name (leave empty for auto): ")
			if !ok {
				continue
			}
			m.runAction(func() error {
				prof, err := mgr.SaveCurrentAccount(m.ctx, name)
				if err != nil {
					return err
				}
				fmt.Fprintf(m.out, "Saved profile %q (%s)\n", prof.Name, prof.Email)
				return nil
			})
			continue
		}
		idx, err := strconv.Atoi(choice)
		if err != nil || idx < 1 || idx > len(list) {
			fmt.Fprintf(m.out, "%sInvalid account number%s\n", ansiAmber, ansiReset)
			m.pause()
			continue
		}
		m.runAction(func() error {
			res, err := mgr.SwitchAccount(m.ctx, list[idx-1].Name, true, true)
			if err != nil {
				return err
			}
			fmt.Fprintf(m.out, "Switched to %q (%s)\n", res.SwitchedTo, res.Email)
			if res.Warning != "" {
				fmt.Fprintf(m.out, "%sWarning: %s%s\n", ansiAmber, res.Warning, ansiReset)
			}
			return nil
		})
		return
	}
}

func (m *menuRunner) execPrompt() {
	cmdline, ok := m.readLine("Command to run (default: agy): ")
	if !ok {
		return
	}
	if cmdline == "" {
		cmdline = "agy"
	}
	parts, parseErr := splitShellArgs(cmdline)
	if parseErr != nil || len(parts) == 0 {
		m.runAction(func() error {
			if parseErr != nil {
				return parseErr
			}
			return fmt.Errorf("empty command")
		})
		return
	}
	m.runAction(func() error {
		exe, _ := os.Executable()
		port, err := launcher.StartProxyDaemon(m.ctx, m.paths, m.opts.port, exe)
		if err != nil {
			return err
		}
		envMap := launcher.ProxyEnvForPort(port, false, m.paths.CABundle())
		child := exec.CommandContext(m.ctx, parts[0], parts[1:]...)
		child.Stdin = os.Stdin
		child.Stdout = m.out
		child.Stderr = m.out
		child.Env = mergeChildEnv(os.Environ(), envMap)
		return child.Run()
	})
}

func splitShellArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune
	escaped := false
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if quote == '\'' {
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		if quote == '"' {
			switch r {
			case '\\':
				escaped = true
			case '"':
				quote = 0
			default:
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		switch r {
		case '\\':
			escaped = true
			inToken = true
		case '\'', '"':
			quote = r
			inToken = true
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("unterminated quote or escape in command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func (m *menuRunner) runAction(fn func() error) {
	fmt.Fprintln(m.out)
	if err := fn(); err != nil {
		fmt.Fprintf(m.out, "%sError: %v%s\n", ansiRed, err, ansiReset)
	} else {
		fmt.Fprintf(m.out, "%sDone.%s\n", ansiGreen, ansiReset)
	}
	m.pause()
}
