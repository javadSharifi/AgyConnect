package cli

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/api"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[38;5;244m"
	ansiBorder  = "\x1b[38;5;239m"
	ansiCyan    = "\x1b[38;5;39m"
	ansiViolet  = "\x1b[38;5;141m"
	ansiGreen   = "\x1b[38;5;42m"
	ansiAmber   = "\x1b[38;5;214m"
	ansiRed     = "\x1b[38;5;203m"
	ansiWhite   = "\x1b[1;97m"
	ansiAltOn   = "\x1b[?1049h\x1b[?25l"
	ansiAltOff  = "\x1b[?25h\x1b[?1049l"
	ansiHomeClr = "\x1b[H\x1b[2J"

	dashInnerWidth = 70
)

type dashboardState struct {
	Version      string
	WebURL       string
	WebPort      string
	ProxyPort    int
	ProxyHealthy bool
	SysProxyOn   bool
	VPNStatus    string
	VPNServer    string
	VPNProtocol  string
	AccountEmail string
	AccountName  string
	AccountQuota string
	SignedIn     bool
	Uptime       time.Duration
	Notice       string
	NoticeKind   string // "ok", "warn", "err", ""
}

func runTerminalDashboard(
	ctx context.Context,
	paths *config.Paths,
	preferredPort int,
	uiURL string,
	shutdownCh <-chan struct{},
) {
	startedAt := time.Now()
	restoreTTY, rawOK := enableRawTTY()
	if !rawOK {
		printPlainBanner(uiURL, preferredPort, paths)
		select {
		case <-ctx.Done():
		case <-shutdownCh:
		}
		return
	}
	defer restoreTTY()

	fmt.Print(ansiAltOn)
	defer fmt.Print(ansiAltOff)

	notice := "Browser opened · Press [O] anytime if you closed the tab"
	noticeKind := "ok"
	if err := api.OpenBrowser(uiURL); err != nil {
		notice = fmt.Sprintf("Could not auto-open browser: %v", err)
		noticeKind = "warn"
	}

	keyCh := make(chan byte, 16)
	go readKeyLoop(keyCh)

	render := func() {
		st := collectDashboardState(paths, preferredPort, uiURL, startedAt)
		st.Notice = notice
		st.NoticeKind = noticeKind
		fmt.Print(ansiHomeClr)
		fmt.Print(renderDashboard(st))
	}

	render()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-shutdownCh:
			return
		case <-ticker.C:
			render()
		case b := <-keyCh:
			switch b {
			case 'o', 'O', '\r', '\n':
				if err := api.OpenBrowser(uiURL); err != nil {
					notice = fmt.Sprintf("Failed to open browser: %v", err)
					noticeKind = "err"
				} else {
					notice = "Opened Web UI in your default browser"
					noticeKind = "ok"
				}
				render()
			case 'c', 'C':
				if err := copyToClipboard(uiURL); err != nil {
					notice = fmt.Sprintf("Clipboard unavailable (%v)", err)
					noticeKind = "warn"
				} else {
					notice = "Copied Web UI URL to clipboard"
					noticeKind = "ok"
				}
				render()
			case 'p', 'P':
				port := launcher.FindHealthyPort(preferredPort, paths, true)
				if port <= 0 {
					notice = "Proxy is not running right now"
					noticeKind = "warn"
				} else {
					addr := fmt.Sprintf("http://127.0.0.1:%d", port)
					if err := copyToClipboard(addr); err != nil {
						notice = fmt.Sprintf("Clipboard unavailable (%v)", err)
						noticeKind = "warn"
					} else {
						notice = fmt.Sprintf("Copied %s to clipboard", addr)
						noticeKind = "ok"
					}
				}
				render()
			case 'r', 'R':
				notice = "Status refreshed"
				noticeKind = "ok"
				render()
			case 'q', 'Q', 0x03:
				return
			}
		}
	}
}

func readKeyLoop(ch chan<- byte) {
	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if n > 0 {
			ch <- buf[0]
		}
		if err != nil {
			return
		}
	}
}

func collectDashboardState(paths *config.Paths, preferredPort int, uiURL string, startedAt time.Time) dashboardState {
	port := launcher.FindHealthyPort(preferredPort, paths, true)
	sysSt := sysproxy.Status(paths, port)
	vpnRT, _ := vpn.LoadVPNRuntime(paths)

	st := dashboardState{
		Version:      config.Version,
		WebURL:       uiURL,
		WebPort:      extractPort(uiURL),
		ProxyPort:    port,
		ProxyHealthy: port > 0,
		SysProxyOn:   sysSt.Enabled && sysSt.Active,
		VPNStatus:    vpnRT.Status,
		VPNServer:    vpnRT.ServerName,
		Uptime:       time.Since(startedAt),
	}

	if mgr, err := accounts.NewManager(paths, nil, nil, nil); err == nil {
		qCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		active, _, qErr := mgr.RefreshStaleQuotas(qCtx, newQuotaClientForPaths(paths), 60*time.Second)
		cancel()
		if qErr != nil {
			active, _, qErr = mgr.ListAccounts()
		}
		if qErr == nil && active.SignedIn {
			st.SignedIn = true
			st.AccountEmail = active.Email
			st.AccountName = active.ProfileName
			st.AccountQuota = formatCompactQuota(active.Quota)
		}
	}
	return st
}

func renderDashboard(st dashboardState) string {
	var b strings.Builder
	w := dashInnerWidth

	topBorder := ansiBorder + "  ╭" + strings.Repeat("─", w) + "╮" + ansiReset
	divBorder := ansiBorder + "  ├" + strings.Repeat("─", w) + "┤" + ansiReset
	botBorder := ansiBorder + "  ╰" + strings.Repeat("─", w) + "╯" + ansiReset

	line := func(plainLen int, content string) {
		pad := w - plainLen
		if pad < 0 {
			pad = 0
		}
		b.WriteString(ansiBorder + "  │" + ansiReset)
		b.WriteString(content)
		b.WriteString(strings.Repeat(" ", pad))
		b.WriteString(ansiBorder + "│" + ansiReset + "\n")
	}

	b.WriteString("\n")
	b.WriteString(topBorder + "\n")

	// Header bar
	ver := st.Version
	if ver == "" {
		ver = "dev"
	}
	uptimeStr := formatDuration(st.Uptime)
	leftPlain := fmt.Sprintf("  ⚡ AgyConnect  %s", ver)
	rightPlain := fmt.Sprintf("● ONLINE  ⏱ %s  ", uptimeStr)
	gap := w - utf8.RuneCountInString(leftPlain) - utf8.RuneCountInString(rightPlain)
	if gap < 1 {
		gap = 1
	}
	header := fmt.Sprintf("  %s⚡ AgyConnect%s  %s%s%s%s%s● ONLINE%s  %s⏱ %s%s  ",
		ansiWhite, ansiReset,
		ansiViolet, ver, ansiReset,
		strings.Repeat(" ", gap),
		ansiGreen, ansiReset,
		ansiDim, uptimeStr, ansiReset,
	)
	line(utf8.RuneCountInString(leftPlain)+gap+utf8.RuneCountInString(rightPlain), header)

	// Endpoints section
	b.WriteString(divBorder + "\n")
	sec1 := "  ENDPOINTS"
	line(utf8.RuneCountInString(sec1), "  "+ansiCyan+ansiBold+"ENDPOINTS"+ansiReset)

	webPortBadge := "     "
	if st.WebPort != "" {
		webPortBadge = ":" + st.WebPort
	}
	maxURL := w - 21
	dispURL := truncatePlain(st.WebURL, maxURL)
	webPlain := fmt.Sprintf("    Web UI   %-6s  %s", webPortBadge, dispURL)
	webStyled := fmt.Sprintf("    %sWeb UI%s   %s%-6s%s  %s%s%s",
		ansiDim, ansiReset,
		ansiCyan+ansiBold, webPortBadge, ansiReset,
		ansiWhite, dispURL, ansiReset,
	)
	line(utf8.RuneCountInString(webPlain), webStyled)

	var proxyPlain, proxyStyled string
	if st.ProxyHealthy {
		pBadge := fmt.Sprintf(":%d", st.ProxyPort)
		addr := fmt.Sprintf("127.0.0.1:%d", st.ProxyPort)
		proxyPlain = fmt.Sprintf("    Proxy    %-6s  %s  ● Healthy", pBadge, addr)
		proxyStyled = fmt.Sprintf("    %sProxy%s    %s%-6s%s  %s%s%s  %s● Healthy%s",
			ansiDim, ansiReset,
			ansiGreen+ansiBold, pBadge, ansiReset,
			ansiWhite, addr, ansiReset,
			ansiGreen, ansiReset,
		)
	} else {
		proxyPlain = "    Proxy    --      ○ Stopped"
		proxyStyled = fmt.Sprintf("    %sProxy%s    %s--%s      %s○ Stopped%s",
			ansiDim, ansiReset,
			ansiDim, ansiReset,
			ansiRed, ansiReset,
		)
	}
	line(utf8.RuneCountInString(proxyPlain), proxyStyled)

	var sysPlain, sysStyled string
	if st.SysProxyOn {
		sysPlain = "    SysProxy         ● Enabled"
		sysStyled = fmt.Sprintf("    %sSysProxy%s         %s● Enabled%s", ansiDim, ansiReset, ansiGreen, ansiReset)
	} else {
		sysPlain = "    SysProxy         ○ Disabled"
		sysStyled = fmt.Sprintf("    %sSysProxy%s         %s○ Disabled%s", ansiDim, ansiReset, ansiDim, ansiReset)
	}
	line(utf8.RuneCountInString(sysPlain), sysStyled)

	// Tunnel & Account section
	b.WriteString(divBorder + "\n")
	sec2 := "  TUNNEL & ACCOUNT"
	line(utf8.RuneCountInString(sec2), "  "+ansiCyan+ansiBold+"TUNNEL & ACCOUNT"+ansiReset)

	vpnLabel, vpnColor := formatVPNLine(st)
	vpnLabel = truncatePlain(vpnLabel, w-21)
	vpnPlain := fmt.Sprintf("    VPN              %s", vpnLabel)
	vpnStyled := fmt.Sprintf("    %sVPN%s              %s%s%s", ansiDim, ansiReset, vpnColor, vpnLabel, ansiReset)
	line(utf8.RuneCountInString(vpnPlain), vpnStyled)

	acctLabel, acctColor := formatAccountLine(st)
	acctLabel = truncatePlain(acctLabel, w-21)
	acctPlain := fmt.Sprintf("    Account          %s", acctLabel)
	acctStyled := fmt.Sprintf("    %sAccount%s          %s%s%s", ansiDim, ansiReset, acctColor, acctLabel, ansiReset)
	line(utf8.RuneCountInString(acctPlain), acctStyled)

	// Quick actions
	b.WriteString(divBorder + "\n")
	sec3 := "  QUICK ACTIONS"
	line(utf8.RuneCountInString(sec3), "  "+ansiCyan+ansiBold+"QUICK ACTIONS"+ansiReset)

	act1Plain := "    [O / Enter] Open Browser       [C] Copy Web URL"
	act1Styled := fmt.Sprintf("    %s[O / Enter]%s Open Browser       %s[C]%s Copy Web URL",
		ansiCyan+ansiBold, ansiReset,
		ansiCyan+ansiBold, ansiReset,
	)
	line(utf8.RuneCountInString(act1Plain), act1Styled)

	act2Plain := "    [P] Copy Proxy Addr            [R] Refresh          [Q] Quit"
	act2Styled := fmt.Sprintf("    %s[P]%s Copy Proxy Addr            %s[R]%s Refresh          %s[Q]%s Quit",
		ansiCyan+ansiBold, ansiReset,
		ansiCyan+ansiBold, ansiReset,
		ansiRed+ansiBold, ansiReset,
	)
	line(utf8.RuneCountInString(act2Plain), act2Styled)

	// Notice / footer bar
	b.WriteString(divBorder + "\n")
	noticeText := truncatePlain(st.Notice, w-6)
	noticeIcon, noticeColor := "ℹ", ansiDim
	switch st.NoticeKind {
	case "ok":
		noticeIcon, noticeColor = "✓", ansiGreen
	case "warn":
		noticeIcon, noticeColor = "!", ansiAmber
	case "err":
		noticeIcon, noticeColor = "✕", ansiRed
	}
	noticePlain := fmt.Sprintf("  %s %s", noticeIcon, noticeText)
	noticeStyled := fmt.Sprintf("  %s%s %s%s", noticeColor, noticeIcon, noticeText, ansiReset)
	line(utf8.RuneCountInString(noticePlain), noticeStyled)

	b.WriteString(botBorder + "\n")
	return b.String()
}

func formatVPNLine(st dashboardState) (string, string) {
	status := strings.ToLower(strings.TrimSpace(st.VPNStatus))
	switch status {
	case "connected":
		detail := st.VPNServer
		if detail == "" {
			detail = "Active"
		}
		if st.VPNProtocol != "" {
			detail += " · " + st.VPNProtocol
		}
		return "● Connected (" + detail + ")", ansiGreen
	case "connecting":
		return "◐ Connecting", ansiAmber
	case "reconnecting":
		return "◐ Reconnecting", ansiAmber
	default:
		return "○ Disconnected", ansiDim
	}
}

func formatAccountLine(st dashboardState) (string, string) {
	if !st.SignedIn {
		return "○ Not signed in", ansiDim
	}
	label := st.AccountEmail
	if label == "" {
		label = st.AccountName
	}
	if label == "" {
		label = "Signed in"
	} else if st.AccountName != "" && st.AccountName != st.AccountEmail {
		label += " (" + st.AccountName + ")"
	}
	if st.AccountQuota != "" {
		label += " [" + st.AccountQuota + "]"
	}
	return "● " + label, ansiWhite
}

func extractPort(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Port()
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int(d.Seconds())
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func truncatePlain(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

func printPlainBanner(uiURL string, preferredPort int, paths *config.Paths) {
	port := launcher.FindHealthyPort(preferredPort, paths, true)
	fmt.Printf("AgyConnect %s\n", config.Version)
	fmt.Printf("  Web UI : %s\n", uiURL)
	if port > 0 {
		fmt.Printf("  Proxy  : 127.0.0.1:%d\n", port)
	}
	_ = api.OpenBrowser(uiURL)
}

func copyToClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "windows":
		cmd = exec.Command("cmd", "/c", "clip")
	case "linux":
		for _, tool := range [][]string{
			{"wl-copy"},
			{"xclip", "-selection", "clipboard"},
			{"xsel", "--clipboard", "--input"},
		} {
			if path, err := exec.LookPath(tool[0]); err == nil {
				cmd = exec.Command(path, tool[1:]...)
				break
			}
		}
		if cmd == nil {
			return fmt.Errorf("no clipboard tool found")
		}
	default:
		return fmt.Errorf("unsupported OS")
	}

	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, writeErr := io.WriteString(in, text)
	_ = in.Close()
	waitErr := cmd.Wait()
	if writeErr != nil {
		return writeErr
	}
	return waitErr
}
