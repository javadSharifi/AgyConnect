package launcher

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

var (
	diagLogMu   sync.Mutex
	lastDiagLog = make(map[string]string)
)

func logDiagnosticTransitions(checks []DiagnosticCheck) {
	diagLogMu.Lock()
	defer diagLogMu.Unlock()
	for _, c := range checks {
		if !c.OK {
			state := c.Code + ":" + c.Summary
			if lastDiagLog[c.Name] == state {
				continue
			}
			lastDiagLog[c.Name] = state
			comp := "antigravity"
			if c.Name == "tun_conflict" {
				comp = "route"
			}
			config.DefaultLogger().Log("WARN", comp, "diagnostic check failed name=%s code=%s summary=%q", c.Name, c.Code, c.Summary)
		} else {
			delete(lastDiagLog, c.Name)
		}
	}
}

// RunDiagnostics runs environment and daemon health checks.
func RunDiagnostics(paths *config.Paths, preferredPort int) []DiagnosticCheck {
	return RunDiagnosticsWithPort(paths, preferredPort, -1)
}

// RunDiagnosticsWithPort runs environment and daemon health checks, reusing knownPort if >= 0.
func RunDiagnosticsWithPort(paths *config.Paths, preferredPort, knownPort int) []DiagnosticCheck {
	var checks []DiagnosticCheck

	port := knownPort
	if port < 0 {
		port = FindHealthyPort(preferredPort, paths, true)
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "proxy",
		OK:      port > 0,
		Summary: fmt.Sprintf("port=%d", port),
		Code:    "PROXY_DOWN",
		Hint:    "Run 'agyconnect up' to start the proxy daemon.",
	})

	checks = append(checks, CertificateDiagnostic(paths, port))

	appPath := FindAntigravityApp()
	checks = append(checks, DiagnosticCheck{
		Name:    "antigravity_app",
		OK:      appPath != "",
		Summary: appPath,
		Code:    "APP_NOT_FOUND",
	})

	conflicts := DetectConflictingUnlockers(preferredPort, paths)
	checks = append(checks, DiagnosticCheck{
		Name:    "unlockers",
		OK:      len(conflicts) == 0,
		Summary: strings.Join(conflicts, ", "),
		Code:    "CONFLICTING_UNLOCKER",
	})

	foreignSettings := DetectForeignAntigravitySettingsProxy(preferredPort, port)
	settingsOK := foreignSettings == nil
	settingsSummary := "none"
	if foreignSettings != nil {
		settingsSummary = fmt.Sprintf("http.proxy=%s in %s", foreignSettings.Value, foreignSettings.Path)
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "antigravity_settings_proxy",
		OK:      settingsOK,
		Summary: settingsSummary,
		Code:    "FOREIGN_SETTINGS_PROXY",
		Hint:    "Remove or clear http.proxy in Antigravity settings.json so it does not override AgyConnect's proxy.",
	})

	tunIP := netutil.DetectTUNConflict()
	vpnState, _ := vpn.LoadVPNState(paths)
	vpnRT, _ := vpn.LoadVPNRuntime(paths)
	builtInVPN := vpnState.Enabled || vpnRT.Running
	tunOK := tunIP == "" || !builtInVPN
	tunSummary := ""
	if tunIP != "" {
		if builtInVPN {
			tunSummary = fmt.Sprintf("%s (conflicts with built-in VPN)", tunIP)
		} else {
			tunSummary = fmt.Sprintf("External VPN active (%s)", tunIP)
		}
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "tun_conflict",
		OK:      tunOK,
		Summary: tunSummary,
		Code:    "TUN_CONFLICT",
		Hint:    "Disable external TUN/VPN (e.g. NordVPN) while using AgyConnect's built-in VPN, or check your VPN's bypass/routing rules (in TUN mode the adapter may still appear even when AgyConnect is excluded).",
	})

	svc := ServiceStatus(paths)
	checks = append(checks, DiagnosticCheck{
		Name:    "service",
		OK:      true,
		Summary: fmt.Sprintf("%s installed=%v enabled=%v", svc.Kind, svc.Installed, svc.Enabled),
	})

	shimSt := ShimStatus(paths)
	shimOK := true
	shimCode := ""
	shimSummary := "ok"
	shimHint := ""
	switch {
	case !shimSt.Installed:
		shimSummary = "not installed"
	case shimSt.ShadowedBy != "":
		shimOK = false
		shimCode = "SHIM_SHADOWED_IN_PATH"
		shimSummary = fmt.Sprintf("shadowed by %s", shimSt.ShadowedBy)
		shimHint = "Move AgyConnect's shims directory ahead of other 'agy' binaries in your PATH, or run 'agyconnect shim install'."
	case !shimSt.InPath:
		if isShimConfiguredInShellRC(paths) {
			shimSummary = "configured in shell profile (open a new terminal)"
		} else {
			shimOK = false
			shimCode = "SHIM_NOT_IN_PATH"
			shimSummary = "shims directory is not in PATH"
			shimHint = "Move AgyConnect's shims directory ahead of other 'agy' binaries in your PATH, or run 'agyconnect shim install'."
		}
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "agy_shim_path",
		OK:      shimOK,
		Summary: shimSummary,
		Code:    shimCode,
		Hint:    shimHint,
	})

	logDiagnosticTransitions(checks)
	return checks
}

func bundleContainsCert(bundlePEM []byte, target *x509.Certificate) bool {
	rest := bundlePEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return false
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil && cert.Equal(target) {
			return true
		}
	}
}

// CertificateDiagnostic checks the installed root and the signing daemon.
// A healthy listener alone cannot establish that the client can use TLS.
func CertificateDiagnostic(paths *config.Paths, port int) DiagnosticCheck {
	d := DiagnosticCheck{Name: "ca", Code: "CA_MISSING", Summary: "Local certificate missing or unreadable. Restart the AgyConnect proxy."}
	if paths == nil {
		return d
	}
	raw, err := os.ReadFile(filepath.Join(paths.CADir(), "ca.pem"))
	if err != nil {
		return d
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return d
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !root.IsCA {
		return d
	}
	bundleRaw, err := os.ReadFile(paths.CABundle())
	if err != nil || len(bundleRaw) == 0 || !bundleContainsCert(bundleRaw, root) {
		return d
	}
	if _, err := os.Stat(paths.CAKey()); err != nil {
		return d
	}
	code := "OK"
	now := time.Now()
	switch {
	case now.Before(root.NotBefore):
		code = "CA_NOT_YET_VALID"
	case !now.Before(root.NotAfter):
		code = "CA_EXPIRED"
	case port > 0:
		hdr := proxyHealthHeaders(port, 250*time.Millisecond)
		if hdr == nil || hdr.Get("X-Agy-Proxy-Dir") != config.ProxyDirTag(paths.BaseDir) {
			code = "CA_UNVERIFIED"
		} else {
			code = hdr.Get("X-Agy-Certificate")
		}
	}
	d.Code = code
	switch code {
	case "CA_EXPIRED":
		d.Summary = "Local CA expired. Retry to renew it. If needed, restart the proxy and reopen Antigravity."
	case "CA_NOT_YET_VALID":
		d.Summary = "Local certificate not valid yet. Check the system clock and retry."
	case "LEAF_FAILED":
		d.Summary = "Local certificate renewal failed. Check the clock and restart the proxy."
	case "CA_RENEWED":
		d.OK = true
		d.Summary = "Local CA renewed. Reopen Antigravity to load the new certificate."
	case "LEAF_RENEWED":
		d.OK = true
		d.Summary = "Local TLS certificate renewed automatically. Retry any failed request."
	case "CA_MISSING":
		return d
	case "CA_UNVERIFIED":
		d.Summary = "Could not verify local certificate status with the running proxy."
	case "":
		d.OK = true
		d.Code = "CA_LEGACY"
		d.Summary = "Older proxy cannot report certificate validity. Restart the proxy to enable automatic renewal."
	case "OK":
		d.OK = true
		d.Code = ""
		d.Summary = "Local certificate ready"
	default:
		d.Code = "CA_UNKNOWN"
		d.Summary = fmt.Sprintf("Unrecognized certificate status from proxy (%q). Restart the proxy.", code)
	}
	return d
}
