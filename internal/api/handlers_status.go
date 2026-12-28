package api

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

func (s *Server) invalidateAccountsCache() {
	s.acctCacheMu.Lock()
	s.acctCachedAt = time.Time{}
	s.acctCacheMu.Unlock()
}

func (s *Server) getCachedAccountsSummary() (accounts.ActiveStatus, int) {
	s.acctCacheMu.Lock()
	if !s.acctCachedAt.IsZero() && time.Since(s.acctCachedAt) < 20*time.Second {
		active, count := s.acctActive, s.acctCount
		s.acctCacheMu.Unlock()
		return active, count
	}
	s.acctCacheMu.Unlock()

	active, acctList, _ := s.accounts.ListAccounts()
	count := len(acctList)

	s.acctCacheMu.Lock()
	s.acctActive = active
	s.acctCount = count
	s.acctCachedAt = time.Now()
	s.acctCacheMu.Unlock()
	return active, count
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	caReady := false
	if s.opts.Paths != nil {
		_, err := os.Stat(filepath.Join(s.opts.Paths.CADir(), "ca.pem"))
		caReady = err == nil
	}
	vpnState, _ := vpn.LoadVPNState(s.opts.Paths)
	vpnRT, _ := vpn.LoadVPNRuntime(s.opts.Paths)
	activeAcct, savedCount := s.getCachedAccountsSummary()
	xrayPath := checker.FindXrayBinary(s.opts.Paths)
	xrayAsset := checker.XrayReleaseAsset(runtime.GOOS, runtime.GOARCH)
	xrayBinDir := ""
	if s.opts.Paths != nil {
		xrayBinDir = s.opts.Paths.XrayBinDir()
	}
	xrayExeBinDir := ""
	exePath := s.opts.ExePath
	if exePath == "" {
		if exe, err := os.Executable(); err == nil {
			exePath = exe
		}
	}
	if exePath != "" {
		xrayExeBinDir = filepath.Join(filepath.Dir(exePath), "bin")
	}
	diags := launcher.RunDiagnosticsWithPort(s.opts.Paths, s.opts.PreferredPort, port)
	diags = append(diags, launcher.DiagnosticCheck{
		Name:    "xray",
		OK:      xrayPath != "",
		Summary: xrayPath,
		Code:    "XRAY_MISSING",
	})

	appPIDs := launcher.ListAntigravityPIDs()
	unattachedPIDs := launcher.FindUnattachedAntigravity(s.opts.Paths)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                config.Version,
		"server_boot_id":         s.bootID,
		"proxy_healthy":          port > 0,
		"proxy_port":             port,
		"ca_ready":               caReady,
		"xray_installed":         xrayPath != "",
		"xray_path":              xrayPath,
		"xray_bin_dir":           xrayBinDir,
		"xray_exe_bin_dir":       xrayExeBinDir,
		"xray_asset":             xrayAsset,
		"xray_pinned_version":    checker.DefaultXrayVersion,
		"xray_installed_version": checker.InstalledXrayVersion(s.opts.Paths),
		"xray_download_url":      checker.DefaultXrayDownloadURL(xrayAsset),
		"xray_install":           s.getXrayInstallState(),
		"service":                launcher.ServiceStatus(s.opts.Paths),
		"app_pids":               appPIDs,
		"unattached_pids":        unattachedPIDs,
		"app_attached":           len(appPIDs) > 0 && len(unattachedPIDs) == 0,
		"vpn_state":              vpnState,
		"vpn_runtime":            vpnRT,
		"active_account":         activeAcct,
		"saved_accounts":         savedCount,
		"system_proxy":           sysproxy.Status(s.opts.Paths, port),
		"cli_shim":               launcher.ShimStatus(s.opts.Paths),
		"cli_exec_cmd":           cliExecFallbackCmd(exePath),
		"cli_exec_cmd_ps":        cliExecPowerShellCmdForOS(exePath, runtime.GOOS, exec.LookPath),
		"diagnostics":            diags,
		"star_prompt": map[string]any{
			"show":         updater.ShouldShowStarPrompt(s.opts.Paths, time.Now()),
			"github_url":   updater.GitHubRepoURL(),
			"telegram_url": updater.TelegramGroupURL,
		},
	})
}

func (s *Server) handleProxyEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Launch bool `json:"launch"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)

	port, err := launcher.StartProxyDaemon(r.Context(), s.opts.Paths, s.opts.PreferredPort, s.opts.ExePath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{"ok": true, "port": port}
	if req.Launch {
		if s.accounts != nil {
			if active, err := s.accounts.GetActiveStatus(); err != nil || !active.SignedIn {
				config.DefaultLogger().Log("WARN", "antigravity", "launching Antigravity while no active signed-in account is present (signed_in=%v)", active.SignedIn)
			}
		}
		appPath := launcher.FindAntigravityApp()
		if appPath == "" {
			resp["launched"] = false
			resp["launch_error"] = "Antigravity executable not found"
		} else {
			var certFile string
			if s.opts.Paths != nil {
				certFile = s.opts.Paths.CABundle()
			}
			if launchErr := launcher.LaunchAntigravity(appPath, launcher.ProxyEnvForPort(port, false, certFile), s.opts.Paths); launchErr != nil {
				resp["launched"] = false
				resp["launch_error"] = launchErr.Error()
			} else {
				resp["launched"] = true
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleProxyDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_ = sysproxy.DisableIfActive(s.opts.Paths)
	_ = launcher.SetProxyPaused(s.opts.Paths, true)
	if err := launcher.StopProxyDaemon(s.opts.Paths, s.opts.PreferredPort); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSystemProxyEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	if port <= 0 {
		var err error
		port, err = launcher.StartProxyDaemon(r.Context(), s.opts.Paths, s.opts.PreferredPort, s.opts.ExePath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := sysproxy.Enable(s.opts.Paths, "127.0.0.1", port); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"port":         port,
		"system_proxy": sysproxy.Status(s.opts.Paths, port),
	})
}

func (s *Server) handleSystemProxyDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := sysproxy.Disable(s.opts.Paths); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"system_proxy": sysproxy.Status(s.opts.Paths, port),
	})
}

func (s *Server) handleServiceEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	exe := s.opts.ExePath
	if exe == "" {
		exe, _ = os.Executable()
	}
	if err := launcher.EnableService(s.opts.Paths, exe); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": launcher.ServiceStatus(s.opts.Paths),
	})
}

func (s *Server) handleServiceDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := launcher.DisableService(s.opts.Paths); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": launcher.ServiceStatus(s.opts.Paths),
	})
}

func (s *Server) handleAppLaunch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	if s.opts.Paths != nil {
		unlock, lErr := accounts.AcquireSwitchLock(r.Context(), s.opts.Paths.AccountsDir())
		if lErr != nil {
			writeJSONError(w, http.StatusConflict, lErr.Error())
			return
		}
		defer unlock()
	}
	ctrl := &launcher.AppControllerAdapter{
		Paths:         s.opts.Paths,
		PreferredPort: s.opts.PreferredPort,
		ExePath:       s.opts.ExePath,
	}
	if err := ctrl.Relaunch(true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleIPCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	res := checker.CheckConnection(r.Context(), proxyCfg, checker.ScanOptions{Timeout: 10 * time.Second})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleResolveUnlockers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := launcher.ResolveConflictingUnlockers(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"diagnostics": launcher.RunDiagnosticsWithPort(s.opts.Paths, s.opts.PreferredPort, port),
	})
}

var logTokenRedactor = regexp.MustCompile(
	`(?i)(bearer\s+\S+|ya29\.[A-Za-z0-9._-]+|1//[A-Za-z0-9._-]+|GOCSPX-[A-Za-z0-9_-]+|go-keyring-base64:[A-Za-z0-9+/=]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"(?:access_?token|refresh_?token|id_?token|client_?secret|x-agy-token)"\s*:\s*"(?:\\.|[^"\\])*"|(?:x-agy-token|client_secret)\s*[:=]\s*[^\s"',;]+|[?&#]token=[^&\s"']+)`,
)

func redactLogLines(lines []string) []string {
	if len(lines) == 0 {
		return lines
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = logTokenRedactor.ReplaceAllStringFunc(line, func(m string) string {
			lower := strings.ToLower(m)
			switch {
			case strings.HasPrefix(lower, "bearer"):
				return "Bearer [REDACTED]"
			case strings.HasPrefix(lower, "?token=") || strings.HasPrefix(lower, "&token=") || strings.HasPrefix(lower, "#token="):
				return m[:7] + "[REDACTED]"
			case strings.HasPrefix(m, "\""):
				if idx := strings.Index(m, ":"); idx >= 0 {
					return m[:idx+1] + ` "[REDACTED]"`
				}
				return `"[REDACTED]"`
			case strings.HasPrefix(lower, "x-agy-token") || strings.HasPrefix(lower, "client_secret"):
				if idx := strings.IndexAny(m, ":="); idx >= 0 {
					if m[idx] == ':' {
						return m[:idx+1] + " [REDACTED]"
					}
					return m[:idx+1] + "[REDACTED]"
				}
				return "[REDACTED]"
			default:
				return "[REDACTED]"
			}
		})
	}
	return out
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	logger := config.DefaultLogger()
	if r.Method == http.MethodDelete {
		if err := logger.Clear(); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	category := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if category == "" {
		category = "all"
	}
	if category == "antigravity_ls" {
		lsPath := launcher.FindAntigravityLSLogPath()
		lsLines, _ := launcher.TailAntigravityLSLog(lsPath, 250)
		writeJSON(w, http.StatusOK, map[string]any{
			"path":     lsPath,
			"category": category,
			"lines":    redactLogLines(lsLines),
		})
		return
	}
	lines := redactLogLines(logger.Tail(300))
	if category != "all" {
		lines = filterLogLines(lines, category)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":     logger.Path(),
		"category": category,
		"lines":    lines,
	})
}

func filterLogLines(lines []string, category string) []string {
	var out []string
	for _, line := range lines {
		switch category {
		case "route":
			if strings.Contains(line, "[route]") || strings.Contains(line, "[vpn]") || strings.Contains(line, "[proxy]") {
				out = append(out, line)
			}
		case "antigravity":
			if strings.Contains(line, "[antigravity]") || strings.Contains(line, "[launcher]") || strings.Contains(line, "[accounts]") {
				out = append(out, line)
			}
		case "probe":
			if strings.Contains(line, "[probe]") {
				out = append(out, line)
			}
		case "errors":
			if strings.Contains(line, "[ERROR]") || strings.Contains(line, "[WARN]") {
				out = append(out, line)
			}
		default:
			out = append(out, line)
		}
	}
	return out
}

func (s *Server) handleStarPromptComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := updater.MarkStarPromptCompleted(s.opts.Paths, req.Action, time.Now()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_ = sysproxy.DisableIfActive(s.opts.Paths)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	if s.opts.ShutdownCh != nil {
		select {
		case s.opts.ShutdownCh <- struct{}{}:
		default:
		}
	}
}

func cliExecFallbackCmd(exePath string) string {
	return cliExecFallbackCmdForOS(exePath, runtime.GOOS, exec.LookPath)
}

func cliExecFallbackCmdForOS(exePath, goos string, lookPath func(string) (string, error)) string {
	if lookPath != nil {
		if _, err := lookPath("agyconnect"); err == nil {
			return "agyconnect exec -- agy"
		}
	}
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return "agyconnect exec -- agy"
	}
	if goos == "windows" {
		if strings.ContainsAny(exePath, " \t&()[]{}^=;!'+,`~") {
			return `"` + exePath + `" exec -- agy`
		}
		return exePath + " exec -- agy"
	}
	if strings.ContainsAny(exePath, " \t'\"\\$`!&();<>|*?[]{}~#") {
		return "'" + strings.ReplaceAll(exePath, "'", `'\''`) + "' exec -- agy"
	}
	return exePath + " exec -- agy"
}

func cliExecPowerShellCmdForOS(exePath, goos string, lookPath func(string) (string, error)) string {
	cmd := cliExecFallbackCmdForOS(exePath, goos, lookPath)
	if goos == "windows" && strings.HasPrefix(cmd, `"`) {
		return "& " + cmd
	}
	return cmd
}
