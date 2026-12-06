package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
	if exe := s.opts.ExePath; exe != "" {
		xrayExeBinDir = filepath.Join(filepath.Dir(exe), "bin")
	} else if exe, err := os.Executable(); err == nil && exe != "" {
		xrayExeBinDir = filepath.Join(filepath.Dir(exe), "bin")
	}
	diags := launcher.RunDiagnosticsWithPort(s.opts.Paths, s.opts.PreferredPort, port)
	diags = append(diags, launcher.DiagnosticCheck{
		Name:    "xray",
		OK:      xrayPath != "",
		Summary: xrayPath,
		Code:    "XRAY_MISSING",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"version":           config.Version,
		"server_boot_id":    s.bootID,
		"proxy_healthy":     port > 0,
		"proxy_port":        port,
		"ca_ready":          caReady,
		"xray_installed":    xrayPath != "",
		"xray_path":         xrayPath,
		"xray_bin_dir":      xrayBinDir,
		"xray_exe_bin_dir":  xrayExeBinDir,
		"xray_asset":        xrayAsset,
		"xray_download_url": "https://github.com/XTLS/Xray-core/releases/latest/download/" + xrayAsset,
		"xray_install":      s.getXrayInstallState(),
		"service":           launcher.ServiceStatus(s.opts.Paths),
		"app_pids":          launcher.ListAntigravityPIDs(),
		"vpn_state":         vpnState,
		"vpn_runtime":       vpnRT,
		"active_account":    activeAcct,
		"saved_accounts":    savedCount,
		"system_proxy":      sysproxy.Status(s.opts.Paths, port),
		"diagnostics":       diags,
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
	if req.Launch {
		appPath := launcher.FindAntigravityApp()
		if appPath != "" {
			var certFile string
			if s.opts.Paths != nil {
				certFile = s.opts.Paths.CABundle()
			}
			_ = launcher.LaunchAntigravity(appPath, launcher.ProxyEnvForPort(port, false, certFile), s.opts.Paths)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port": port})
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

type xrayInstallState struct {
	Active          bool   `json:"active"`
	Stage           string `json:"stage"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	Percent         int    `json:"percent"`
	Path            string `json:"path,omitempty"`
	Error           string `json:"error,omitempty"`
}

func (s *Server) getXrayInstallState() xrayInstallState {
	s.xrayMu.Lock()
	defer s.xrayMu.Unlock()
	return s.xrayInstall
}

func (s *Server) setXrayInstallState(st xrayInstallState) {
	s.xrayMu.Lock()
	s.xrayInstall = st
	s.xrayMu.Unlock()
}

func (s *Server) handleXrayStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.getXrayInstallState())
}

func (s *Server) tryBeginXrayInstall(stage string) bool {
	s.xrayMu.Lock()
	defer s.xrayMu.Unlock()
	if s.xrayInstall.Active {
		return false
	}
	s.xrayInstall = xrayInstallState{Active: true, Stage: stage}
	return true
}

func (s *Server) handleInstallXray(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.tryBeginXrayInstall("downloading") {
		writeJSONError(w, http.StatusConflict, "xray install or upload already in progress")
		return
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	bgParent := s.bgCtx
	if bgParent == nil {
		bgParent = context.Background()
	}
	dlCtx, cancel := context.WithTimeout(bgParent, 5*time.Minute)
	defer cancel()
	p, err := checker.InstallXrayWithProgress(dlCtx, s.opts.Paths, proxyCfg, "", func(stage string, downloaded, total int64) {
		pct := 0
		if total > 0 {
			pct = int((downloaded * 100) / total)
			if pct > 100 {
				pct = 100
			}
		} else if stage == "verifying" || stage == "extracting" {
			pct = 100
		}
		s.setXrayInstallState(xrayInstallState{
			Active:          true,
			Stage:           stage,
			DownloadedBytes: downloaded,
			TotalBytes:      total,
			Percent:         pct,
		})
	})
	if err != nil {
		s.setXrayInstallState(xrayInstallState{
			Active: false,
			Stage:  "error",
			Error:  err.Error(),
		})
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setXrayInstallState(xrayInstallState{
		Active:  false,
		Stage:   "done",
		Percent: 100,
		Path:    p,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
}

func (s *Server) handleUploadXray(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.tryBeginXrayInstall("extracting") {
		writeJSONError(w, http.StatusConflict, "xray install or upload already in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 110*1024*1024)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: err.Error()})
		writeJSONError(w, http.StatusBadRequest, "failed to parse upload: "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, header, err := r.FormFile("file")
	if err != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: err.Error()})
		writeJSONError(w, http.StatusBadRequest, "missing 'file' field: "+err.Error())
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 105*1024*1024))
	if err != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: err.Error()})
		writeJSONError(w, http.StatusBadRequest, "read uploaded file: "+err.Error())
		return
	}
	p, err := checker.InstallXrayFromBytes(s.opts.Paths, header.Filename, data)
	if err != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: err.Error()})
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setXrayInstallState(xrayInstallState{
		Active:  false,
		Stage:   "done",
		Percent: 100,
		Path:    p,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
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
	writeJSON(w, http.StatusOK, map[string]any{
		"path":  logger.Path(),
		"lines": logger.Tail(150),
	})
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	info := updater.CheckForUpdates(r.Context(), updater.CheckOptions{
		Paths: s.opts.Paths,
		Proxy: proxyCfg,
		Force: true,
	})
	if info.UpdateAvailable {
		_, info.Staged = updater.GetStagedUpdate(s.opts.Paths, info.Latest)
	}
	s.updateMu.Lock()
	cp := info
	s.latestUpdate = &cp
	s.updateMu.Unlock()
	writeJSON(w, http.StatusOK, info)
}

func isTrustedGitHubURL(raw string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return strings.HasSuffix(host, ".githubusercontent.com")
	}
}

func (s *Server) resolveTrustedUpdate(req updater.UpdateInfo) (updater.UpdateInfo, error) {
	s.updateMu.Lock()
	cached := s.latestUpdate
	s.updateMu.Unlock()

	if cached != nil && (req.Latest == "" || req.Latest == cached.Latest) {
		if req.AssetURL != "" && req.AssetURL != cached.AssetURL {
			return updater.UpdateInfo{}, fmt.Errorf("untrusted asset_url")
		}
		if req.ChecksumURL != "" && req.ChecksumURL != cached.ChecksumURL {
			return updater.UpdateInfo{}, fmt.Errorf("untrusted checksum_url")
		}
		return *cached, nil
	}
	if req.AssetURL != "" || req.ChecksumURL != "" {
		if !isTrustedGitHubURL(req.AssetURL) || !isTrustedGitHubURL(req.ChecksumURL) {
			return updater.UpdateInfo{}, fmt.Errorf("untrusted update URL host")
		}
		return updater.UpdateInfo{}, fmt.Errorf("no server-verified update available; run update check first")
	}
	return updater.UpdateInfo{Latest: req.Latest}, nil
}

func (s *Server) handleUpdateStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req updater.UpdateInfo
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := s.resolveTrustedUpdate(req)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	m, err := updater.StageUpdate(r.Context(), s.opts.Paths, info, proxyCfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "staged": true, "version": m.Version})
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req updater.UpdateInfo
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := s.resolveTrustedUpdate(req)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	exe := s.opts.ExePath
	if exe == "" {
		exe, _ = os.Executable()
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	if err := updater.InstallStagedOrDownload(r.Context(), s.opts.Paths, updater.ApplyOptions{
		AssetURL:    info.AssetURL,
		ChecksumURL: info.ChecksumURL,
		AssetName:   info.AssetName,
		CurrentExe:  exe,
		Proxy:       proxyCfg,
	}, info.Latest); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	restarting := s.opts.RestartCh != nil
	if restarting {
		_ = os.Setenv("AGY_RESTART_TOKEN", s.token)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"installed_path": exe,
		"restarting":     restarting,
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	if s.opts.RestartCh != nil {
		time.AfterFunc(150*time.Millisecond, func() {
			select {
			case s.opts.RestartCh <- struct{}{}:
			default:
			}
		})
	}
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
