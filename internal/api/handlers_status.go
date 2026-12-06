package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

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
	activeAcct, acctList, _ := s.accounts.ListAccounts()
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
		"saved_accounts":    len(acctList),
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

func (s *Server) handleInstallXray(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	s.setXrayInstallState(xrayInstallState{
		Active: true,
		Stage:  "downloading",
	})
	p, err := checker.InstallXrayWithProgress(r.Context(), s.opts.Paths, proxyCfg, "", func(stage string, downloaded, total int64) {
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
	r.Body = http.MaxBytesReader(w, r.Body, 110*1024*1024)
	if err := r.ParseMultipartForm(110 * 1024 * 1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to parse upload: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "missing 'file' field: "+err.Error())
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 105*1024*1024))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read uploaded file: "+err.Error())
		return
	}
	p, err := checker.InstallXrayFromBytes(s.opts.Paths, header.Filename, data)
	if err != nil {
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
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUpdateStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var info updater.UpdateInfo
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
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
	var info updater.UpdateInfo
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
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
	err := updater.InstallStagedOrDownload(r.Context(), s.opts.Paths, updater.ApplyOptions{
		AssetURL:    info.AssetURL,
		ChecksumURL: info.ChecksumURL,
		AssetName:   info.AssetName,
		CurrentExe:  exe,
		Proxy:       proxyCfg,
	}, info.Latest)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "installed_path": exe})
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
