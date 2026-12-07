package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
)

// Options configures the local Web UI and JSON API server.
type Options struct {
	Paths         *config.Paths
	PreferredPort int
	ListenAddr    string
	Password      string
	ExePath       string
	AccountsMgr   *accounts.Manager
	ShutdownCh    chan<- struct{}
	RestartCh     chan<- struct{}
}

// Server serves the embedded Web UI and authenticated /api/* endpoints.
type Server struct {
	opts       Options
	accounts   *accounts.Manager
	token      string
	bootID     string
	remoteMode bool
	httpSrv    *http.Server
	ln         net.Listener

	scanJob      scanJobState
	xrayMu       sync.Mutex
	xrayInstall  xrayInstallState
	updateMu     sync.Mutex
	latestUpdate *updater.UpdateInfo
	acctCacheMu  sync.Mutex
	acctCachedAt time.Time
	acctActive   accounts.ActiveStatus
	acctCount    int
	bgCtx        context.Context
	bgCancel     context.CancelFunc
	bgWG         sync.WaitGroup
	closeOnce    sync.Once
	authMu       sync.Mutex
	authFailures map[string][]time.Time
}

// NewServer constructs an API Server, rejecting non-loopback binds without a password.
func NewServer(opts Options) (*Server, error) {
	if opts.Paths == nil {
		return nil, fmt.Errorf("api server requires non-nil paths")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	remote := !isStrictLoopback(host)
	if remote && strings.TrimSpace(opts.Password) == "" {
		return nil, fmt.Errorf("refusing non-loopback listen %q without --password", listenAddr)
	}
	opts.ListenAddr = listenAddr

	acctMgr := opts.AccountsMgr
	if acctMgr == nil {
		appCtrl := &launcher.AppControllerAdapter{
			Paths:         opts.Paths,
			PreferredPort: opts.PreferredPort,
			ExePath:       opts.ExePath,
		}
		acctMgr, err = accounts.NewManager(opts.Paths, nil, nil, appCtrl)
		if err != nil {
			return nil, err
		}
	}

	var tok string
	if envTok := strings.TrimSpace(os.Getenv("AGY_RESTART_TOKEN")); envTok != "" {
		tok = envTok
	} else {
		tok, err = generateSessionToken()
		if err != nil {
			return nil, err
		}
	}

	return &Server{
		opts:       opts,
		accounts:   acctMgr,
		token:      tok,
		bootID:     fmt.Sprintf("%d", time.Now().UnixNano()),
		remoteMode: remote,
		scanJob:    scanJobState{State: "idle"},
	}, nil
}

// Token returns the generated 32-char hex session token.
func (s *Server) Token() string { return s.token }

// Start binds the HTTP listener and begins serving requests.
func (s *Server) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		return "", err
	}
	_ = os.Unsetenv("AGY_RESTART_TOKEN")
	s.ln = ln
	s.bgCtx, s.bgCancel = context.WithCancel(ctx)

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/api/status", s.handleStatus)
	apiMux.HandleFunc("/api/proxy/enable", s.handleProxyEnable)
	apiMux.HandleFunc("/api/proxy/disable", s.handleProxyDisable)
	apiMux.HandleFunc("/api/system-proxy/enable", s.handleSystemProxyEnable)
	apiMux.HandleFunc("/api/system-proxy/disable", s.handleSystemProxyDisable)
	apiMux.HandleFunc("/api/service/enable", s.handleServiceEnable)
	apiMux.HandleFunc("/api/service/disable", s.handleServiceDisable)
	apiMux.HandleFunc("/api/app/launch", s.handleAppLaunch)
	apiMux.HandleFunc("/api/ip/check", s.handleIPCheck)
	apiMux.HandleFunc("/api/xray/install", s.handleInstallXray)
	apiMux.HandleFunc("/api/xray/upload", s.handleUploadXray)
	apiMux.HandleFunc("/api/xray/status", s.handleXrayStatus)
	apiMux.HandleFunc("/api/diagnostics/resolve-unlockers", s.handleResolveUnlockers)
	apiMux.HandleFunc("/api/update/check", s.handleUpdateCheck)
	apiMux.HandleFunc("/api/update/stage", s.handleUpdateStage)
	apiMux.HandleFunc("/api/update/apply", s.handleUpdateApply)
	apiMux.HandleFunc("/api/star-prompt/complete", s.handleStarPromptComplete)
	apiMux.HandleFunc("/api/logs", s.handleLogs)
	apiMux.HandleFunc("/api/shutdown", s.handleShutdown)

	apiMux.HandleFunc("/api/vpn/pool", s.handleVPNPool)
	apiMux.HandleFunc("/api/vpn/connect", s.handleVPNConnect)
	apiMux.HandleFunc("/api/vpn/disconnect", s.handleVPNDisconnect)
	apiMux.HandleFunc("/api/vpn/switch", s.handleVPNSwitch)
	apiMux.HandleFunc("/api/vpn/clear", s.handleVPNClear)
	apiMux.HandleFunc("/api/vpn/scan", s.handleVPNScan)
	apiMux.HandleFunc("/api/vpn/scan/stop", s.handleVPNScanStop)
	apiMux.HandleFunc("/api/vpn/scan/status", s.handleVPNScanStatus)

	apiMux.HandleFunc("/api/accounts", s.handleAccountsList)
	apiMux.HandleFunc("/api/accounts/quota", s.handleAccountsQuota)
	apiMux.HandleFunc("/api/accounts/save", s.handleAccountsSave)
	apiMux.HandleFunc("/api/accounts/switch", s.handleAccountsSwitch)
	apiMux.HandleFunc("/api/accounts/delete", s.handleAccountsDelete)
	apiMux.HandleFunc("/api/accounts/add/begin", s.handleAccountsAddBegin)
	apiMux.HandleFunc("/api/accounts/add/finish", s.handleAccountsAddFinish)
	apiMux.HandleFunc("/api/accounts/add/cancel", s.handleAccountsAddCancel)

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	rootMux.Handle("/api/", s.authMiddleware(apiMux))
	rootMux.Handle("/", s.rootHandler(StaticHandler()))

	s.httpSrv = &http.Server{
		Handler:           rootMux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		_ = s.httpSrv.Serve(ln)
	}()

	addr := ln.Addr().String()
	if host, port, err := net.SplitHostPort(addr); err == nil && (host == "0.0.0.0" || host == "::" || host == "") {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	if s.remoteMode {
		return fmt.Sprintf("http://%s/", addr), nil
	}
	uiURL := fmt.Sprintf("http://%s/?token=%s", addr, s.token)
	if s.opts.Paths != nil && s.opts.Paths.BaseDir != "" {
		_ = config.AtomicWriteFile(filepath.Join(s.opts.Paths.BaseDir, "ui.url"), []byte(uiURL), 0o600)
	}
	return uiURL, nil
}

// Close gracefully shuts down the HTTP server and background scan goroutines.
func (s *Server) Close(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() {
		if s.opts.Paths != nil && s.opts.Paths.BaseDir != "" && !s.remoteMode {
			_ = os.Remove(filepath.Join(s.opts.Paths.BaseDir, "ui.url"))
		}
		if s.bgCancel != nil {
			s.bgCancel()
		}
		if s.httpSrv != nil {
			err = s.httpSrv.Shutdown(ctx)
		}
		s.bgWG.Wait()
	})
	return err
}

// OpenBrowser opens rawURL in the user's default browser when not running headless.
func OpenBrowser(rawURL string) error {
	if config.IsHeadless() {
		return nil
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	case "darwin":
		return exec.Command("open", rawURL).Start()
	default:
		return exec.Command("xdg-open", rawURL).Start()
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	if status >= 400 {
		config.LogError("api", "HTTP %d: %s", status, msg)
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func isStrictLoopback(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
