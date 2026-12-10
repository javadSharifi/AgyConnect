package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

type scanJobState struct {
	mu            sync.Mutex
	cancel        context.CancelFunc
	JobID         string                 `json:"job_id"`
	State         string                 `json:"state"` // idle, running, done, error
	Phase         string                 `json:"phase,omitempty"`
	Done          int                    `json:"done"`
	Total         int                    `json:"total"`
	OKCount       int                    `json:"ok_count"`
	TargetOK      int                    `json:"target_ok,omitempty"`
	BenchmarkTopN int                    `json:"benchmark_top_n,omitempty"`
	SelectedNode  *vpn.ServerEntry       `json:"selected_node,omitempty"`
	Error         string                 `json:"error,omitempty"`
	Results       []checker.ConfigResult `json:"results,omitempty"`
}

func (s *Server) daemonCtrl() vpn.ProxyDaemonController {
	if s.opts.DaemonCtrl != nil {
		return s.opts.DaemonCtrl
	}
	return &launcher.ProxyDaemonAdapter{
		Paths:   s.opts.Paths,
		ExePath: s.opts.ExePath,
		Port:    s.opts.PreferredPort,
	}
}

func (s *Server) handleVPNPool(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st, _ := vpn.LoadVPNState(s.opts.Paths)
	rt, _ := vpn.LoadVPNRuntime(s.opts.Paths)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":      st.Enabled,
		"running":      rt.Running,
		"status":       rt.Status,
		"active_index": rt.ActiveIndex,
		"servers":      st.Servers,
	})
}

func (s *Server) requireXrayBinary(w http.ResponseWriter) (string, bool) {
	p := checker.FindXrayBinary(s.opts.Paths)
	if p == "" {
		writeJSONError(w, http.StatusPreconditionFailed, "xray-core is not installed; install xray first")
		return "", false
	}
	return p, true
}

func linkNeedsXray(link string) bool {
	low := strings.ToLower(strings.TrimSpace(link))
	return !strings.HasPrefix(low, "socks5://") &&
		!strings.HasPrefix(low, "socks4://") &&
		!strings.HasPrefix(low, "http://") &&
		!strings.HasPrefix(low, "https://")
}

func scanLinkNeedsXray(link string) bool {
	if linkNeedsXray(link) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(link))
	if strings.HasPrefix(low, "https://") {
		return true
	}
	if strings.HasPrefix(low, "http://") {
		if u, err := url.Parse(strings.TrimSpace(link)); err == nil {
			if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
				return true
			}
		} else {
			return true
		}
	}
	return false
}

func (s *Server) handleVPNConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindVPN)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	s.vpnOpMu.Lock()
	defer s.vpnOpMu.Unlock()
	st, err := vpn.LoadVPNState(s.opts.Paths)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(st.Servers) == 0 {
		if _, ok := s.requireXrayBinary(w); !ok {
			return
		}
		writeJSONError(w, http.StatusBadRequest, "no saved servers in pool")
		return
	}
	needsXray := false
	for _, srv := range st.Servers {
		if linkNeedsXray(srv.Link) {
			needsXray = true
			break
		}
	}
	if needsXray {
		if _, ok := s.requireXrayBinary(w); !ok {
			return
		}
	}
	if err := vpn.ConnectSavedVPNPool(r.Context(), s.opts.Paths, s.daemonCtrl(), s.opts.PreferredPort); err != nil {
		if errors.Is(err, vpn.ErrEmptyVPNPool) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
		} else {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindVPN)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	s.vpnOpMu.Lock()
	defer s.vpnOpMu.Unlock()
	if err := vpn.DisableBuiltinVPN(r.Context(), s.opts.Paths, s.daemonCtrl()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Index int `json:"index"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, err := s.opCoord.BeginOp(opKindVPN)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	s.vpnOpMu.Lock()
	defer s.vpnOpMu.Unlock()
	st, loadErr := vpn.LoadVPNState(s.opts.Paths)
	if loadErr != nil {
		writeJSONError(w, http.StatusInternalServerError, loadErr.Error())
		return
	}
	if len(st.Servers) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no saved servers in pool")
		return
	}
	if req.Index < 0 || req.Index >= len(st.Servers) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("server index %d out of range", req.Index))
		return
	}
	if linkNeedsXray(st.Servers[req.Index].Link) {
		if _, ok := s.requireXrayBinary(w); !ok {
			return
		}
	}
	if err := vpn.SwitchVPNServer(r.Context(), s.opts.Paths, req.Index, s.daemonCtrl()); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindVPN)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	s.vpnOpMu.Lock()
	defer s.vpnOpMu.Unlock()
	if err := vpn.ClearSavedVPNPool(r.Context(), s.opts.Paths, s.daemonCtrl()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Mode          string `json:"mode"` // free, configs_file, paste
		Source        string `json:"source"`
		Input         string `json:"input"`
		AntiDPI       bool   `json:"anti_dpi"`
		Connect       bool   `json:"connect"`
		Wizard        bool   `json:"wizard"`
		MaxOK         int    `json:"max_ok"`
		BenchmarkTopN int    `json:"benchmark_top_n"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case "", "free", "configs_file", "paste", "sub", "subscription":
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported scan mode %q", req.Mode))
		return
	}
	if (mode == "paste" || mode == "sub" || mode == "subscription") && strings.TrimSpace(req.Input) == "" {
		writeJSONError(w, http.StatusBadRequest, "input is required for paste/subscription scan")
		return
	}
	needsXray := true
	if mode == "paste" {
		links := checker.ExtractLinks(req.Input, false, false)
		if len(links) > 0 {
			needsXray = false
			for _, l := range links {
				if scanLinkNeedsXray(l) {
					needsXray = true
					break
				}
			}
		}
	}
	if needsXray {
		if _, ok := s.requireXrayBinary(w); !ok {
			return
		}
	}
	if req.Wizard {
		if req.MaxOK <= 0 {
			req.MaxOK = 10
		}
		if req.BenchmarkTopN <= 0 {
			req.BenchmarkTopN = 3
		}
		req.Connect = true
	}

	releaseScan, err := s.opCoord.BeginOp(opKindVPNScan)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}

	jobID := fmt.Sprintf("scan-%d", time.Now().UnixNano())
	s.scanJob.mu.Lock()
	if s.scanJob.State == "running" {
		s.scanJob.mu.Unlock()
		releaseScan()
		writeJSONError(w, http.StatusConflict, "scan already running")
		return
	}
	scanCtx, cancel := context.WithCancel(s.bgCtx)
	s.scanJob.cancel = cancel
	s.scanJob.JobID = jobID
	s.scanJob.State = "running"
	s.scanJob.Phase = "scanning"
	s.scanJob.Done = 0
	s.scanJob.Total = 0
	s.scanJob.OKCount = 0
	s.scanJob.TargetOK = req.MaxOK
	s.scanJob.BenchmarkTopN = req.BenchmarkTopN
	s.scanJob.SelectedNode = nil
	s.scanJob.Error = ""
	s.scanJob.Results = nil
	s.scanJob.mu.Unlock()

	if !s.tryAdmitBG() {
		s.scanJob.mu.Lock()
		if s.scanJob.JobID == jobID {
			s.scanJob.State = "stopped"
			s.scanJob.Phase = "stopped"
		}
		s.scanJob.mu.Unlock()
		releaseScan()
		cancel()
		writeJSONError(w, http.StatusConflict, "server shutting down")
		return
	}
	go func() {
		defer s.bgWG.Done()
		defer releaseScan()
		defer cancel()
		s.runBackgroundScan(scanCtx, jobID, req.Mode, req.Source, req.Input, req.AntiDPI, req.Connect, req.Wizard, req.MaxOK, req.BenchmarkTopN)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

func (s *Server) runBackgroundScan(ctx context.Context, jobID, mode, source, input string, antiDPI, connect, wizard bool, maxOK, benchmarkTopN int) {
	var rawText string
	var err error
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "configs_file":
		if s.opts.Paths != nil {
			var b []byte
			b, err = os.ReadFile(s.opts.Paths.ConfigsFile())
			rawText = string(b)
		}
	case "paste", "sub", "subscription":
		rawText, err = checker.LoadInputTextWithOptions(ctx, input, "", input, nil, "", s.opts.Paths, false, s.remoteMode)
		if err != nil {
			if rawProxy := vpn.GetActiveProxyURL(s.opts.Paths); rawProxy != "" {
				if pCfg, pErr := netutil.ParseProxyURL(rawProxy); pErr == nil {
					if retryText, retryErr := checker.LoadInputTextWithOptions(ctx, input, "", input, pCfg, "", s.opts.Paths, false, s.remoteMode); retryErr == nil {
						rawText, err = retryText, nil
					}
				}
			}
		}
	default:
		if strings.TrimSpace(source) == "" {
			source = "top100"
		}
		rawText, err = checker.LoadInputTextWithOptions(ctx, "", source, "", nil, "", s.opts.Paths, false, s.remoteMode)
		if err != nil {
			if rawProxy := vpn.GetActiveProxyURL(s.opts.Paths); rawProxy != "" {
				if pCfg, pErr := netutil.ParseProxyURL(rawProxy); pErr == nil {
					if retryText, retryErr := checker.LoadInputTextWithOptions(ctx, "", source, "", pCfg, "", s.opts.Paths, false, s.remoteMode); retryErr == nil {
						rawText, err = retryText, nil
					}
				}
			}
		}
	}
	if err != nil {
		s.setScanError(jobID, err.Error())
		return
	}

	var prof *checker.AntiDpiProfile
	if antiDPI {
		prof = &checker.AntiDpiProfile{Fingerprint: "chrome", ALPN: []string{"h2", "http/1.1"}, Finalmask: checker.DefaultFinalmask}
	}

	results, err := checker.ScanConfigs(ctx, rawText, checker.ScanOptions{
		Profile:     prof,
		XrayBin:     checker.FindXrayBinary(s.opts.Paths),
		Concurrency: 10,
		Timeout:     10 * time.Second,
		MaxOK:       maxOK,
		OnProgress: func(done, total int, res checker.ConfigResult) {
			s.scanJob.mu.Lock()
			if s.scanJob.JobID == jobID {
				s.scanJob.Done = done
				s.scanJob.Total = total
				if res.Status == "ok" {
					s.scanJob.OKCount++
				}
			}
			s.scanJob.mu.Unlock()
		},
	})
	if err != nil && ctx.Err() == nil {
		s.setScanError(jobID, err.Error())
		return
	}

	var entries []vpn.ServerEntry
	for _, r := range results {
		if r.Status == "ok" {
			entries = append(entries, vpn.ResultToServerEntry(r))
		}
	}
	if maxOK > 0 && len(entries) > maxOK {
		entries = entries[:maxOK]
	}

	if len(entries) == 0 && ctx.Err() == nil {
		s.setScanError(jobID, "no healthy VPN configs found")
		return
	}

	if len(entries) > 0 && benchmarkTopN > 0 && ctx.Err() == nil {
		s.scanJob.mu.Lock()
		if s.scanJob.JobID == jobID {
			s.scanJob.Phase = "benchmarking"
		}
		s.scanJob.mu.Unlock()

		maxPool := vpn.DefaultMaxPool
		if maxOK > 0 {
			maxPool = maxOK
		}
		entries = vpn.BenchmarkTopServers(ctx, entries, vpn.BenchmarkOptions{
			Paths:   s.opts.Paths,
			AntiDPI: antiDPI,
			TopN:    benchmarkTopN,
			MaxPool: maxPool,
		})
	}

	var selected *vpn.ServerEntry
	if len(entries) > 0 && ctx.Err() == nil {
		s.vpnOpMu.Lock()
		if ctx.Err() == nil {
			if connect {
				s.scanJob.mu.Lock()
				if s.scanJob.JobID == jobID {
					s.scanJob.Phase = "connecting"
				}
				s.scanJob.mu.Unlock()

				if err := vpn.ActivateVPNPool(ctx, s.opts.Paths, entries, "", antiDPI, true, s.daemonCtrl()); err != nil {
					s.vpnOpMu.Unlock()
					if ctx.Err() == nil {
						s.setScanError(jobID, err.Error())
					}
					return
				}
				best := entries[0]
				selected = &best
			} else {
				_ = vpn.UpdateVPNState(ctx, s.opts.Paths, func(st *vpn.VPNState) (bool, error) {
					st.Servers = entries
					st.AntiDPI = antiDPI
					return true, nil
				})
			}
		}
		s.vpnOpMu.Unlock()
	}

	s.scanJob.mu.Lock()
	if s.scanJob.JobID == jobID {
		if ctx.Err() != nil {
			s.scanJob.State = "stopped"
			s.scanJob.Phase = "stopped"
		} else {
			s.scanJob.State = "done"
			s.scanJob.Phase = "done"
		}
		s.scanJob.SelectedNode = selected
		s.scanJob.Results = results
	}
	s.scanJob.mu.Unlock()
}

func (s *Server) handleVPNScanStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.scanJob.mu.Lock()
	if s.scanJob.State == "running" && s.scanJob.cancel != nil {
		s.scanJob.cancel()
		s.scanJob.State = "stopped"
	}
	s.scanJob.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) setScanError(jobID, msg string) {
	s.scanJob.mu.Lock()
	if s.scanJob.JobID == jobID {
		s.scanJob.State = "error"
		s.scanJob.Phase = "error"
		s.scanJob.Error = msg
	}
	s.scanJob.mu.Unlock()
}

func (s *Server) handleVPNScanStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.scanJob.mu.Lock()
	snap := map[string]any{
		"job_id":          s.scanJob.JobID,
		"state":           s.scanJob.State,
		"phase":           s.scanJob.Phase,
		"done":            s.scanJob.Done,
		"total":           s.scanJob.Total,
		"ok_count":        s.scanJob.OKCount,
		"target_ok":       s.scanJob.TargetOK,
		"benchmark_top_n": s.scanJob.BenchmarkTopN,
		"selected_node":   s.scanJob.SelectedNode,
		"error":           s.scanJob.Error,
		"results":         s.scanJob.Results,
	}
	s.scanJob.mu.Unlock()
	writeJSON(w, http.StatusOK, snap)
}
