package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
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
	return &launcher.ProxyDaemonAdapter{
		Paths:   s.opts.Paths,
		ExePath: s.opts.ExePath,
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

func (s *Server) handleVPNConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireXrayBinary(w); !ok {
		return
	}
	st, err := vpn.LoadVPNState(s.opts.Paths)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(st.Servers) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no saved servers in pool")
		return
	}
	st.Enabled = true
	if err := vpn.SaveVPNState(s.opts.Paths, st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = vpn.SyncProxyDaemon(r.Context(), s.opts.Paths, s.daemonCtrl(), s.opts.PreferredPort)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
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
	if _, ok := s.requireXrayBinary(w); !ok {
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
	if _, ok := s.requireXrayBinary(w); !ok {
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
	if req.Wizard {
		if req.MaxOK <= 0 {
			req.MaxOK = 10
		}
		if req.BenchmarkTopN <= 0 {
			req.BenchmarkTopN = 3
		}
		req.Connect = true
	}

	jobID := fmt.Sprintf("scan-%d", time.Now().UnixNano())
	s.scanJob.mu.Lock()
	if s.scanJob.State == "running" {
		s.scanJob.mu.Unlock()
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

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		defer cancel()
		s.runBackgroundScan(scanCtx, req.Mode, req.Source, req.Input, req.AntiDPI, req.Connect, req.Wizard, req.MaxOK, req.BenchmarkTopN)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

func (s *Server) runBackgroundScan(ctx context.Context, mode, source, input string, antiDPI, connect, wizard bool, maxOK, benchmarkTopN int) {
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
		rawText, err = checker.LoadInputText(ctx, input, "", input, nil, "", s.opts.Paths)
		if err != nil {
			if rawProxy := vpn.GetActiveProxyURL(s.opts.Paths); rawProxy != "" {
				if pCfg, pErr := netutil.ParseProxyURL(rawProxy); pErr == nil {
					if retryText, retryErr := checker.LoadInputText(ctx, input, "", input, pCfg, "", s.opts.Paths); retryErr == nil {
						rawText, err = retryText, nil
					}
				}
			}
		}
	default:
		if strings.TrimSpace(source) == "" {
			source = "top100"
		}
		rawText, err = checker.LoadInputText(ctx, "", source, "", nil, "", s.opts.Paths)
	}
	if err != nil {
		s.setScanError(err.Error())
		return
	}

	var prof *checker.AntiDpiProfile
	if antiDPI {
		prof = &checker.AntiDpiProfile{Fingerprint: "chrome", ALPN: []string{"h2", "http/1.1"}, Finalmask: checker.DefaultFinalmask}
	}

	var healthyMu sync.Mutex
	var healthy []vpn.ServerEntry
	results, err := checker.ScanConfigs(ctx, rawText, checker.ScanOptions{
		Profile:     prof,
		XrayBin:     checker.FindXrayBinary(s.opts.Paths),
		Concurrency: 10,
		Timeout:     10 * time.Second,
		MaxOK:       maxOK,
		OnProgress: func(done, total int, res checker.ConfigResult) {
			if res.Status == "ok" {
				healthyMu.Lock()
				healthy = append(healthy, vpn.ResultToServerEntry(res))
				healthyMu.Unlock()
			}
			s.scanJob.mu.Lock()
			s.scanJob.Done = done
			s.scanJob.Total = total
			if res.Status == "ok" {
				s.scanJob.OKCount++
			}
			s.scanJob.mu.Unlock()
		},
	})
	if err != nil && ctx.Err() == nil {
		s.setScanError(err.Error())
		return
	}

	healthyMu.Lock()
	entries := append([]vpn.ServerEntry(nil), healthy...)
	healthyMu.Unlock()

	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].LatencyMs < entries[j].LatencyMs
	})
	if maxOK > 0 && len(entries) > maxOK {
		entries = entries[:maxOK]
	}

	if len(entries) == 0 && ctx.Err() == nil {
		s.setScanError("no healthy VPN configs found")
		return
	}

	if len(entries) > 0 && benchmarkTopN > 0 && ctx.Err() == nil {
		s.scanJob.mu.Lock()
		s.scanJob.Phase = "benchmarking"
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
		if connect {
			s.scanJob.mu.Lock()
			s.scanJob.Phase = "connecting"
			s.scanJob.mu.Unlock()

			if err := vpn.ActivateVPNPool(context.Background(), s.opts.Paths, entries, "", antiDPI, false, s.daemonCtrl()); err != nil && wizard {
				s.setScanError(err.Error())
				return
			}
			best := entries[0]
			selected = &best
		} else {
			st, _ := vpn.LoadVPNState(s.opts.Paths)
			st.Servers = entries
			st.AntiDPI = antiDPI
			_ = vpn.SaveVPNState(s.opts.Paths, st)
		}
	}

	s.scanJob.mu.Lock()
	if ctx.Err() != nil {
		s.scanJob.State = "stopped"
		s.scanJob.Phase = "stopped"
	} else {
		s.scanJob.State = "done"
		s.scanJob.Phase = "done"
	}
	s.scanJob.SelectedNode = selected
	s.scanJob.Results = results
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

func (s *Server) setScanError(msg string) {
	s.scanJob.mu.Lock()
	s.scanJob.State = "error"
	s.scanJob.Phase = "error"
	s.scanJob.Error = msg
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
