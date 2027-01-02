package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/bypass"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

type bypassDownloadState struct {
	Active          bool   `json:"active"`
	Region          string `json:"region,omitempty"`
	Stage           string `json:"stage"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	Percent         int    `json:"percent"`
	Error           string `json:"error,omitempty"`
	ReloadError     string `json:"reload_error,omitempty"`
}

func (s *Server) isBypassBusy() bool {
	s.bypassMu.Lock()
	defer s.bypassMu.Unlock()
	return s.bypassDL.Active || s.bypassClearing
}

func (s *Server) getBypassDownloadState() bypassDownloadState {
	s.bypassMu.Lock()
	defer s.bypassMu.Unlock()
	if s.bypassDL.Stage == "" {
		return bypassDownloadState{Stage: "idle"}
	}
	return s.bypassDL
}

func (s *Server) setBypassDownloadState(st bypassDownloadState) {
	s.bypassMu.Lock()
	s.bypassDL = st
	s.bypassMu.Unlock()
}

func (s *Server) setBypassCancel(cancel context.CancelFunc) {
	s.bypassMu.Lock()
	s.bypassCancel = cancel
	s.bypassMu.Unlock()
}

func (s *Server) finishBypassDownload(st bypassDownloadState) {
	s.bypassMu.Lock()
	s.bypassCancel = nil
	s.bypassDL = st
	s.bypassMu.Unlock()
}

func (s *Server) tryBeginBypassDownload(region string) bool {
	s.bypassMu.Lock()
	defer s.bypassMu.Unlock()
	if s.bypassDL.Active || s.bypassClearing {
		return false
	}
	s.bypassDL = bypassDownloadState{
		Active: true,
		Region: region,
		Stage:  "geoip",
	}
	return true
}

func (s *Server) tryBeginBypassClear() bool {
	s.bypassMu.Lock()
	defer s.bypassMu.Unlock()
	if s.bypassDL.Active || s.bypassClearing {
		return false
	}
	s.bypassClearing = true
	return true
}

func (s *Server) finishBypassClear(resetState bool, reloadErr string) {
	s.bypassMu.Lock()
	s.bypassClearing = false
	if resetState {
		s.bypassDL = bypassDownloadState{
			Stage:       "idle",
			ReloadError: reloadErr,
		}
	}
	s.bypassMu.Unlock()
}

func (s *Server) bypassStatusPayload() map[string]any {
	st := bypass.Inspect(s.opts.Paths)
	return map[string]any{
		"ok":           true,
		"region":       st.Region,
		"active":       st.Active,
		"installed":    st.Installed,
		"geo_dir":      st.GeoDir,
		"updated_at":   st.UpdatedAt,
		"geoip_size":   st.GeoIPSize,
		"geosite_size": st.GeoSiteSize,
		"total_size":   st.TotalSize,
		"regions":      st.Regions,
		"download":     s.getBypassDownloadState(),
	}
}

func (s *Server) handleBypassStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.bypassStatusPayload())
}

func (s *Server) handleBypassCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.bypassMu.Lock()
	cancel := s.bypassCancel
	active := s.bypassDL.Active
	s.bypassMu.Unlock()
	if !active || cancel == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"cancelled": false,
			"download":  s.getBypassDownloadState(),
		})
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"cancelled": true,
		"download":  s.getBypassDownloadState(),
	})
}

func (s *Server) handleBypassSet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Region string `json:"region"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	region := bypass.NormalizeRegion(req.Region)
	if region == bypass.RegionNone {
		release, err := s.opCoord.BeginOp(opKindBypass)
		if err != nil {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		defer release()

		if !s.tryBeginBypassClear() {
			writeJSONError(w, http.StatusConflict, "bypass operation already in progress")
			return
		}
		err = bypass.Clear(s.opts.Paths)
		if err != nil {
			s.finishBypassClear(false, "")
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		baseCtx := s.bgCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		reloadErr := s.reloadProxyBypass(baseCtx)
		reloadErrStr := ""
		if reloadErr != nil {
			reloadErrStr = reloadErr.Error()
		}
		s.finishBypassClear(true, reloadErrStr)
		payload := s.bypassStatusPayload()
		if reloadErr != nil {
			payload["reload_error"] = reloadErrStr
		}
		writeJSON(w, http.StatusOK, payload)
		return
	}

	if _, ok := bypass.FindProfile(region); !ok {
		writeJSONError(w, http.StatusBadRequest, "unsupported bypass region")
		return
	}

	release, err := s.opCoord.BeginOp(opKindBypass)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if !s.tryBeginBypassDownload(region) {
		release()
		writeJSONError(w, http.StatusConflict, "bypass operation already in progress")
		return
	}

	if !s.tryAdmitBG() {
		s.setBypassDownloadState(bypassDownloadState{Stage: "error", Region: region, Error: "server shutting down"})
		release()
		writeJSONError(w, http.StatusConflict, "server shutting down")
		return
	}

	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	xrayBin := checker.FindXrayBinary(s.opts.Paths)
	baseCtx := s.bgCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dlCtx, dlCancel := context.WithTimeout(baseCtx, 5*time.Minute)
	s.setBypassCancel(dlCancel)

	go func() {
		defer s.bgWG.Done()
		defer release()
		defer func() {
			s.setBypassCancel(nil)
			dlCancel()
		}()

		_, dlErr := bypass.DownloadWithOptions(dlCtx, s.opts.Paths, region, bypass.DownloadOptions{
			Proxy:   proxyCfg,
			XrayBin: xrayBin,
			OnProgress: func(stage string, downloaded, total int64) {
				pct := 0
				if total > 0 {
					pct = int((downloaded * 100) / total)
					if pct > 100 {
						pct = 100
					}
				} else if stage == "validating" {
					pct = 100
				}
				s.setBypassDownloadState(bypassDownloadState{
					Active:          true,
					Region:          region,
					Stage:           stage,
					DownloadedBytes: downloaded,
					TotalBytes:      total,
					Percent:         pct,
				})
			},
		})
		if dlErr != nil {
			s.finishBypassDownload(bypassDownloadState{
				Active: false,
				Region: region,
				Stage:  "error",
				Error:  dlErr.Error(),
			})
			return
		}
		// Enter non-cancellable reload phase before invoking proxy reload.
		s.setBypassCancel(nil)
		reloadErr := s.reloadProxyBypass(baseCtx)
		st := bypassDownloadState{
			Active:  false,
			Region:  region,
			Stage:   "done",
			Percent: 100,
		}
		if reloadErr != nil {
			st.ReloadError = reloadErr.Error()
		}
		s.finishBypassDownload(st)
	}()

	writeJSON(w, http.StatusAccepted, s.bypassStatusPayload())
}

func (s *Server) reloadProxyBypass(ctx context.Context) error {
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	if port <= 0 {
		return nil
	}
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := vpn.SendProxyControl(rCtx, port, "/_agy_vpn_reload", s.opts.Paths, 15*time.Second)
	if err != nil {
		return err
	}
	if lastErr, _ := resp["last_error"].(string); strings.TrimSpace(lastErr) != "" {
		return fmt.Errorf("%s", strings.TrimSpace(lastErr))
	}
	return nil
}
