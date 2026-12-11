package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/proxy"
)

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		limit := 150
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
				limit = n
			}
		}
		filter := strings.TrimSpace(r.URL.Query().Get("filter"))
		entries, err := proxy.TailTrafficLogFiltered(s.opts.Paths, limit, filter)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var filePath string
		if s.opts.Paths != nil {
			filePath = s.opts.Paths.TrafficLogFile()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": !proxy.IsTrafficPaused(s.opts.Paths),
			"file":    filePath,
			"entries": entries,
		})
	case http.MethodDelete:
		if err := proxy.ClearTrafficLog(s.opts.Paths); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTrafficToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Paused *bool `json:"paused"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)

	paused := !proxy.IsTrafficPaused(s.opts.Paths)
	if req.Paused != nil {
		paused = *req.Paused
	}
	if err := proxy.SetTrafficPaused(s.opts.Paths, paused); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"enabled": !paused,
	})
}
