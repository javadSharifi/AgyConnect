package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/rtl"
)

type rtlStatusResponse struct {
	rtl.Status
	AppRunning bool `json:"app_running"`
}

func (s *Server) newAppController() *launcher.AppControllerAdapter {
	return &launcher.AppControllerAdapter{
		Paths:         s.opts.Paths,
		PreferredPort: s.opts.PreferredPort,
		ExePath:       s.opts.ExePath,
	}
}

func (s *Server) handleRTLStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := rtl.Inspect(s.opts.Paths, rtl.DetectOptions{})
	ctrl := s.newAppController()
	writeJSON(w, http.StatusOK, rtlStatusResponse{
		Status:     st,
		AppRunning: ctrl.IsRunning(),
	})
}

func hasRemainingAgyPatch(st rtl.Status) bool {
	return st.App.PatchKind == rtl.PatchAgyConnect || st.IDE.PatchKind == rtl.PatchAgyConnect
}

func (s *Server) handleRTLEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.remoteMode {
		writeJSONError(w, http.StatusForbidden, "Smart RTL patching is disabled in remote mode")
		return
	}
	var req struct {
		Target           string `json:"target"`
		Relaunch         bool   `json:"relaunch"`
		AutoRepatch      *bool  `json:"auto_repatch"`
		AutoRepatchCamel *bool  `json:"autoRepatch"`
	}
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
	}
	target, err := rtl.NormalizeTarget(rtl.TargetKind(req.Target))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	autoRepatch := req.AutoRepatch
	if autoRepatch == nil {
		autoRepatch = req.AutoRepatchCamel
	}

	release, err := s.opCoord.BeginOp(opKindRTL)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()

	s.rtlOpMu.Lock()
	defer s.rtlOpMu.Unlock()

	if s.opts.Paths != nil {
		lockCtx, lockCancel := context.WithTimeout(r.Context(), 5*time.Second)
		unlock, lErr := accounts.AcquireSwitchLock(lockCtx, s.opts.Paths.AccountsDir())
		lockCancel()
		if lErr != nil {
			writeJSONError(w, http.StatusConflict, "another account or app operation is in progress")
			return
		}
		defer unlock()
	}

	ctrl := s.newAppController()
	wasRunning := ctrl.IsRunning()
	if req.Relaunch && wasRunning {
		if !launcher.QuitAntigravity(10 * time.Second) {
			writeJSONError(w, http.StatusConflict, "failed to quit Antigravity cleanly before patching")
			return
		}
	}

	res, opErr := rtl.Enable(s.opts.Paths, target, rtl.DetectOptions{})

	var configErr string
	if opErr == nil && autoRepatch != nil {
		cfg := rtl.LoadConfig(s.opts.Paths)
		cfg.AutoRepatch = *autoRepatch
		saved, sErr := rtl.SaveConfig(s.opts.Paths, cfg)
		if sErr != nil {
			configErr = sErr.Error()
		} else {
			res.Status.Config = saved
		}
	}

	var relaunchErr string
	if req.Relaunch && wasRunning {
		if rErr := ctrl.Relaunch(launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true) > 0); rErr != nil {
			relaunchErr = rErr.Error()
		}
	}
	appRunning := ctrl.IsRunning()
	payload := map[string]any{
		"ok":            opErr == nil && configErr == "" && relaunchErr == "",
		"results":       res.Results,
		"status":        res.Status,
		"app_running":   appRunning,
		"needs_restart": hasChangedRTLResult(res.Results) && wasRunning && !req.Relaunch,
	}
	if configErr != "" {
		payload["config_error"] = configErr
	}
	if relaunchErr != "" {
		payload["relaunch_error"] = relaunchErr
	}
	if opErr != nil {
		payload["error"] = opErr.Error()
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	if configErr != "" {
		payload["error"] = configErr
		writeJSON(w, http.StatusInternalServerError, payload)
		return
	}
	if relaunchErr != "" {
		payload["error"] = "patch applied, but relaunch failed: " + relaunchErr
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRTLDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.remoteMode {
		writeJSONError(w, http.StatusForbidden, "Smart RTL patching is disabled in remote mode")
		return
	}
	var req struct {
		Target   string `json:"target"`
		Relaunch bool   `json:"relaunch"`
	}
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
	}
	target, err := rtl.NormalizeTarget(rtl.TargetKind(req.Target))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	release, err := s.opCoord.BeginOp(opKindRTL)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()

	s.rtlOpMu.Lock()
	defer s.rtlOpMu.Unlock()

	if s.opts.Paths != nil {
		lockCtx, lockCancel := context.WithTimeout(r.Context(), 5*time.Second)
		unlock, lErr := accounts.AcquireSwitchLock(lockCtx, s.opts.Paths.AccountsDir())
		lockCancel()
		if lErr != nil {
			writeJSONError(w, http.StatusConflict, "another account or app operation is in progress")
			return
		}
		defer unlock()
	}

	ctrl := s.newAppController()
	wasRunning := ctrl.IsRunning()
	if req.Relaunch && wasRunning {
		if !launcher.QuitAntigravity(10 * time.Second) {
			writeJSONError(w, http.StatusConflict, "failed to quit Antigravity cleanly before restoring")
			return
		}
	}

	res, opErr := rtl.Disable(s.opts.Paths, target, rtl.DetectOptions{})

	var configErr string
	if opErr == nil && (target == rtl.TargetAuto || !hasRemainingAgyPatch(res.Status)) {
		cfg := rtl.LoadConfig(s.opts.Paths)
		if cfg.AutoRepatch {
			cfg.AutoRepatch = false
			saved, sErr := rtl.SaveConfig(s.opts.Paths, cfg)
			if sErr != nil {
				configErr = sErr.Error()
			} else {
				res.Status.Config = saved
			}
		}
	}

	var relaunchErr string
	if req.Relaunch && wasRunning {
		if rErr := ctrl.Relaunch(launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true) > 0); rErr != nil {
			relaunchErr = rErr.Error()
		}
	}
	appRunning := ctrl.IsRunning()
	payload := map[string]any{
		"ok":            opErr == nil && configErr == "" && relaunchErr == "",
		"results":       res.Results,
		"status":        res.Status,
		"app_running":   appRunning,
		"needs_restart": hasChangedRTLResult(res.Results) && wasRunning && !req.Relaunch,
	}
	if configErr != "" {
		payload["config_error"] = configErr
	}
	if relaunchErr != "" {
		payload["relaunch_error"] = relaunchErr
	}
	if opErr != nil {
		payload["error"] = opErr.Error()
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	if configErr != "" {
		payload["error"] = configErr
		writeJSON(w, http.StatusInternalServerError, payload)
		return
	}
	if relaunchErr != "" {
		payload["error"] = "restore completed, but relaunch failed: " + relaunchErr
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRTLConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.remoteMode {
		writeJSONError(w, http.StatusForbidden, "Smart RTL configuration is disabled in remote mode")
		return
	}
	release, err := s.opCoord.BeginOp(opKindRTL)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()

	s.rtlOpMu.Lock()
	defer s.rtlOpMu.Unlock()

	var raw struct {
		Enabled     *bool   `json:"isRTL"`
		ForceRTL    *bool   `json:"forceRTL"`
		FaFont      *string `json:"faFont"`
		EnFont      *string `json:"enFont"`
		CodeFont    *string `json:"codeFont"`
		LineHeight  *string `json:"lh"`
		FontSize    *string `json:"fs"`
		AutoRepatch *bool   `json:"autoRepatch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	cfg := rtl.LoadConfig(s.opts.Paths)
	if raw.Enabled != nil {
		cfg.Enabled = *raw.Enabled
	}
	if raw.ForceRTL != nil {
		cfg.ForceRTL = *raw.ForceRTL
	}
	if raw.FaFont != nil {
		cfg.FaFont = *raw.FaFont
	}
	if raw.EnFont != nil {
		cfg.EnFont = *raw.EnFont
	}
	if raw.CodeFont != nil {
		cfg.CodeFont = *raw.CodeFont
	}
	if raw.LineHeight != nil {
		cfg.LineHeight = *raw.LineHeight
	}
	if raw.FontSize != nil {
		cfg.FontSize = *raw.FontSize
	}
	if raw.AutoRepatch != nil {
		cfg.AutoRepatch = *raw.AutoRepatch
	}
	saved, err := rtl.SaveConfig(s.opts.Paths, cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": saved,
	})
}

func hasChangedRTLResult(results []rtl.TargetResult) bool {
	for _, r := range results {
		if r.OK && r.Changed {
			return true
		}
	}
	return false
}
