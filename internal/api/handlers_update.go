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
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

func (s *Server) sanitizeUpdateErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if s.opts.Paths != nil && s.opts.Paths.BaseDir != "" {
		msg = strings.ReplaceAll(msg, s.opts.Paths.BaseDir, "<state_dir>")
	}
	if s.opts.ExePath != "" {
		msg = strings.ReplaceAll(msg, s.opts.ExePath, "<executable>")
	}
	if s.token != "" {
		msg = strings.ReplaceAll(msg, s.token, "[REDACTED]")
	}
	return msg
}

func (s *Server) busyOperationReason() string {
	s.scanJob.mu.Lock()
	scanRunning := s.scanJob.State == "running"
	s.scanJob.mu.Unlock()
	if scanRunning {
		return "vpn_scan"
	}
	if s.getXrayInstallState().Active {
		return "xray_install"
	}
	if s.isBypassBusy() {
		return "bypass_op"
	}
	if s.accounts != nil && s.accounts.HasPendingAdd() {
		return "account_add"
	}
	return ""
}

func (s *Server) tryBeginUpdateOp(state, version string) (string, context.Context, bool) {
	opID := fmt.Sprintf("upd-%d", time.Now().UnixNano())
	opCtx, ok := s.tryBeginUpdateOpWithID(opID, state, version)
	if !ok {
		return "", nil, false
	}
	return opID, opCtx, true
}

func (s *Server) tryBeginUpdateOpWithID(opID, state, version string) (context.Context, bool) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if !isTerminalUpdateState(s.updateOp.status.State) {
		return nil, false
	}
	parent := s.bgCtx
	if parent == nil {
		parent = context.Background()
	}
	opCtx, cancel := context.WithCancel(parent)
	s.updateOp = updateOpRecord{
		status: updateOpStatus{
			OperationID: opID,
			State:       state,
			Stage:       state,
			Version:     version,
		},
		cancel: cancel,
	}
	return opCtx, true
}

func (s *Server) updateOpProgress(opID, stage string, downloaded, total int64) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if s.updateOp.status.OperationID != opID {
		return
	}
	if s.bgCtx != nil && s.bgCtx.Err() != nil {
		return
	}
	if stage != "" {
		s.updateOp.status.State = stage
		s.updateOp.status.Stage = stage
	}
	s.updateOp.status.DownloadedBytes = downloaded
	s.updateOp.status.TotalBytes = total
	if total > 0 {
		pct := int((downloaded * 100) / total)
		if pct > 100 {
			pct = 100
		}
		s.updateOp.status.Percent = pct
	}
	if stage == updateStateStaging || stage == updateStateValidating || stage == updateStateApplying {
		s.updateOp.status.SHA256Verified = true
	}
}

func (s *Server) finishUpdateOp(opID, finalState string, sigVerified, shaVerified bool, err error) updateOpStatus {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if s.updateOp.status.OperationID != opID {
		return s.updateOp.status
	}
	if s.updateOp.cancel != nil {
		s.updateOp.cancel()
		s.updateOp.cancel = nil
	}
	s.updateOp.status.State = finalState
	s.updateOp.status.Stage = finalState
	if sigVerified {
		s.updateOp.status.SignatureVerified = true
	}
	if shaVerified {
		s.updateOp.status.SHA256Verified = true
	}
	if finalState == updateStateCompleted {
		s.updateOp.status.Percent = 100
		s.updateOp.status.Error = ""
	} else if err != nil {
		s.updateOp.status.Error = s.sanitizeUpdateErr(err)
	}
	return s.updateOp.status
}

func (s *Server) getUpdateOpStatus() updateOpStatus {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	return s.updateOp.status
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.getUpdateOpStatus())
}

func (s *Server) handleUpdateCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.updateMu.Lock()
	st := s.updateOp.status.State
	if !isCancellableUpdateState(st) {
		s.updateMu.Unlock()
		if st == updateStateValidating || st == updateStateApplying || st == updateStateRestartPending || st == updateStateRestarting {
			writeJSONError(w, http.StatusConflict, "cannot cancel update during validation, binary replacement, or restart")
			return
		}
		writeJSONError(w, http.StatusConflict, "no cancellable update operation in progress")
		return
	}
	cancel := s.updateOp.cancel
	s.updateOp.status.State = updateStateCancelled
	s.updateOp.status.Stage = updateStateCancelled
	s.updateOp.status.Error = "update cancelled"
	s.updateOp.cancel = nil
	out := s.updateOp.status
	s.updateMu.Unlock()

	if cancel != nil {
		cancel()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	opID, opCtx, ok := s.tryBeginUpdateOp(updateStateChecking, "")
	if !ok {
		writeJSONError(w, http.StatusConflict, "another update operation is already in progress")
		return
	}

	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	info := updater.CheckForUpdates(opCtx, updater.CheckOptions{
		Paths:      s.opts.Paths,
		Proxy:      proxyCfg,
		Force:      true,
		PublicKeys: s.opts.UpdatePublicKeys,
	})
	if info.UpdateAvailable {
		_, info.Staged = updater.GetStagedUpdate(s.opts.Paths, info.Latest)
	}
	if errors.Is(opCtx.Err(), context.Canceled) {
		s.finishUpdateOp(opID, updateStateCancelled, info.SignatureVerified, false, opCtx.Err())
		writeJSONError(w, http.StatusConflict, "update check cancelled")
		return
	}

	s.updateMu.Lock()
	stillActive := s.updateOp.status.OperationID == opID && s.updateOp.status.State == updateStateChecking && opCtx.Err() == nil
	if !stillActive {
		s.updateMu.Unlock()
		writeJSONError(w, http.StatusConflict, "update check cancelled or superseded")
		return
	}
	cp := info
	s.latestUpdate = &cp
	s.updateOp.status.Version = info.Latest
	s.updateOp.status.SignatureVerified = info.SignatureVerified
	s.updateMu.Unlock()

	if info.Status == "error" {
		s.finishUpdateOp(opID, updateStateFailed, info.SignatureVerified, false, errors.New(info.Error))
	} else {
		s.finishUpdateOp(opID, updateStateCompleted, info.SignatureVerified, false, nil)
	}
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

	if cached == nil {
		if req.AssetURL != "" || req.ChecksumURL != "" {
			if !isTrustedGitHubURL(req.AssetURL) || !isTrustedGitHubURL(req.ChecksumURL) {
				return updater.UpdateInfo{}, fmt.Errorf("untrusted update URL host")
			}
		}
		return updater.UpdateInfo{}, fmt.Errorf("no server-verified update available; run update check first")
	}
	if cached.Status != "ok" || !cached.SignatureVerified || !cached.UpdateAvailable || len(cached.ManifestRaw) == 0 || cached.ManifestSig == "" {
		return updater.UpdateInfo{}, fmt.Errorf("no verified update available")
	}
	if req.Latest != "" && req.Latest != cached.Latest {
		return updater.UpdateInfo{}, fmt.Errorf("requested version does not match server-verified update")
	}
	if req.AssetURL != "" && req.AssetURL != cached.AssetURL {
		return updater.UpdateInfo{}, fmt.Errorf("untrusted asset_url")
	}
	if req.ChecksumURL != "" && req.ChecksumURL != cached.ChecksumURL {
		return updater.UpdateInfo{}, fmt.Errorf("untrusted checksum_url")
	}
	if req.ExpectedSHA256 != "" && !strings.EqualFold(req.ExpectedSHA256, cached.ExpectedSHA256) {
		return updater.UpdateInfo{}, fmt.Errorf("untrusted expected_sha256")
	}
	if req.ManifestSig != "" && req.ManifestSig != cached.ManifestSig {
		return updater.UpdateInfo{}, fmt.Errorf("untrusted manifest_sig")
	}
	return *cached, nil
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
	opID, opCtx, ok := s.tryBeginUpdateOp(updateStateDownloading, info.Latest)
	if !ok {
		writeJSONError(w, http.StatusConflict, "another update operation is already in progress")
		return
	}
	s.updateMu.Lock()
	if s.updateOp.status.OperationID == opID {
		s.updateOp.status.SignatureVerified = info.SignatureVerified
	}
	stOut := s.updateOp.status
	s.updateMu.Unlock()

	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}

	if !s.tryAdmitBG() {
		s.finishUpdateOp(opID, updateStateCancelled, info.SignatureVerified, false, errors.New("server shutting down"))
		writeJSONError(w, http.StatusConflict, "server shutting down")
		return
	}
	go func() {
		defer s.bgWG.Done()
		_, err := updater.StageUpdateWithProgress(opCtx, s.opts.Paths, info, proxyCfg, s.opts.UpdatePublicKeys, func(stage string, downloaded, total int64) {
			s.updateOpProgress(opID, stage, downloaded, total)
		})
		if s.bgCtx != nil && s.bgCtx.Err() != nil {
			s.finishUpdateOp(opID, updateStateCancelled, info.SignatureVerified, false, s.bgCtx.Err())
			return
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(opCtx.Err(), context.Canceled) {
				s.finishUpdateOp(opID, updateStateCancelled, info.SignatureVerified, false, err)
				return
			}
			s.finishUpdateOp(opID, updateStateFailed, info.SignatureVerified, false, err)
			return
		}
		s.finishUpdateOp(opID, updateStateCompleted, true, true, nil)
	}()

	writeJSON(w, http.StatusAccepted, stOut)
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

	opID := fmt.Sprintf("upd-%d", time.Now().UnixNano())
	if err := s.opCoord.TryReserveRestart(opID, s.busyOperationReason); err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	opCtx, ok := s.tryBeginUpdateOpWithID(opID, updateStateValidating, info.Latest)
	if !ok {
		s.opCoord.ReleaseRestartReservation(opID)
		writeJSONError(w, http.StatusConflict, "another update operation is already in progress")
		return
	}
	restarting := s.opts.RestartCh != nil
	restartHandedOff := false
	if restarting {
		if !s.tryAdmitBG() {
			s.opCoord.ReleaseRestartReservation(opID)
			s.finishUpdateOp(opID, updateStateFailed, info.SignatureVerified, false, fmt.Errorf("server is shutting down"))
			writeJSONError(w, http.StatusConflict, "server is shutting down")
			return
		}
		defer func() {
			if !restartHandedOff {
				s.bgWG.Done()
			}
		}()
	}

	exe := s.opts.ExePath
	if exe == "" {
		exe, _ = os.Executable()
	}
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}

	if err := updater.InstallStagedOrDownload(opCtx, s.opts.Paths, updater.ApplyOptions{
		Paths:             s.opts.Paths,
		AssetURL:          info.AssetURL,
		ChecksumURL:       info.ChecksumURL,
		AssetName:         info.AssetName,
		CurrentExe:        exe,
		TargetVersion:     info.Latest,
		Channel:           info.Channel,
		ExpectedSHA256:    info.ExpectedSHA256,
		ExpectedSizeBytes: info.SizeBytes,
		Format:            info.Format,
		ManifestRaw:       info.ManifestRaw,
		ManifestSig:       info.ManifestSig,
		PublicKeys:        s.opts.UpdatePublicKeys,
		Proxy:             proxyCfg,
		RunSelfTest:       true,
		SelfTestFn:        s.opts.UpdateSelfTestFn,
		ProgressFn: func(stage string, downloaded, total int64) {
			s.updateOpProgress(opID, stage, downloaded, total)
		},
	}, info.Latest); err != nil {
		s.opCoord.ReleaseRestartReservation(opID)
		s.finishUpdateOp(opID, updateStateFailed, info.SignatureVerified, false, err)
		writeJSONError(w, http.StatusInternalServerError, s.sanitizeUpdateErr(err))
		return
	}

	if restarting && opCtx.Err() == nil {
		s.updateMu.Lock()
		if s.updateOp.status.OperationID == opID {
			s.updateOp.status.SHA256Verified = true
			s.updateOp.status.SignatureVerified = true
			s.updateOp.status.Percent = 100
		}
		s.updateMu.Unlock()
		s.updateOpProgress(opID, updateStateRestartPending, 0, 0)

		handlerDone := make(chan struct{})
		defer close(handlerDone)
		restartHandedOff = true
		go func() {
			defer s.bgWG.Done()
			select {
			case <-handlerDone:
			case <-s.bgCtx.Done():
				return
			}
			s.updateOpProgress(opID, updateStateRestarting, 0, 0)
			select {
			case s.opts.RestartCh <- struct{}{}:
			case <-s.bgCtx.Done():
			}
		}()

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"installed":    true,
			"restarting":   true,
			"operation_id": opID,
			"state":        updateStateRestartPending,
		})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		return
	}

	s.opCoord.ReleaseRestartReservation(opID)
	s.finishUpdateOp(opID, updateStateCompleted, true, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"installed":    true,
		"restarting":   false,
		"operation_id": opID,
		"state":        updateStateCompleted,
	})
}
