package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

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
	release, err := s.opCoord.BeginOp(opKindXrayInstall)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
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
	if s.remoteMode {
		writeJSONError(w, http.StatusForbidden, "xray binary upload is disabled in remote mode; use automatic install instead")
		return
	}
	release, err := s.opCoord.BeginOp(opKindXrayInstall)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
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

	const maxUploadBytes = 105 * 1024 * 1024
	tmpFile, err := os.CreateTemp("", "agy-xray-upload-*")
	if err != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: err.Error()})
		writeJSONError(w, http.StatusInternalServerError, "stage uploaded file: "+err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	written, copyErr := io.CopyN(tmpFile, file, maxUploadBytes+1)
	closeErr := tmpFile.Close()
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: copyErr.Error()})
		writeJSONError(w, http.StatusBadRequest, "read uploaded file: "+copyErr.Error())
		return
	}
	if closeErr != nil {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: closeErr.Error()})
		writeJSONError(w, http.StatusInternalServerError, "flush uploaded file: "+closeErr.Error())
		return
	}
	if written > maxUploadBytes {
		s.setXrayInstallState(xrayInstallState{Active: false, Stage: "error", Error: "uploaded file exceeds 105MB limit"})
		writeJSONError(w, http.StatusRequestEntityTooLarge, "uploaded file exceeds 105MB limit")
		return
	}

	p, err := checker.InstallXrayFromFile(s.opts.Paths, header.Filename, tmpPath)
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
