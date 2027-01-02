package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestBypassStatusAndValidation(t *testing.T) {
	paths := &config.Paths{BaseDir: t.TempDir()}
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.bgCtx, srv.bgCancel = context.WithCancel(ctx)
	defer srv.bgCancel()

	// GET /api/bypass/status defaults to empty region.
	req := httptest.NewRequest(http.MethodGet, "/api/bypass/status", nil)
	rec := httptest.NewRecorder()
	srv.handleBypassStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if payload["region"] != "" {
		t.Fatalf("expected empty region, got %v", payload["region"])
	}
	if payload["active"] != false {
		t.Fatalf("expected active=false, got %v", payload["active"])
	}

	// POST unsupported region -> 400.
	badReq := httptest.NewRequest(http.MethodPost, "/api/bypass/set", bytes.NewBufferString(`{"region":"unknown"}`))
	badRec := httptest.NewRecorder()
	srv.handleBypassSet(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid region = %d, want 400", badRec.Code)
	}

	// POST empty region -> 200 OK.
	clrReq := httptest.NewRequest(http.MethodPost, "/api/bypass/set", bytes.NewBufferString(`{"region":""}`))
	clrRec := httptest.NewRecorder()
	srv.handleBypassSet(clrRec, clrReq)
	if clrRec.Code != http.StatusOK {
		t.Fatalf("POST clear = %d, want 200", clrRec.Code)
	}

	// Clearing is rejected with 409 while a download is active.
	srv.setBypassDownloadState(bypassDownloadState{Active: true, Region: "ir", Stage: "geoip"})
	conflictClrReq := httptest.NewRequest(http.MethodPost, "/api/bypass/set", bytes.NewBufferString(`{"region":""}`))
	conflictClrRec := httptest.NewRecorder()
	srv.handleBypassSet(conflictClrRec, conflictClrReq)
	if conflictClrRec.Code != http.StatusConflict {
		t.Fatalf("POST clear while downloading = %d, want 409", conflictClrRec.Code)
	}
	srv.setBypassDownloadState(bypassDownloadState{Stage: "idle"})

	// Download is rejected with 409 while clear is in progress, and update restart is blocked.
	if !srv.tryBeginBypassClear() {
		t.Fatalf("expected tryBeginBypassClear to succeed")
	}
	if err := srv.opCoord.TryReserveRestart("upd-bypass", srv.busyOperationReason); err == nil {
		t.Fatalf("expected TryReserveRestart to fail while bypass clear is active")
	}
	conflictDlReq := httptest.NewRequest(http.MethodPost, "/api/bypass/set", bytes.NewBufferString(`{"region":"ir"}`))
	conflictDlRec := httptest.NewRecorder()
	srv.handleBypassSet(conflictDlRec, conflictDlReq)
	if conflictDlRec.Code != http.StatusConflict {
		t.Fatalf("POST download while clearing = %d, want 409", conflictDlRec.Code)
	}
	srv.finishBypassClear(true, "")

	// Clear is rejected with 409 when restart is reserved.
	if err := srv.opCoord.TryReserveRestart("upd-bypass-2", srv.busyOperationReason); err != nil {
		t.Fatalf("TryReserveRestart: %v", err)
	}
	clrBlockedRec := httptest.NewRecorder()
	srv.handleBypassSet(clrBlockedRec, httptest.NewRequest(http.MethodPost, "/api/bypass/set", bytes.NewBufferString(`{"region":""}`)))
	if clrBlockedRec.Code != http.StatusConflict {
		t.Fatalf("POST clear during restart reservation = %d, want 409", clrBlockedRec.Code)
	}
	srv.opCoord.ReleaseRestartReservation("upd-bypass-2")

	// Cancel endpoint cancels active download context.
	cancelled := false
	srv.setBypassDownloadState(bypassDownloadState{Active: true, Region: "ir", Stage: "geoip"})
	srv.setBypassCancel(func() { cancelled = true })
	cancelRec := httptest.NewRecorder()
	srv.handleBypassCancel(cancelRec, httptest.NewRequest(http.MethodPost, "/api/bypass/cancel", nil))
	if cancelRec.Code != http.StatusOK || !cancelled {
		t.Fatalf("expected cancel endpoint to invoke cancel func, code=%d cancelled=%v", cancelRec.Code, cancelled)
	}
	srv.setBypassCancel(nil)
	srv.setBypassDownloadState(bypassDownloadState{Stage: "idle"})
}
