package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestRTLStatusAndConfigEndpoints(t *testing.T) {
	missingRoot := t.TempDir()
	t.Setenv("AGY_APP_PATH", filepath.Join(missingRoot, "missing.app"))
	t.Setenv("AGY_IDE_PATH", filepath.Join(missingRoot, "missing-ide"))

	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Method checks
	rec := httptest.NewRecorder()
	srv.handleRTLStatus(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/status", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/rtl/status, got %d", rec.Code)
	}

	// GET status
	rec = httptest.NewRecorder()
	srv.handleRTLStatus(rec, httptest.NewRequest(http.MethodGet, "/api/rtl/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /api/rtl/status, got %d: %s", rec.Code, rec.Body.String())
	}
	var st rtlStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Config.FontSize != "16" || st.Config.LineHeight != "1.6" {
		t.Fatalf("unexpected default config: %+v", st.Config)
	}

	// POST config with sanitization
	body := bytes.NewBufferString(`{"forceRTL":true,"autoRepatch":true,"fs":"30","lh":"1.8","faFont":"Vazirmatn;evil"}`)
	rec = httptest.NewRecorder()
	srv.handleRTLConfig(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/config", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for POST /api/rtl/config, got %d: %s", rec.Code, rec.Body.String())
	}
	var cfgResp struct {
		OK     bool `json:"ok"`
		Config struct {
			ForceRTL    bool   `json:"forceRTL"`
			AutoRepatch bool   `json:"autoRepatch"`
			FontSize    string `json:"fs"`
			LineHeight  string `json:"lh"`
			FaFont      string `json:"faFont"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode config response: %v", err)
	}
	if !cfgResp.OK || !cfgResp.Config.ForceRTL || !cfgResp.Config.AutoRepatch {
		t.Fatalf("unexpected flags in response: %+v", cfgResp)
	}
	if cfgResp.Config.FontSize != "24" || cfgResp.Config.LineHeight != "1.8" || cfgResp.Config.FaFont != "" {
		t.Fatalf("unexpected sanitized fields: %+v", cfgResp.Config)
	}
}

func TestRTLEnableDisableValidationAuthAndOpCoord(t *testing.T) {
	missingRoot := t.TempDir()
	t.Setenv("AGY_APP_PATH", filepath.Join(missingRoot, "missing.app"))
	t.Setenv("AGY_IDE_PATH", filepath.Join(missingRoot, "missing-ide"))

	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Auth middleware rejects unauthenticated calls.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rtl/enable", srv.handleRTLEnable)
	mux.HandleFunc("/api/rtl/disable", srv.handleRTLDisable)
	protected := srv.authMiddleware(mux)

	// Auth middleware rejects forbidden Host (403) and missing token on loopback Host (401).
	forbiddenRec := httptest.NewRecorder()
	protected.ServeHTTP(forbiddenRec, httptest.NewRequest(http.MethodPost, "/api/rtl/enable", bytes.NewBufferString(`{"target":"auto"}`)))
	if forbiddenRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback host, got %d", forbiddenRec.Code)
	}
	unauthReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/rtl/enable", bytes.NewBufferString(`{"target":"auto"}`))
	unauthRec := httptest.NewRecorder()
	protected.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth token, got %d", unauthRec.Code)
	}

	// Invalid target -> 400 on both enable and disable.
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
	}{
		{"enable", srv.handleRTLEnable},
		{"disable", srv.handleRTLDisable},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/"+tc.name, bytes.NewBufferString(`{"target":"desktop"}`)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s invalid target = %d, want 400 (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Restart reservation blocks enable, disable, and config with 409.
	if err := srv.opCoord.TryReserveRestart("upd-test", srv.busyOperationReason); err != nil {
		t.Fatalf("TryReserveRestart: %v", err)
	}
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		body string
	}{
		{"enable", srv.handleRTLEnable, `{"target":"auto"}`},
		{"disable", srv.handleRTLDisable, `{"target":"auto"}`},
		{"config", srv.handleRTLConfig, `{"forceRTL":true}`},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/"+tc.name, bytes.NewBufferString(tc.body)))
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s during restart reservation = %d, want 409 (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}
	srv.opCoord.ReleaseRestartReservation("upd-test")

	// Remote mode blocks enable, disable, and config with 403.
	srv.remoteMode = true
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		body string
	}{
		{"enable", srv.handleRTLEnable, `{"target":"auto"}`},
		{"disable", srv.handleRTLDisable, `{"target":"auto"}`},
		{"config", srv.handleRTLConfig, `{"forceRTL":true}`},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/"+tc.name, bytes.NewBufferString(tc.body)))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s in remoteMode = %d, want 403", tc.name, rec.Code)
		}
	}
	srv.remoteMode = false

	// auto_repatch is not persisted when Enable fails.
	rec := httptest.NewRecorder()
	srv.handleRTLEnable(rec, httptest.NewRequest(http.MethodPost, "/api/rtl/enable", bytes.NewBufferString(`{"target":"app","auto_repatch":true}`)))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when target missing, got %d (%s)", rec.Code, rec.Body.String())
	}
	stRec := httptest.NewRecorder()
	srv.handleRTLStatus(stRec, httptest.NewRequest(http.MethodGet, "/api/rtl/status", nil))
	var st rtlStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Config.AutoRepatch {
		t.Fatalf("expected autoRepatch to stay false after failed Enable")
	}

	// opKindRTL blocks TryReserveRestart.
	release, err := srv.opCoord.BeginOp(opKindRTL)
	if err != nil {
		t.Fatalf("BeginOp(opKindRTL): %v", err)
	}
	if err := srv.opCoord.TryReserveRestart("upd-2", srv.busyOperationReason); err == nil {
		t.Fatalf("expected TryReserveRestart to fail while opKindRTL is active")
	}
	release()

	// Concurrent config writes do not lose distinct fields under rtlOpMu.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r := httptest.NewRecorder()
		srv.handleRTLConfig(r, httptest.NewRequest(http.MethodPost, "/api/rtl/config", bytes.NewBufferString(`{"forceRTL":true}`)))
	}()
	go func() {
		defer wg.Done()
		r := httptest.NewRecorder()
		srv.handleRTLConfig(r, httptest.NewRequest(http.MethodPost, "/api/rtl/config", bytes.NewBufferString(`{"fs":"20"}`)))
	}()
	wg.Wait()
	stRec2 := httptest.NewRecorder()
	srv.handleRTLStatus(stRec2, httptest.NewRequest(http.MethodGet, "/api/rtl/status", nil))
	var st2 rtlStatusResponse
	if err := json.Unmarshal(stRec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode status2: %v", err)
	}
	if !st2.Config.ForceRTL || st2.Config.FontSize != "20" {
		t.Fatalf("concurrent config update lost field: %+v", st2.Config)
	}
}
