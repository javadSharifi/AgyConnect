package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func seedDummyXray(t *testing.T, paths *config.Paths) {
	t.Helper()
	name := "xray"
	if runtime.GOOS == "windows" {
		name = "xray.exe"
	}
	if err := config.AtomicWriteFile(filepath.Join(paths.XrayBinDir(), name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestLoopbackAuthTokenAndCookie(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	client := &http.Client{Timeout: 3 * time.Second}

	// Without token -> 401
	resp, err := client.Get(base + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/status = %d, want 401", resp.StatusCode)
	}

	// With X-Agy-Token -> 200 JSON
	req, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	req.Header.Set("X-Agy-Token", srv.Token())
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /api/status = %d, want 200", resp.StatusCode)
	}

	// Visiting GET /?token=<tok> serves HTML without setting a host-wide cookie on 127.0.0.1.
	jar, _ := cookiejar.New(nil)
	jarClient := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	resp, err = jarClient.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBytes), "AgyConnect") {
		t.Fatalf("GET /?token= failed: %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("expected no session cookie set on 127.0.0.1, got %+v", resp.Cookies())
	}

	// Without X-Agy-Token, /api/status remains unauthorized (origin-isolated via sessionStorage in browser).
	resp, err = jarClient.Get(base + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie-less /api/status = %d, want 401", resp.StatusCode)
	}
}

func TestRemoteListenPasswordEnforcement(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())

	// Non-loopback without password -> error
	if _, err := NewServer(Options{Paths: paths, ListenAddr: "0.0.0.0:0"}); err == nil {
		t.Fatal("expected error for non-loopback listen without password")
	}

	// Non-loopback with password -> Basic Auth enforced
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "0.0.0.0:0", Password: "secret-vps-password"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	// Connect via 127.0.0.1:<port>
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	_, portPart, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + portPart
	client := &http.Client{Timeout: 3 * time.Second}

	// Wrong password -> 401
	req, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	req.SetBasicAuth("admin", "wrong")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", resp.StatusCode)
	}

	// Correct password -> 200
	req, _ = http.NewRequest(http.MethodGet, base+"/api/status", nil)
	req.SetBasicAuth("admin", "secret-vps-password")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid Basic Auth = %d, want 200", resp.StatusCode)
	}
}

func TestOverlappingScanConflict(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	seedDummyXray(t, paths)
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	srv.scanJob.mu.Lock()
	srv.scanJob.State = "running"
	srv.scanJob.mu.Unlock()

	base := strings.Split(rawURL, "/?")[0]
	req, _ := http.NewRequest(http.MethodPost, base+"/api/vpn/scan", strings.NewReader(`{"mode":"paste","input":"socks5://127.0.0.1:1080"}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("overlapping scan status = %d, want 409", resp.StatusCode)
	}
}

func TestWizardScanDefaults(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	seedDummyXray(t, paths)
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	client := &http.Client{Timeout: 3 * time.Second}

	// Start a wizard scan with invalid input so it finishes quickly while recording wizard defaults.
	req, _ := http.NewRequest(http.MethodPost, base+"/api/vpn/scan", strings.NewReader(`{"mode":"paste","input":"not-a-valid-link","wizard":true}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("wizard /api/vpn/scan = %d, want 202", resp.StatusCode)
	}

	reqStatus, _ := http.NewRequest(http.MethodGet, base+"/api/vpn/scan/status", nil)
	reqStatus.Header.Set("X-Agy-Token", srv.Token())
	sResp, err := client.Do(reqStatus)
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	var statusBody map[string]any
	if err := json.NewDecoder(sResp.Body).Decode(&statusBody); err != nil {
		t.Fatal(err)
	}
	if int(statusBody["target_ok"].(float64)) != 10 {
		t.Fatalf("target_ok = %v, want 10", statusBody["target_ok"])
	}
	if int(statusBody["benchmark_top_n"].(float64)) != 3 {
		t.Fatalf("benchmark_top_n = %v, want 3", statusBody["benchmark_top_n"])
	}
}

func TestServiceEndpointsAndStatus(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	client := &http.Client{Timeout: 3 * time.Second}

	reqStatus, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	reqStatus.Header.Set("X-Agy-Token", srv.Token())
	resp, err := client.Do(reqStatus)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/status = %d, want 200", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["service"].(map[string]any); !ok {
		t.Fatalf("expected service object in /api/status, got %T", body["service"])
	}

	for _, ep := range []string{"/api/service/enable", "/api/service/disable"} {
		req, _ := http.NewRequest(http.MethodGet, base+ep, nil)
		req.Header.Set("X-Agy-Token", srv.Token())
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s = %d, want 405", ep, r.StatusCode)
		}
	}
}

func TestVPNRequiresXrayAndUpload(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	client := &http.Client{Timeout: 3 * time.Second}

	// Without xray installed, direct socks5:// scan succeeds (202), while vless:// scan and empty /api/vpn/connect return 412.
	reqDirect, _ := http.NewRequest(http.MethodPost, base+"/api/vpn/scan", strings.NewReader(`{"mode":"paste","input":"socks5://127.0.0.1:1080"}`))
	reqDirect.Header.Set("X-Agy-Token", srv.Token())
	reqDirect.Header.Set("Content-Type", "application/json")
	respDirect, err := client.Do(reqDirect)
	if err != nil {
		t.Fatal(err)
	}
	respDirect.Body.Close()
	if respDirect.StatusCode != http.StatusAccepted {
		t.Fatalf("/api/vpn/scan direct socks5 without xray = %d, want 202", respDirect.StatusCode)
	}
	// Stop the direct scan job before continuing.
	stopReq, _ := http.NewRequest(http.MethodPost, base+"/api/vpn/scan/stop", nil)
	stopReq.Header.Set("X-Agy-Token", srv.Token())
	if stopResp, err := client.Do(stopReq); err == nil {
		stopResp.Body.Close()
	}

	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/vpn/scan", `{"mode":"paste","input":"vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#test"}`},
		{"/api/vpn/connect", `{}`},
	} {
		req, _ := http.NewRequest(http.MethodPost, base+tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-Agy-Token", srv.Token())
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("%s without xray = %d, want 412", tc.path, resp.StatusCode)
		}
	}

	// Upload a raw xray binary via /api/xray/upload.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "xray")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("#!/bin/sh\nexit 0\n"))
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, base+"/api/xray/upload", &body)
	upReq.Header.Set("X-Agy-Token", srv.Token())
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := client.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/xray/upload status = %d, want 200", upResp.StatusCode)
	}
}

func TestUpdateApplySignalsRestart(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	if err := os.WriteFile(targetExe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	stagedDir := filepath.Join(paths.BaseDir, "staged_update")
	stagedBin := filepath.Join(stagedDir, "agyconnect")
	if err := config.AtomicWriteFile(stagedBin, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("new-binary"))
	manifest := `{"version":"v9.9.9","asset_url":"https://example.com/agyconnect","binary_sha256":"` + hex.EncodeToString(sum[:]) + `","staged_path":` + `"` + filepath.ToSlash(stagedBin) + `"` + `}`
	if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	restartCh := make(chan struct{}, 1)
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
		ExePath:    targetExe,
		RestartCh:  restartCh,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	req, _ := http.NewRequest(http.MethodPost, base+"/api/update/apply", strings.NewReader(`{"latest":"v9.9.9"}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/update/apply = %d, want 200", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["restarting"] != true {
		t.Fatalf("unexpected response: %+v", out)
	}
	gotBin, err := os.ReadFile(targetExe)
	if err != nil || string(gotBin) != "new-binary" {
		t.Fatalf("targetExe content = %q (err=%v), want new-binary", string(gotBin), err)
	}
	select {
	case <-restartCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected RestartCh to be signaled after /api/update/apply")
	}
}

func TestHandleUpdateApply_RejectsUntrustedURL(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	req, _ := http.NewRequest(http.MethodPost, base+"/api/update/apply", strings.NewReader(`{"latest":"v9.9.9","asset_url":"https://evil.example/bin"}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/update/apply with evil URL = %d, want 403", resp.StatusCode)
	}
}

func TestHandleInstallXray_ConflictWhenActive(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	if !srv.tryBeginXrayInstall("downloading") {
		t.Fatal("expected initial tryBeginXrayInstall to succeed")
	}
	defer srv.setXrayInstallState(xrayInstallState{Active: false})

	base := strings.Split(rawURL, "/?")[0]
	req, _ := http.NewRequest(http.MethodPost, base+"/api/xray/install", nil)
	req.Header.Set("X-Agy-Token", srv.Token())
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("/api/xray/install while active = %d, want 409", resp.StatusCode)
	}
}

func TestAuthMiddleware_RejectsCrossPortCSRF(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	base := strings.Split(rawURL, "/?")[0]
	req, _ := http.NewRequest(http.MethodPost, base+"/api/shutdown", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: srv.Token()})
	req.Header.Set("Origin", "http://127.0.0.1:3000")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-port POST with session cookie = %d, want 403", resp.StatusCode)
	}
}

func TestVPNScanRejectsEmptyPasteAndDoesNotReadLocalFile(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	seedDummyXray(t, paths)
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)
	base := strings.Split(rawURL, "/?")[0]

	req, _ := http.NewRequest(http.MethodPost, base+"/api/vpn/scan", strings.NewReader(`{"mode":"paste","input":"   "}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("X-Agy-Requested-With", "1")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty paste scan = %d, want 400", resp.StatusCode)
	}

	// Passing a local file path in paste mode must NOT read the file from disk.
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(secretFile, []byte("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#Leak"), 0o600)
	got, err := checker.LoadInputTextWithOptions(ctx, secretFile, "", secretFile, nil, "", paths, false, false)
	if err != nil {
		t.Fatalf("LoadInputTextWithOptions: %v", err)
	}
	if strings.Contains(got, "vless://") {
		t.Fatalf("expected allowFilePath=false not to read %s, got %q", secretFile, got)
	}
}
