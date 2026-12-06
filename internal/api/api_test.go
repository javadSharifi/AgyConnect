package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

	// Visiting GET /?token=<tok> sets HttpOnly cookie and serves HTML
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

	// Cookie now authenticates /api/status
	resp, err = jarClient.Get(base + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cookie-authenticated /api/status = %d, want 200", resp.StatusCode)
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

	// Without xray installed, /api/vpn/scan and /api/vpn/connect must return 412.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/vpn/scan", `{"mode":"paste","input":"socks5://127.0.0.1:1080"}`},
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
