package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	if err := os.WriteFile(targetExe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var hdr []byte
	switch runtime.GOOS {
	case "windows":
		hdr = []byte{'M', 'Z', 0x90, 0x00}
	case "darwin":
		hdr = []byte{0xcf, 0xfa, 0xed, 0xfe}
	default:
		hdr = []byte{0x7f, 'E', 'L', 'F'}
	}
	newBin := append(hdr, []byte("new-binary")...)
	stagedDir := filepath.Join(paths.BaseDir, "staged_update")
	stagedBin := filepath.Join(stagedDir, "agyconnect")
	if err := config.AtomicWriteFile(stagedBin, newBin, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(newBin)
	sumHex := hex.EncodeToString(sum[:])

	relManifest := updater.ReleaseManifest{
		SchemaVersion: 1,
		Channel:       updater.ChannelStable,
		Version:       "v9.9.9",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]updater.ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/agyconnect",
				SizeBytes: int64(len(newBin)),
				SHA256:    sumHex,
				Format:    "bin",
			},
		},
	}
	rawRel, _ := json.Marshal(relManifest)
	sigRel := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawRel))
	sm := updater.StageManifest{
		Version:      "v9.9.9",
		AssetURL:     "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/agyconnect",
		BinarySHA256: sumHex,
		StagedPath:   stagedBin,
		ManifestRaw:  rawRel,
		ManifestSig:  sigRel,
	}
	manifestBytes, _ := json.Marshal(sm)
	if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	restartCh := make(chan struct{}, 1)
	srv, err := NewServer(Options{
		Paths:            paths,
		ListenAddr:       "127.0.0.1:0",
		ExePath:          targetExe,
		RestartCh:        restartCh,
		UpdatePublicKeys: []ed25519.PublicKey{pub},
		UpdateSelfTestFn: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.latestUpdate = &updater.UpdateInfo{
		Status:            "ok",
		Current:           "v2.0.0",
		Latest:            "v9.9.9",
		Channel:           updater.ChannelStable,
		AssetURL:          sm.AssetURL,
		ExpectedSHA256:    sumHex,
		SizeBytes:         int64(len(newBin)),
		Format:            "bin",
		ManifestRaw:       rawRel,
		ManifestSig:       sigRel,
		SignatureVerified: true,
		UpdateAvailable:   true,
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
	if err != nil || !bytes.Equal(gotBin, newBin) {
		t.Fatalf("targetExe content = %q (err=%v), want %q", string(gotBin), err, string(newBin))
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

func TestServerVerifyReady_SuccessAndFailure(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.VerifyReady(ctx, 2*time.Second); err != nil {
		t.Fatalf("VerifyReady on live server failed: %v", err)
	}
	if err := srv.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.VerifyReady(ctx, 300*time.Millisecond); err == nil {
		t.Fatal("expected VerifyReady to fail after server Close")
	}
}

func TestHandleUpdateApply_RejectsWithoutServerCheckAndMismatches(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(targetExe, []byte("old-binary"), 0o755)

	// Even with a valid signed staged_update.json on disk, /api/update/apply must fail 403
	// if /api/update/check has not established a trusted server-side latestUpdate.
	stagedDir := filepath.Join(paths.BaseDir, "staged_update")
	stagedBin := filepath.Join(stagedDir, "agyconnect")
	newBin := []byte{0x7f, 'E', 'L', 'F', 'n', 'e', 'w'}
	_ = config.AtomicWriteFile(stagedBin, newBin, 0o755)
	sum := sha256.Sum256(newBin)
	sumHex := hex.EncodeToString(sum[:])
	relManifest := updater.ReleaseManifest{
		SchemaVersion: 1,
		Channel:       updater.ChannelStable,
		Version:       "v9.9.9",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]updater.ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/agyconnect",
				SizeBytes: int64(len(newBin)),
				SHA256:    sumHex,
				Format:    "bin",
			},
		},
	}
	rawRel, _ := json.Marshal(relManifest)
	sigRel := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawRel))
	smBytes, _ := json.Marshal(updater.StageManifest{
		Version:      "v9.9.9",
		AssetURL:     "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/agyconnect",
		BinarySHA256: sumHex,
		StagedPath:   stagedBin,
		ManifestRaw:  rawRel,
		ManifestSig:  sigRel,
	})
	_ = config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), smBytes, 0o600)

	srv, err := NewServer(Options{
		Paths:            paths,
		ListenAddr:       "127.0.0.1:0",
		ExePath:          targetExe,
		UpdatePublicKeys: []ed25519.PublicKey{pub},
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
	client := &http.Client{Timeout: 3 * time.Second}

	// 1. No latestUpdate -> 403 Forbidden
	req, _ := http.NewRequest(http.MethodPost, base+"/api/update/apply", strings.NewReader(`{"latest":"v9.9.9"}`))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/update/apply without check = %d, want 403", resp.StatusCode)
	}

	// 2. With latestUpdate set, mismatched version or sha256 -> 403 Forbidden
	srv.updateMu.Lock()
	srv.latestUpdate = &updater.UpdateInfo{
		Status:            "ok",
		Current:           "v2.0.0",
		Latest:            "v9.9.9",
		AssetURL:          "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/agyconnect",
		ExpectedSHA256:    sumHex,
		ManifestRaw:       rawRel,
		ManifestSig:       sigRel,
		SignatureVerified: true,
		UpdateAvailable:   true,
	}
	srv.updateMu.Unlock()

	for _, body := range []string{
		`{"latest":"v9.9.8"}`,
		`{"latest":"v9.9.9","expected_sha256":"` + strings.Repeat("0", 64) + `"}`,
		`{"latest":"v9.9.9","manifest_sig":"tampered"}`,
	} {
		req2, _ := http.NewRequest(http.MethodPost, base+"/api/update/apply", strings.NewReader(body))
		req2.Header.Set("X-Agy-Token", srv.Token())
		req2.Header.Set("Content-Type", "application/json")
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("/api/update/apply with %s = %d, want 403", body, resp2.StatusCode)
		}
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

func TestAccountsSaveAndAddFinishDoNotLeakTokens(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	paths, err := config.ResolvePaths(filepath.Join(base, "agy-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	locator := accounts.NewStoreLocator(home)
	mgr, err := accounts.NewManager(paths, locator, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	secretRefresh := "rt-secret-must-not-leak"
	cred := `{"refresh_token":"` + secretRefresh + `","email":"leaktest@example.com"}`
	if err := mgr.ApplyLiveState(accounts.LiveState{
		Files: map[string]string{
			"cliToken": cred,
		},
	}, true); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Options{
		Paths:       paths,
		AccountsMgr: mgr,
		ListenAddr:  "127.0.0.1:0",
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
	baseURL := strings.TrimRight(strings.Split(rawURL, "/?")[0], "/")

	for _, endpoint := range []string{"/api/accounts/save", "/api/accounts/add/finish"} {
		req, _ := http.NewRequest(http.MethodPost, baseURL+endpoint, strings.NewReader(`{"name":"leak-check"}`))
		req.Header.Set("X-Agy-Token", srv.Token())
		req.Header.Set("X-Agy-Requested-With", "1")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200 (%s)", endpoint, resp.StatusCode, string(bodyBytes))
		}
		body := string(bodyBytes)
		for _, forbidden := range []string{secretRefresh, `"refresh_token"`, `"keyring"`, `"dbs"`, `"app_storage"`} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("BUG-01 regression: %s leaked %s in response: %s", endpoint, forbidden, body)
			}
		}
	}
}

func TestUploadXrayBlockedInRemoteMode(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "0.0.0.0:0",
		Password:   "supersecret",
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
	baseURL := strings.TrimRight(strings.Split(rawURL, "/?")[0], "/")

	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/xray/upload", nil)
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("X-Agy-Requested-With", "1")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/xray/upload in remote mode = %d, want 403", resp.StatusCode)
	}
}

func TestRootHandlerSecurityHeaders(t *testing.T) {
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

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY, got %q", resp.Header.Get("X-Frame-Options"))
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: no-referrer, got %q", resp.Header.Get("Referrer-Policy"))
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing Content-Security-Policy header")
	}
}

func TestScanLinkNeedsXray_MultiLineAndDirectHTTP(t *testing.T) {
	if scanLinkNeedsXray("socks5://1.2.3.4:1080") {
		t.Fatal("direct socks5 should not need xray")
	}
	if scanLinkNeedsXray("http://1.2.3.4:8080") {
		t.Fatal("direct http proxy should not need xray")
	}
	if !scanLinkNeedsXray("https://sub.example.com/sub") {
		t.Fatal("https subscription URL should need xray")
	}
	if !scanLinkNeedsXray("http://sub.example.com/api/v1/sub?token=abc") {
		t.Fatal("http subscription URL with path/query should need xray")
	}

	// Verify /api/vpn/scan rejects multi-line paste containing socks5 + https subscription when xray is missing.
	paths, _ := config.ResolvePaths(t.TempDir())
	t.Setenv("PATH", "")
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
	baseURL := strings.TrimRight(strings.Split(rawURL, "/?")[0], "/")

	body := `{"mode":"paste","input":"socks5://1.2.3.4:1080\nhttps://sub.example.com/sub"}`
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/vpn/scan", strings.NewReader(body))
	req.Header.Set("X-Agy-Token", srv.Token())
	req.Header.Set("X-Agy-Requested-With", "1")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("/api/vpn/scan with multi-line subscription and no xray = %d, want 412", resp.StatusCode)
	}
}

func TestServerClose_DoesNotClobberOverwrittenUIURL(t *testing.T) {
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
	uiPath := filepath.Join(paths.BaseDir, "ui.url")
	if b, err := os.ReadFile(uiPath); err != nil || strings.TrimSpace(string(b)) != rawURL {
		t.Fatalf("expected ui.url=%q, got %q (err=%v)", rawURL, string(b), err)
	}

	// Simulate a newer instance overwriting ui.url before the old server closes.
	newerURL := "http://127.0.0.1:9999/?token=newer"
	if err := os.WriteFile(uiPath, []byte(newerURL), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(uiPath)
	if err != nil {
		t.Fatalf("ui.url should be preserved when overwritten by newer instance: %v", err)
	}
	if strings.TrimSpace(string(b)) != newerURL {
		t.Fatalf("ui.url content = %q, want %q", string(b), newerURL)
	}
}
