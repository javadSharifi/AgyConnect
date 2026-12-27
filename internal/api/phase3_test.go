package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
)

func seedSignedStagedUpdate(t *testing.T, srv *Server, paths *config.Paths, version string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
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
	newBin := append(hdr, []byte("phase3-binary")...)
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
		Version:       version,
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]updater.ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       "https://github.com/javadSharifi/AgyConnect/releases/download/" + version + "/agyconnect",
				SizeBytes: int64(len(newBin)),
				SHA256:    sumHex,
				Format:    "bin",
			},
		},
	}
	rawRel, _ := json.Marshal(relManifest)
	sigRel := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawRel))
	sm := updater.StageManifest{
		Version:      version,
		AssetURL:     "https://github.com/javadSharifi/AgyConnect/releases/download/" + version + "/agyconnect",
		BinarySHA256: sumHex,
		StagedPath:   stagedBin,
		ManifestRaw:  rawRel,
		ManifestSig:  sigRel,
	}
	smBytes, _ := json.Marshal(sm)
	if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), smBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	srv.opts.UpdatePublicKeys = []ed25519.PublicKey{pub}
	srv.updateMu.Lock()
	srv.latestUpdate = &updater.UpdateInfo{
		Status:            "ok",
		Current:           "v2.0.0",
		Latest:            version,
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
	srv.updateMu.Unlock()
}

func doAuthedReq(t *testing.T, method, url, token, body string) *http.Response {
	t.Helper()
	var rBody *strings.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	} else {
		rBody = strings.NewReader("")
	}
	req, err := http.NewRequest(method, url, rBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Agy-Token", token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestPhase3_ConcurrentUpdateRequestsRejected(t *testing.T) {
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
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]

	opID, _, ok := srv.tryBeginUpdateOp(updateStateDownloading, "v9.9.9")
	if !ok || opID == "" {
		t.Fatal("expected tryBeginUpdateOp to succeed from idle")
	}

	// Second concurrent check, stage, or apply must return 409 Conflict.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/update/check", `{}`},
		{"/api/update/apply", `{"latest":"v9.9.9"}`},
	} {
		// Seed latestUpdate for apply test
		if tc.path == "/api/update/apply" {
			seedSignedStagedUpdate(t, srv, paths, "v9.9.9")
		}
		resp := doAuthedReq(t, http.MethodPost, base+tc.path, srv.Token(), tc.body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("%s during active op = %d, want 409", tc.path, resp.StatusCode)
		}
	}
	srv.finishUpdateOp(opID, updateStateCompleted, true, true, nil)
}

func TestPhase3_OperationCoordinatorConflictsAndReservation(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(targetExe, []byte("old"), 0o755)
	restartCh := make(chan struct{}, 1)

	srv, err := NewServer(Options{
		Paths:            paths,
		ListenAddr:       "127.0.0.1:0",
		ExePath:          targetExe,
		RestartCh:        restartCh,
		UpdateSelfTestFn: func(context.Context, string, string) error { return nil },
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
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]
	seedSignedStagedUpdate(t, srv, paths, "v9.9.9")

	// 1. Active VPN op blocks /api/update/apply with 409
	relVPN, err := srv.opCoord.BeginOp(opKindVPN)
	if err != nil {
		t.Fatal(err)
	}
	resp := doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply during VPN op = %d, want 409", resp.StatusCode)
	}
	relVPN()

	// 2. Active VPN scan blocks /api/update/apply with 409
	relScan, err := srv.opCoord.BeginOp(opKindVPNScan)
	if err != nil {
		t.Fatal(err)
	}
	resp = doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply during VPN scan = %d, want 409", resp.StatusCode)
	}
	relScan()

	// 3. Active Xray install blocks /api/update/apply with 409
	relXray, err := srv.opCoord.BeginOp(opKindXrayInstall)
	if err != nil {
		t.Fatal(err)
	}
	resp = doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply during Xray install = %d, want 409", resp.StatusCode)
	}
	relXray()

	// 4. Active account op blocks /api/update/apply with 409
	relAcct, err := srv.opCoord.BeginOp(opKindAccount)
	if err != nil {
		t.Fatal(err)
	}
	resp = doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply during account op = %d, want 409", resp.StatusCode)
	}
	relAcct()

	// 5. After /api/update/apply acquires restart reservation, new VPN/Xray/Account ops return 409
	resp = doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	var applyOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&applyOut)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || applyOut["state"] != updateStateRestartPending {
		t.Fatalf("apply failed: status=%d out=%+v", resp.StatusCode, applyOut)
	}
	// Verify installed_path is NOT exposed
	if _, hasPath := applyOut["installed_path"]; hasPath {
		t.Fatal("apply response must not expose installed_path")
	}

	for _, blockedPath := range []string{
		"/api/vpn/disconnect",
		"/api/xray/install",
		"/api/accounts/switch",
	} {
		rBlocked := doAuthedReq(t, http.MethodPost, base+blockedPath, srv.Token(), `{}`)
		_ = rBlocked.Body.Close()
		if rBlocked.StatusCode != http.StatusConflict {
			t.Fatalf("%s after restart reservation = %d, want 409", blockedPath, rBlocked.StatusCode)
		}
	}
}

func TestPhase3_CancellationStatesAndSanitization(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
		ExePath:    "/secret/local/path/agyconnect",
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
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]

	// Allowed cancel states: checking, downloading, staging
	for _, allowedState := range []string{updateStateChecking, updateStateDownloading, updateStateStaging} {
		_, opCtx, ok := srv.tryBeginUpdateOp(allowedState, "v9.9.9")
		if !ok {
			t.Fatalf("tryBeginUpdateOp(%s) failed", allowedState)
		}
		resp := doAuthedReq(t, http.MethodPost, base+"/api/update/cancel", srv.Token(), "")
		var st updateOpStatus
		_ = json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || st.State != updateStateCancelled {
			t.Fatalf("cancel in %s = %d (state=%s), want 200 cancelled", allowedState, resp.StatusCode, st.State)
		}
		if opCtx.Err() == nil {
			t.Fatalf("expected context to be cancelled for state %s", allowedState)
		}
	}

	// Forbidden cancel states: validating, applying, restart_pending, restarting, idle, completed, failed, cancelled
	for _, forbiddenState := range []string{
		updateStateValidating,
		updateStateApplying,
		updateStateRestartPending,
		updateStateRestarting,
		updateStateIdle,
		updateStateCompleted,
		updateStateFailed,
		updateStateCancelled,
	} {
		srv.updateMu.Lock()
		srv.updateOp = updateOpRecord{status: updateOpStatus{OperationID: "test-op", State: forbiddenState}}
		srv.updateMu.Unlock()

		resp := doAuthedReq(t, http.MethodPost, base+"/api/update/cancel", srv.Token(), "")
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("cancel in %s = %d, want 409", forbiddenState, resp.StatusCode)
		}
	}

	// Status sanitization: never expose BaseDir, ExePath, or token
	opID, _, _ := srv.tryBeginUpdateOp(updateStateChecking, "v9.9.9")
	srv.finishUpdateOp(opID, updateStateFailed, false, false, errors.New("failed at "+paths.BaseDir+" and /secret/local/path/agyconnect with "+srv.Token()))
	stResp := doAuthedReq(t, http.MethodGet, base+"/api/update/status", srv.Token(), "")
	var stBody updateOpStatus
	_ = json.NewDecoder(stResp.Body).Decode(&stBody)
	_ = stResp.Body.Close()
	if strings.Contains(stBody.Error, paths.BaseDir) || strings.Contains(stBody.Error, "/secret/local/path/agyconnect") || strings.Contains(stBody.Error, srv.Token()) {
		t.Fatalf("status error leaked sensitive path/token: %q", stBody.Error)
	}
}

func TestPhase3_AsyncStage202AndShutdownDuringStaging(t *testing.T) {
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
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]
	seedSignedStagedUpdate(t, srv, paths, "v9.9.9")

	// Stage returns 202 Accepted immediately
	resp := doAuthedReq(t, http.MethodPost, base+"/api/update/stage", srv.Token(), `{"latest":"v9.9.9"}`)
	var st updateOpStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || st.OperationID == "" {
		t.Fatalf("/api/update/stage = %d (%+v), want 202", resp.StatusCode, st)
	}

	// Immediate Server.Close must cancel and wait cleanly for background staging goroutine without panic/race
	shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Close(shCtx); err != nil {
		t.Fatalf("srv.Close during staging failed: %v", err)
	}
}

func TestPhase3_RestartReservationRaceStress(t *testing.T) {
	coord := newOpCoordinator()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if rel, err := coord.BeginOp(opKindVPN); err == nil {
				time.Sleep(time.Millisecond)
				rel()
			}
			if err := coord.TryReserveRestart("op-race", nil); err == nil {
				// While reserved, BeginOp must fail
				if _, bErr := coord.BeginOp(opKindAccount); !errors.Is(bErr, errRestartReserved) {
					t.Errorf("BeginOp succeeded while restart reserved: %v", bErr)
				}
				coord.ReleaseRestartReservation("op-race")
			}
		}(i)
	}
	wg.Wait()
}

func TestPhase3_ConcurrentBGAdmissionRaceWithClose(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		paths, _ := config.ResolvePaths(t.TempDir())
		srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if _, err := srv.Start(ctx); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if srv.tryAdmitBG() {
					time.Sleep(time.Millisecond)
					srv.bgWG.Done()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Close(shCtx)
		}()
		wg.Wait()

		if srv.tryAdmitBG() {
			srv.bgWG.Done()
			t.Fatal("tryAdmitBG must return false after Server.Close")
		}
	}
}

func TestPhase3_UpdateCheckCancellationAndSupersedeDoesNotOverwrite(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	srv, err := NewServer(Options{Paths: paths, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	// Simulate an older check that gets cancelled and superseded by a newer check.
	oldOpID, oldCtx, ok := srv.tryBeginUpdateOp(updateStateChecking, "")
	if !ok {
		t.Fatal("tryBeginUpdateOp failed")
	}
	// Cancel old op (simulating /api/update/cancel)
	srv.finishUpdateOp(oldOpID, updateStateCancelled, false, false, context.Canceled)

	// Start and complete a newer check with v3.0.0
	newOpID, _, ok := srv.tryBeginUpdateOp(updateStateChecking, "")
	if !ok {
		t.Fatal("new tryBeginUpdateOp failed")
	}
	srv.updateMu.Lock()
	srv.latestUpdate = &updater.UpdateInfo{Status: "ok", Latest: "v3.0.0", SignatureVerified: true}
	srv.updateMu.Unlock()
	srv.finishUpdateOp(newOpID, updateStateCompleted, true, false, nil)

	// Now verify the old check's commit guard rejects updating latestUpdate
	srv.updateMu.Lock()
	stillActive := srv.updateOp.status.OperationID == oldOpID && srv.updateOp.status.State == updateStateChecking && oldCtx.Err() == nil
	srv.updateMu.Unlock()
	if stillActive {
		t.Fatal("cancelled/superseded check must not be considered active")
	}
	srv.updateMu.Lock()
	gotLatest := srv.latestUpdate.Latest
	srv.updateMu.Unlock()
	if gotLatest != "v3.0.0" {
		t.Fatalf("latestUpdate = %q, want v3.0.0", gotLatest)
	}
}

func TestPhase3_FailedReservationPreservesTerminalStateAndApplyStateOrder(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(targetExe, []byte("old"), 0o755)
	restartCh := make(chan struct{}, 1)

	var seenStates []string
	var seenMu sync.Mutex
	var srv *Server

	srv, err := NewServer(Options{
		Paths:      paths,
		ListenAddr: "127.0.0.1:0",
		ExePath:    targetExe,
		RestartCh:  restartCh,
		UpdateSelfTestFn: func(context.Context, string, string) error {
			seenMu.Lock()
			seenStates = append(seenStates, srv.getUpdateOpStatus().State)
			seenMu.Unlock()
			return nil
		},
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
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]
	seedSignedStagedUpdate(t, srv, paths, "v9.9.9")

	// Set a prior terminal "completed" state (e.g. from staging)
	opPrev, _, _ := srv.tryBeginUpdateOp(updateStateDownloading, "v9.9.9")
	srv.finishUpdateOp(opPrev, updateStateCompleted, true, true, nil)

	// Hold a VPN op so TryReserveRestart fails with 409
	relVPN, _ := srv.opCoord.BeginOp(opKindVPN)
	resp := doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply during VPN op = %d, want 409", resp.StatusCode)
	}
	relVPN()

	// Previous terminal "completed" state must be preserved
	if st := srv.getUpdateOpStatus(); st.State != updateStateCompleted || st.OperationID != opPrev {
		t.Fatalf("failed reservation clobbered previous terminal state: %+v", st)
	}

	// Now apply without conflict: SelfTestFn must observe "validating" (NOT "applying")
	resp2 := doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("apply = %d, want 200", resp2.StatusCode)
	}
	seenMu.Lock()
	if len(seenStates) != 1 || seenStates[0] != updateStateValidating {
		t.Fatalf("SelfTestFn observed states %v, want [%s]", seenStates, updateStateValidating)
	}
	seenMu.Unlock()

	select {
	case <-restartCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected RestartCh to be signaled after handler completion")
	}
}

func TestPhase3_RestartHandoffCleanShutdown(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(targetExe, []byte("old"), 0o755)
	// Unbuffered RestartCh to simulate slow consumer when Server.Close runs concurrently
	restartCh := make(chan struct{})

	srv, err := NewServer(Options{
		Paths:            paths,
		ListenAddr:       "127.0.0.1:0",
		ExePath:          targetExe,
		RestartCh:        restartCh,
		UpdateSelfTestFn: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Split(strings.Split(rawURL, "/#")[0], "/?")[0]
	seedSignedStagedUpdate(t, srv, paths, "v9.9.9")

	resp := doAuthedReq(t, http.MethodPost, base+"/api/update/apply", srv.Token(), `{"latest":"v9.9.9"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply = %d, want 200", resp.StatusCode)
	}

	// Server.Close must unblock and wait cleanly for the tracked restart handoff goroutine.
	shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Close(shCtx); err != nil {
		t.Fatalf("srv.Close failed: %v", err)
	}
}
