package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type scriptableApp struct {
	mockApp
	onRelaunch func() error
}

func (a *scriptableApp) Relaunch(attach bool) error {
	a.mu.Lock()
	fn := a.onRelaunch
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return a.mockApp.Relaunch(attach)
}

func TestComprehensive_ActiveQuotaRereadsRenewedLiveToken(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	expired := encodeTestKeyring(t, map[string]any{
		"email":         "active@example.com",
		"access_token":  "old-access",
		"refresh_token": "rt-active",
		"client_id":     "cid-test",
		"expiry":        now.Add(-time.Hour).Format(time.RFC3339),
	})
	fresh := encodeTestKeyring(t, map[string]any{
		"email":         "active@example.com",
		"access_token":  "app-renewed-access",
		"refresh_token": "rt-active",
		"client_id":     "cid-test",
		"expiry":        now.Add(time.Hour).Format(time.RFC3339),
	})
	if err := kr.Write(expired); err != nil {
		t.Fatal(err)
	}
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "active@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	prof, err := mgr.SaveCurrentAccount(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	// Make profile snapshot hold expired token while live store gets renewed by Antigravity on re-read.
	var oauthCalls atomic.Int32
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer app-renewed-access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{map[string]any{
				"buckets": []any{map[string]any{
					"bucketId":          "gemini-weekly",
					"window":            "weekly",
					"remainingFraction": 0.64,
					"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer cloudSrv.Close()

	// Renew live keyring just before the re-read callback runs (simulating Antigravity renewing in background).
	qc := &QuotaClient{
		HTTP:                       cloudSrv.Client(),
		OAuthURL:                   cloudSrv.URL + "/oauth",
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	filter := quotaAccountFilter{
		Email:       prof.Email,
		Fingerprint: prof.Fingerprint,
		RereadLive: func() (LiveState, bool) {
			_ = kr.Write(fresh)
			st, err := mgr.CaptureLiveStateWithErrors()
			return st, err == nil
		},
	}
	state := prof.State
	snap, updated := qc.fetchQuotaWithRefreshAccount(ctx, &state, false, filter, func() (string, string, bool, error) {
		oauthCalls.Add(1)
		return "", "", false, errQuotaRefreshDeferred
	})
	if updated {
		t.Fatal("expected updated=false when using live re-read token")
	}
	if oauthCalls.Load() != 0 {
		t.Fatalf("expected 0 OAuth refresh calls, got %d", oauthCalls.Load())
	}
	if snap.Error != "" || len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 64 {
		t.Fatalf("expected 64%% quota from re-read live token, got %+v", snap)
	}
}

func TestComprehensive_SwitchPostLaunchStates(t *testing.T) {
	t.Run("launch_failed", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		mgr.App = &mockApp{running: false, failRelaunch: true}
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "rt-t")
		if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
			t.Fatal(err)
		}
		res, err := mgr.SwitchAccount(ctx, "target", true, true)
		if err != nil {
			t.Fatalf("expected structured launch_failed result, got err=%v", err)
		}
		if res.Status != SwitchStatusLaunchFailed || !res.CredentialsVerified || res.AppStarted || res.PostLaunchVerified || res.Warning == "" {
			t.Fatalf("unexpected launch_failed result: %+v", res)
		}
	})

	t.Run("app_exited_immediately", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		app := &scriptableApp{}
		app.onRelaunch = func() error {
			// Pretends launch succeeded but process is NOT running afterwards.
			app.mu.Lock()
			app.running = false
			app.relaunches++
			app.mu.Unlock()
			return nil
		}
		mgr.App = app
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "rt-t")
		if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
			t.Fatal(err)
		}
		res, err := mgr.SwitchAccount(ctx, "target", true, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.Status != SwitchStatusAppExited || res.AppStarted || res.PostLaunchVerified || res.Restarted {
			t.Fatalf("unexpected app_exited result: %+v", res)
		}
	})

	t.Run("post_launch_identity_mismatch", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		app := &scriptableApp{}
		app.onRelaunch = func() error {
			// App launches but restores the previous account over the live stores!
			seedLiveCreds(t, mgr, dbPath, appPath, "wrong@example.com", "rt-wrong")
			app.mu.Lock()
			app.running = true
			app.relaunches++
			app.mu.Unlock()
			return nil
		}
		mgr.App = app
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "rt-t")
		if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
			t.Fatal(err)
		}
		res, err := mgr.SwitchAccount(ctx, "target", true, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.Status != SwitchStatusPostLaunchMismatch || !res.AppStarted || res.PostLaunchVerified || res.Warning == "" {
			t.Fatalf("unexpected post_launch_mismatch result: %+v", res)
		}
	})

	t.Run("no_restart_stays_stopped", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		app := &mockApp{running: false}
		mgr.App = app
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "rt-t")
		if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
			t.Fatal(err)
		}
		res, err := mgr.SwitchAccount(ctx, "target", false, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.Status != SwitchStatusCredentialsInstalled || res.Restarted || res.LaunchRequested || app.relaunches != 0 {
			t.Fatalf("unexpected no-restart result: %+v relaunches=%d", res, app.relaunches)
		}
	})
}

func TestComprehensive_OpaqueTokensKnownVsUnknownOwner(t *testing.T) {
	owners := map[string]string{
		sha256Hex("rt-a"): "a@example.com",
		sha256Hex("rt-b"): "b@example.com",
	}
	opaqueA := `{"access_token":"at-a","refresh_token":"rt-a"}`
	opaqueB := `{"access_token":"at-b","refresh_token":"rt-b"}`
	opaqueUnknown := `{"access_token":"at-u","refresh_token":"rt-unknown"}`

	if !isTokenOwnerMatch(opaqueA, "a@example.com", sha256Hex("rt-a"), owners) {
		t.Fatal("expected known opaque token A to match account A")
	}
	if isTokenOwnerMatch(opaqueB, "a@example.com", sha256Hex("rt-a"), owners) {
		t.Fatal("expected known opaque token B to be rejected for account A")
	}
	if isTokenOwnerMatch(opaqueUnknown, "a@example.com", sha256Hex("rt-a"), owners) {
		t.Fatal("expected unknown opaque token to be rejected when email is known and ownership cannot be established")
	}
}

func TestComprehensive_UnavailablePoolsAndMissingFields(t *testing.T) {
	now := time.Now().UTC()
	// Claude/GPT models without quotaInfo should report unavailable_pools, NOT synthetic 100%.
	models := map[string]any{
		"models": map[string]any{
			"claude-sonnet-4": map[string]any{},
		},
	}
	groups, unavailable := mergeModelFallbacksWithUnavailable(nil, models, now)
	if len(groups) != 0 {
		t.Fatalf("expected no groups when quotaInfo is missing, got %+v", groups)
	}
	if len(unavailable) != 1 || unavailable[0] != poolThirdParty {
		t.Fatalf("expected third_party in unavailable pools, got %+v", unavailable)
	}

	// Missing both remainingFraction and resetTime must be skipped (not treated as 0% exhausted).
	summary := map[string]any{
		"groups": []any{map[string]any{
			"buckets": []any{
				map[string]any{"bucketId": "gemini-5h", "window": "5h"},
				map[string]any{"bucketId": "gemini-weekly", "window": "weekly", "resetTime": now.Add(24 * time.Hour).Format(time.RFC3339)},
				map[string]any{"bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 0.5, "disabled": true, "resetTime": now.Add(24 * time.Hour).Format(time.RFC3339)},
			},
		}},
	}
	parsed := parseQuotaGroupsFromSummary(summary, now)
	if len(parsed) != 1 || parsed[0].ID != poolGemini || len(parsed[0].Buckets) != 1 {
		t.Fatalf("expected only gemini-weekly (protobuf omitted 0.0), got %+v", parsed)
	}
	if parsed[0].Buckets[0].RemainingPercent != 0 {
		t.Fatalf("expected 0%% for omitted remainingFraction with resetTime, got %+v", parsed[0].Buckets[0])
	}
}

func TestComprehensive_DeletedAccountNotRecreatedByLateQuota(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := kr.Write(encodeTestKeyring(t, map[string]any{
		"email":         "del@example.com",
		"access_token":  "valid-del-tok",
		"refresh_token": "rt-del",
		"client_id":     "cid-test",
		"expiry":        time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})); err != nil {
		t.Fatal(err)
	}
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "del@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "to-delete"); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-del"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{map[string]any{
				"buckets": []any{map[string]any{
					"bucketId":          "gemini-weekly",
					"window":            "weekly",
					"remainingFraction": 0.55,
					"resetTime":         time.Now().Add(24 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer srv.Close()

	qc := &QuotaClient{
		HTTP:                       srv.Client(),
		CloudCodeURL:               srv.URL + "/v1internal:",
		GCPCloudURL:                srv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	done := make(chan error, 1)
	go func() {
		_, err := mgr.RefreshAccountQuota(ctx, qc, "to-delete")
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("quota request did not enter server")
	}
	if err := mgr.DeleteAccount("to-delete"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("expected deleted profile ignored cleanly, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgr.Paths.AccountsDir(), "to-delete.json")); !os.IsNotExist(err) {
		t.Fatalf("deleted account was resurrected by late quota response!")
	}
}

func TestComprehensive_StateRevisionMonotonicAcrossManagers(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr1, dbPath, appPath := setupTestEnv(t, kr)
	mgr2, err := NewManager(mgr1.Paths, mgr1.Locator, kr, &mockApp{running: false})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	seedLiveCreds(t, mgr1, dbPath, appPath, "a@example.com", "rt-a")
	p1, err := mgr1.SaveCurrentAccount(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if p1.StateRevision == 0 || mgr2.ReadStateRevision() != p1.StateRevision {
		t.Fatalf("expected revision visible across managers: p1=%d mgr2=%d", p1.StateRevision, mgr2.ReadStateRevision())
	}

	seedLiveCreds(t, mgr2, dbPath, appPath, "b@example.com", "rt-b")
	p2, err := mgr2.SaveCurrentAccount(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if p2.StateRevision <= p1.StateRevision {
		t.Fatalf("expected monotonic revision increase: p1=%d p2=%d", p1.StateRevision, p2.StateRevision)
	}
}

func TestComprehensive_MixedSavedProfileSanitizedOnQuotaRefresh(t *testing.T) {
	checkMixedProfileQuota(t, true)
}

func TestComprehensive_ActiveQuotaRereadsRenewedLiveTokenEndToEnd(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	oldTok := encodeTestKeyring(t, map[string]any{
		"email":         "active@example.com",
		"access_token":  "old-access",
		"refresh_token": "rt-active",
		"client_id":     "cid-test",
		"expiry":        now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	freshTok := encodeTestKeyring(t, map[string]any{
		"email":         "active@example.com",
		"access_token":  "app-renewed-access",
		"refresh_token": "rt-active",
		"client_id":     "cid-test",
		"expiry":        now.Add(time.Hour).Format(time.RFC3339),
	})
	if err := kr.Write(oldTok); err != nil {
		t.Fatal(err)
	}
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "active@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "active"); err != nil {
		t.Fatal(err)
	}

	var oauthCalls atomic.Int32
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth" {
			oauthCalls.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") == "Bearer old-access" {
			// Simulate Antigravity renewing the live keyring right as the old token is rejected.
			_ = kr.Write(freshTok)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer app-renewed-access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{map[string]any{
				"buckets": []any{map[string]any{
					"bucketId":          "gemini-weekly",
					"window":            "weekly",
					"remainingFraction": 0.64,
					"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       cloudSrv.Client(),
		OAuthURL:                   cloudSrv.URL + "/oauth",
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	snap, err := mgr.RefreshAccountQuota(ctx, qc, "active")
	if err != nil {
		t.Fatal(err)
	}
	if oauthCalls.Load() != 0 {
		t.Fatalf("expected 0 OAuth refresh calls, got %d", oauthCalls.Load())
	}
	if snap.Error != "" || len(snap.Groups) != 1 || len(snap.Groups[0].Buckets) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 64 {
		t.Fatalf("expected 64%% quota from end-to-end live reread, got %+v", snap)
	}
}

func TestRegression_SavedPrimaryExistsChecksAllDesktopStores(t *testing.T) {
	t.Run("sqlite unsaved blocks switch", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		ctx := context.Background()

		seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
		if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
			t.Fatal(err)
		}
		unsavedDB := makeCredJSON("b@example.com", "rt-b")
		if err := WriteDBAuth(dbPath, map[string]string{"antigravityUnifiedStateSync.oauthToken": unsavedDB}, true); err != nil {
			t.Fatal(err)
		}
		live, err := mgr.CaptureLiveStateWithErrors()
		if err != nil {
			t.Fatal(err)
		}
		if mgr.savedPrimaryExists(live) {
			t.Fatal("expected savedPrimaryExists=false when sqlite holds unsaved desktop login B")
		}
		app := &mockApp{running: true}
		mgr.App = app
		if _, err := mgr.SwitchAccount(ctx, "acct-a", true, false); err == nil {
			t.Fatal("expected SwitchAccount to stop and preserve unsaved sqlite login B")
		}
		after := mgr.CaptureLiveState()
		if got := lookupMapCaseOrLogical(after.DBs, dbPath, logicalDBKey(dbPath))["antigravityUnifiedStateSync.oauthToken"]; got != unsavedDB {
			t.Fatalf("unsaved sqlite login B was wiped: got %q", got)
		}
	})

	t.Run("standalone unsaved blocks switch", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		ctx := context.Background()

		seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
		if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
			t.Fatal(err)
		}
		st := mgr.CaptureLiveState()
		if st.Files == nil {
			st.Files = map[string]string{}
		}
		st.Files["standaloneToken"] = makeCredJSON("b@example.com", "rt-b")
		if err := mgr.ApplyLiveState(st, true); err != nil {
			t.Fatal(err)
		}
		if mgr.savedPrimaryExists(st) {
			t.Fatal("expected savedPrimaryExists=false when standaloneToken holds unsaved desktop login B")
		}
	})

	t.Run("superseded legacy keyring ignored under unified keyring", func(t *testing.T) {
		kr := &dualMemKeyring{memKeyring: memKeyring{available: true}}
		mgr, _, appPath := setupTestEnv(t, kr)
		ctx := context.Background()

		uniA := makeCredJSON("a@example.com", "rt-a")
		if err := kr.WriteUnified(uniA); err != nil {
			t.Fatal(err)
		}
		if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "a@example.com"}, true); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
			t.Fatal(err)
		}
		if err := kr.Write(makeCredJSON("b@example.com", "rt-b")); err != nil {
			t.Fatal(err)
		}
		live, err := mgr.CaptureLiveStateWithErrors()
		if err != nil {
			t.Fatal(err)
		}
		if !mgr.savedPrimaryExists(live) {
			t.Fatal("expected legacy keyring superseded by unified keyring to be ignored")
		}
	})
}

func TestRegression_ResolveSessionIdentitySecondaryOpaqueDesktop(t *testing.T) {
	const wantMsg = "cannot confirm desktop ownership from the available credentials"
	knownA := makeCredJSON("a@example.com", "rt-a")
	opaqueB := `{"refresh_token":"opaque-unknown-b"}`
	profA := &Profile{Name: "a", Email: "a@example.com", Fingerprint: sha256Hex("rt-a"), State: LiveState{Keyring: knownA}}

	cases := []struct {
		name     string
		state    LiveState
		profiles []*Profile
	}{
		{
			name: "no profiles keyring known sqlite opaque",
			state: LiveState{
				Keyring: knownA,
				DBs:     map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": opaqueB}},
			},
		},
		{
			name: "with profile keyring known sqlite opaque",
			state: LiveState{
				Keyring: knownA,
				DBs:     map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": opaqueB}},
			},
			profiles: []*Profile{profA},
		},
		{
			name: "no profiles keyring opaque sqlite known",
			state: LiveState{
				Keyring: opaqueB,
				DBs:     map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": knownA}},
			},
		},
		{
			name: "with profile standalone known sqlite opaque",
			state: LiveState{
				Files: map[string]string{"standaloneToken": knownA},
				DBs:   map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": opaqueB}},
			},
			profiles: []*Profile{profA},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, conflict := resolveSessionIdentity(tc.state, tc.profiles)
			if conflict == nil || !conflict.UnresolvedDesktop || !strings.Contains(conflict.Error(), wantMsg) {
				t.Fatalf("expected conflict containing %q with UnresolvedDesktop=true, got %+v", wantMsg, conflict)
			}
		})
	}
}

func TestRegression_InactiveEmaillessRotationPersistsQuota(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("active@example.com", "rt-active")}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx := context.Background()
	now := time.Now().UTC()

	// Email-less inactive profile with expired access token so OAuth rotates rt-1 -> rt-2.
	prof := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "emailless",
		Email:         "",
		Fingerprint:   sha256Hex("rt-1"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"access_token":  "expired-1",
				"refresh_token": "rt-1",
				"client_id":     "cid-test",
				"expiry":        now.Add(-time.Hour).Format(time.RFC3339),
			}),
		},
	}
	if err := mgr.saveProfile(prof); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-2",
				"refresh_token": "rt-2",
				"expires_in":    3600,
			})
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []any{map[string]any{
					"buckets": []any{map[string]any{
						"bucketId":          "gemini-weekly",
						"window":            "weekly",
						"remainingFraction": 0.42,
						"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
					}},
				}},
			})
		}
	}))
	defer srv.Close()

	qc := &QuotaClient{
		HTTP:                       srv.Client(),
		OAuthURL:                   srv.URL + "/oauth",
		CloudCodeURL:               srv.URL + "/v1internal:",
		GCPCloudURL:                srv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	snap, err := mgr.RefreshAccountQuota(ctx, qc, "emailless")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Error != "" || len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 42 {
		t.Fatalf("expected 42%% quota, got %+v", snap)
	}
	saved, err := mgr.loadProfile("emailless")
	if err != nil {
		t.Fatal(err)
	}
	if DecodeTokenPayload(saved.State.Keyring)["refresh_token"] != "rt-2" {
		t.Fatalf("expected rotated rt-2 saved, got %+v", DecodeTokenPayload(saved.State.Keyring))
	}
	if saved.Quota == nil || len(saved.Quota.Groups) != 1 || saved.Quota.Groups[0].Buckets[0].RemainingPercent != 42 {
		t.Fatalf("fresh quota was discarded after email-less rotation: %+v", saved.Quota)
	}
}

type failingReadKeyring struct {
	memKeyring
	failRead error
}

func (f *failingReadKeyring) Read() (string, error) {
	if f.failRead != nil {
		return "", f.failRead
	}
	return f.memKeyring.Read()
}

func TestRegression_RefreshAccountQuotaFailsClosedOnUnreadableLive(t *testing.T) {
	kr := &failingReadKeyring{
		memKeyring: memKeyring{available: true},
		failRead:   errors.New("keyring locked"),
	}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx := context.Background()
	now := time.Now().UTC()

	prof := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "acct-a",
		Email:         "a@example.com",
		Fingerprint:   sha256Hex("rt-1"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "a@example.com",
				"access_token":  "expired-1",
				"refresh_token": "rt-1",
				"client_id":     "cid-test",
				"expiry":        now.Add(-time.Hour).Format(time.RFC3339),
			}),
		},
	}
	if err := mgr.saveProfile(prof); err != nil {
		t.Fatal(err)
	}

	var oauthCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oauthCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fresh-2", "refresh_token": "rt-2", "expires_in": 3600})
	}))
	defer srv.Close()

	qc := &QuotaClient{
		HTTP:                       srv.Client(),
		OAuthURL:                   srv.URL + "/oauth",
		CloudCodeURL:               srv.URL + "/v1internal:",
		GCPCloudURL:                srv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	if _, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a"); err == nil {
		t.Fatal("expected RefreshAccountQuota to fail closed when keyring cannot be read")
	}
	if oauthCalls.Load() != 0 {
		t.Fatalf("expected 0 OAuth calls when live store unreadable, got %d", oauthCalls.Load())
	}
	saved, err := mgr.loadProfile("acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if DecodeTokenPayload(saved.State.Keyring)["refresh_token"] != "rt-1" {
		t.Fatalf("expected rt-1 untouched on disk, got %+v", DecodeTokenPayload(saved.State.Keyring))
	}
}

func TestRegression_ForcedOAuthRefreshAllowsShorterOrMissingExpiry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expiresIn int
	}{
		{name: "shorter expiry", expiresIn: 1800},
		{name: "missing expiry", expiresIn: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := &memKeyring{available: true}
			mgr, _, _ := setupTestEnv(t, kr)
			mgr.App = &mockApp{running: false}
			ctx := context.Background()
			now := time.Now().UTC()

			oldCred := encodeTestKeyring(t, map[string]any{
				"email":         "a@example.com",
				"access_token":  "revoked-early",
				"refresh_token": "rt-same",
				"client_id":     "cid-test",
				"expiry":        now.Add(2 * time.Hour).Format(time.RFC3339),
			})
			if err := kr.Write(oldCred); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
				t.Fatal(err)
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth" {
					resp := map[string]any{"access_token": "fresh-after-401"}
					if tc.expiresIn > 0 {
						resp["expires_in"] = tc.expiresIn
					}
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
				if r.Header.Get("Authorization") == "Bearer revoked-early" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
					_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"groups": []any{map[string]any{
						"buckets": []any{map[string]any{
							"bucketId":          "gemini-weekly",
							"window":            "weekly",
							"remainingFraction": 0.71,
							"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
						}},
					}},
				})
			}))
			defer srv.Close()

			qc := &QuotaClient{
				HTTP:                       srv.Client(),
				OAuthURL:                   srv.URL + "/oauth",
				CloudCodeURL:               srv.URL + "/v1internal:",
				GCPCloudURL:                srv.URL + "/v1internal:",
				DisableLocalOAuthDiscovery: true,
			}
			snap, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a")
			if err != nil {
				t.Fatal(err)
			}
			if snap.Error != "" || len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 71 {
				t.Fatalf("unexpected quota: %+v", snap)
			}
			saved, err := mgr.loadProfile("acct-a")
			if err != nil {
				t.Fatal(err)
			}
			if got := DecodeTokenPayload(saved.State.Keyring)["access_token"]; got != "fresh-after-401" {
				t.Fatalf("forced OAuth refresh was rejected as stale: got access_token=%v", got)
			}
		})
	}
}

func TestRegression_AccessOnlyDoesNotOverwriteRefreshToken(t *testing.T) {
	saved := `{"email":"a@example.com","refresh_token":"rt-1","access_token":"old","expiry":"2020-01-01T00:00:00Z"}`
	accessOnly := `{"email":"a@example.com","access_token":"new-only","expiry":"2099-01-01T00:00:00Z"}`
	p := &Profile{Email: "a@example.com", State: LiveState{Keyring: saved}}

	if !staleCredential(p, saved, accessOnly) {
		t.Fatal("expected access-only token to be treated as stale against non-superseded refresh_token")
	}
	if staleCredential(p, saved, "") {
		t.Fatal("expected empty store not to be treated as stale (must not resurrect cleared slot)")
	}
	if _, rejected := reconcileCredentials(p, LiveState{Keyring: accessOnly}); !rejected {
		t.Fatal("expected reconcileCredentials to reject access-only overwriting primary refresh_token")
	}
	pSuperseded := &Profile{
		Email:                "a@example.com",
		SupersededRefreshFPs: []string{sha256Hex("rt-1")},
		State:                LiveState{Keyring: saved},
	}
	if staleCredential(pSuperseded, saved, accessOnly) {
		t.Fatal("expected superseded refresh_token not to block incoming access-only token")
	}
}

func TestRegression_CachedQuotaReturnedOnErrorAndConflict(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	prof, err := mgr.SaveCurrentAccount(ctx, "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	cached := &QuotaSnapshot{
		ObservedAt: now.Add(-time.Minute).Format(time.RFC3339),
		Groups: []QuotaGroup{{
			ID:      "gemini",
			Name:    "Gemini",
			Buckets: []QuotaBucket{{ID: "gemini-weekly", Window: "weekly", RemainingPercent: 55}},
		}},
	}
	prof.Quota = cached
	if err := mgr.saveProfile(prof); err != nil {
		t.Fatal(err)
	}

	// Case 1: RefreshAccountQuota transient error returns cached quota snapshot matching disk.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	qc := &QuotaClient{
		HTTP:                       errSrv.Client(),
		OAuthURL:                   errSrv.URL + "/oauth",
		CloudCodeURL:               errSrv.URL + "/v1internal:",
		GCPCloudURL:                errSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	snap, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Cached || snap.Error != "" || snap.RefreshError == "" || len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 55 {
		t.Fatalf("expected returned snapshot to match cached disk quota on error, got %+v", snap)
	}

	// Case 2: saveQuotaConflict returns cached quota snapshot with IdentityConflict=true.
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "b@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	cSnap, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if !cSnap.Cached || !cSnap.IdentityConflict || cSnap.Error != "" || cSnap.RefreshError == "" || len(cSnap.Groups) != 1 {
		t.Fatalf("expected returned snapshot to match cached disk quota on conflict, got %+v", cSnap)
	}
}

func TestRegression_SwitchLoginExpiredLegacyKeyringWithValidDBOrStandalone(t *testing.T) {
	expiredKR := `{"email":"a@example.com","access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`
	now := time.Now()
	stDB := LiveState{
		Keyring: expiredKR,
		DBs:     map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": makeCredJSON("a@example.com", "rt-db")}},
	}
	if switchLoginExpired(stDB, now) {
		t.Fatal("expired legacy keyring masked valid DB refresh token")
	}
	stStandalone := LiveState{
		Keyring: expiredKR,
		Files:   map[string]string{"standaloneToken": makeCredJSON("a@example.com", "rt-standalone")},
	}
	if switchLoginExpired(stStandalone, now) {
		t.Fatal("expired legacy keyring masked valid standaloneToken refresh token")
	}
	stUnified := LiveState{
		UnifiedKeyring: expiredKR,
		DBs:            map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": makeCredJSON("a@example.com", "rt-db")}},
	}
	if !switchLoginExpired(stUnified, now) {
		t.Fatal("expected expired authoritative unified keyring to report expired")
	}
}

func TestRegression_LowFixes(t *testing.T) {
	t.Run("verifyLiveStateAgainst rejects opaque unknown cliToken", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
		prof, err := mgr.SaveCurrentAccount(ctx, "acct-a")
		if err != nil {
			t.Fatal(err)
		}
		cliPath := mgr.Locator.TokenFilePaths()["cliToken"]
		if err := os.MkdirAll(filepath.Dir(cliPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cliPath, []byte(`{"refresh_token":"opaque-foreign-cli"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := mgr.verifyLiveStateAgainst(&prof.State, prof.Email, prof.Fingerprint); err == nil {
			t.Fatal("expected verifyLiveStateAgainst to reject opaque unknown cliToken")
		}
	})

	t.Run("filter.Saved fallback keeps newer live secondary token", func(t *testing.T) {
		now := time.Now().UTC()
		live := LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "a@example.com",
				"access_token":  "expired-live",
				"refresh_token": "rt-a",
				"expiry":        now.Add(-time.Hour).Format(time.RFC3339),
			}),
			Files: map[string]string{
				"cliToken": encodeTestKeyring(t, map[string]any{
					"email":         "a@example.com",
					"access_token":  "newer-cli",
					"refresh_token": "rt-cli-2",
					"expiry":        now.Add(2 * time.Hour).Format(time.RFC3339),
				}),
			},
		}
		saved := &Profile{
			Email:       "a@example.com",
			Fingerprint: sha256Hex("rt-a"),
			State: LiveState{
				Keyring: encodeTestKeyring(t, map[string]any{
					"email":         "a@example.com",
					"access_token":  "saved-access",
					"refresh_token": "rt-a",
					"expiry":        now.Add(time.Hour).Format(time.RFC3339),
				}),
				Files: map[string]string{
					"cliToken": encodeTestKeyring(t, map[string]any{
						"email":         "a@example.com",
						"access_token":  "older-cli",
						"refresh_token": "rt-cli-1",
						"expiry":        now.Add(10 * time.Minute).Format(time.RFC3339),
					}),
				},
			},
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer saved-access" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
				_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []any{map[string]any{
					"buckets": []any{map[string]any{
						"bucketId":          "gemini-weekly",
						"window":            "weekly",
						"remainingFraction": 0.5,
						"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
					}},
				}},
			})
		}))
		defer srv.Close()
		qc := &QuotaClient{
			HTTP:                       srv.Client(),
			OAuthURL:                   srv.URL + "/oauth",
			CloudCodeURL:               srv.URL + "/v1internal:",
			GCPCloudURL:                srv.URL + "/v1internal:",
			DisableLocalOAuthDiscovery: true,
		}
		state := live
		snap, _ := qc.fetchQuotaWithRefreshAccount(context.Background(), &state, false, quotaAccountFilter{
			Email:       saved.Email,
			Fingerprint: saved.Fingerprint,
			Saved:       saved,
		}, func() (string, string, bool, error) {
			return "", "", false, errQuotaRefreshDeferred
		})
		if snap.Error != "" {
			t.Fatalf("unexpected error: %v", snap.Error)
		}
		if got := DecodeTokenPayload(state.Files["cliToken"])["refresh_token"]; got != "rt-cli-2" {
			t.Fatalf("filter.Saved overwrote newer live cliToken: got %v", got)
		}
	})

	t.Run("reconcileCredentialsMode uses knownOwners for opaque secondary token", func(t *testing.T) {
		savedCLI := `{"refresh_token":"opaque-owned-cli","access_token":"cli-at","expiry":"2099-01-01T00:00:00Z"}`
		staleCLI := `{"refresh_token":"opaque-old-cli","access_token":"old-at","expiry":"2020-01-01T00:00:00Z"}`
		p := &Profile{
			Email:                "a@example.com",
			Fingerprint:          sha256Hex("rt-a"),
			SupersededRefreshFPs: []string{sha256Hex("opaque-old-cli")},
			State: LiveState{
				Keyring: makeCredJSON("a@example.com", "rt-a"),
				Files:   map[string]string{"cliToken": savedCLI},
			},
		}
		owners := map[string]string{sha256Hex("opaque-owned-cli"): "a@example.com"}
		incoming := LiveState{
			Keyring: makeCredJSON("a@example.com", "rt-a"),
			Files:   map[string]string{"cliToken": staleCLI},
		}
		merged, rejected := reconcileCredentialsMode(p, incoming, owners, false)
		if rejected || merged.Files["cliToken"] != savedCLI {
			t.Fatalf("expected known-owner opaque secondary token preserved, rejected=%v got=%q", rejected, merged.Files["cliToken"])
		}
	})

	t.Run("saveStateAsProfileLocked updates preferred profile when updateExisting and empty name", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
		if _, err := mgr.SaveCurrentAccount(ctx, "first"); err != nil {
			t.Fatal(err)
		}
		seedLiveCreds(t, mgr, dbPath, appPath, "b@example.com", "rt-b")
		if _, err := mgr.SaveCurrentAccount(ctx, "second"); err != nil {
			t.Fatal(err)
		}
		if err := mgr.clearPreferredActiveProfile(); err != nil {
			t.Fatal(err)
		}
		stA := LiveState{Keyring: makeCredJSON("a@example.com", "rt-a")}
		updated, err := mgr.saveStateAsProfileLocked(stA, "", true)
		if err != nil {
			t.Fatal(err)
		}
		if got := mgr.readPreferredActiveProfile(); got != updated.Name {
			t.Fatalf("expected preferred active profile %q, got %q", updated.Name, got)
		}
	})

	t.Run("DoctorAccounts reports loadAllProfiles error", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, _, _ := setupTestEnv(t, kr)
		// Replace accounts dir with a regular file so os.ReadDir fails.
		accDir := mgr.Paths.AccountsDir()
		if err := os.RemoveAll(accDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(accDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(accDir, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := mgr.DoctorAccounts()
		if err != nil {
			t.Fatal(err)
		}
		if rep.Healthy || len(rep.Conflicts) == 0 || !strings.Contains(rep.Conflicts[0], "failed to read saved profiles") {
			t.Fatalf("expected unhealthy doctor report describing profile read error, got %+v", rep)
		}
	})

	t.Run("SwitchAccount releases lock before PostLaunchVerifyDelay", func(t *testing.T) {
		kr := &memKeyring{available: true}
		mgr, dbPath, appPath := setupTestEnv(t, kr)
		mgr.PostLaunchVerifyDelay = 250 * time.Millisecond
		ctx := context.Background()
		seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
		if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
			t.Fatal(err)
		}
		relaunched := make(chan struct{})
		app := &scriptableApp{}
		app.onRelaunch = func() error {
			app.mu.Lock()
			app.running = true
			app.relaunches++
			app.mu.Unlock()
			close(relaunched)
			return nil
		}
		mgr.App = app
		done := make(chan error, 1)
		go func() {
			_, err := mgr.SwitchAccount(ctx, "acct-a", true, false)
			done <- err
		}()
		<-relaunched
		time.Sleep(15 * time.Millisecond)
		// AutoSaveActiveAccount uses a 50ms lock timeout; it must succeed during the 250ms delay.
		action, _, err := mgr.AutoSaveActiveAccount(ctx)
		if err != nil || action == "skipped" {
			t.Fatalf("expected switch lock released before PostLaunchVerifyDelay, got action=%q err=%v", action, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
