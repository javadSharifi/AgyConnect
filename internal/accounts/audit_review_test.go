package accounts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReviewPersist(t *testing.T) {
	checkMixedProfileQuota(t, false)
}

func checkMixedProfileQuota(t *testing.T, bulk bool) {
	t.Helper()
	kr := &memKeyring{available: true}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	// Save Account B cleanly first so B is a known owner.
	profB := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "acct-b",
		Email:         "b@example.com",
		Fingerprint:   sha256Hex("rt-b"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "b@example.com",
				"access_token":  "tok-b",
				"refresh_token": "rt-b",
				"expiry":        now.Add(50 * time.Minute).Format(time.RFC3339),
			}),
		},
	}
	if err := mgr.saveProfile(profB); err != nil {
		t.Fatal(err)
	}
	// Pre-existing legacy mixed profile for Account A containing Account B's fresher CLI token.
	profA := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "acct-a",
		Email:         "a@example.com",
		Fingerprint:   sha256Hex("rt-a"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "a@example.com",
				"access_token":  "tok-a",
				"refresh_token": "rt-a",
				"expiry":        now.Add(10 * time.Minute).Format(time.RFC3339),
			}),
			Files: map[string]string{
				"cliToken": encodeTestKeyring(t, map[string]any{
					"email":         "b@example.com",
					"access_token":  "tok-b",
					"refresh_token": "rt-b",
					"expiry":        now.Add(50 * time.Minute).Format(time.RFC3339),
				}),
			},
		},
	}
	if err := mgr.saveProfile(profA); err != nil {
		t.Fatal(err)
	}

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pct := 0.15
		if r.Header.Get("Authorization") == "Bearer tok-b" {
			pct = 0.95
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
					"remainingFraction": pct,
					"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       cloudSrv.Client(),
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	var snap *QuotaSnapshot
	if bulk {
		_, list, err := mgr.RefreshAllQuotas(ctx, qc)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.Name == "acct-a" {
				snap = a.Quota
			}
		}
	} else {
		var err error
		snap, err = mgr.RefreshAccountQuota(ctx, qc, "acct-a")
		if err != nil {
			t.Fatal(err)
		}
	}
	if snap == nil || len(snap.Groups) != 1 || len(snap.Groups[0].Buckets) == 0 || snap.Groups[0].Buckets[0].RemainingPercent != 15 {
		t.Fatalf("expected Account A's 15%% quota (ignoring foreign cliToken B), got %+v", snap)
	}

	fresh, err := mgr.loadProfile("acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.State.Files["cliToken"] != "" {
		t.Error("foreign CLI token persisted after refresh")
	}
	res, err := mgr.SwitchAccount(ctx, "acct-a", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.PostLaunchVerified || res.Status != SwitchStatusVerified {
		t.Fatalf("expected verified switch after stripping foreign cliToken, got %+v", res)
	}
	if liveCLI := mgr.CaptureLiveState().Files["cliToken"]; liveCLI != "" {
		t.Fatalf("stripped foreign cliToken was installed live: %q", liveCLI)
	}
}

func TestReviewOpaque(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	// Account B has no separate saved profile.
	// Pre-existing legacy mixed profile for Account A containing Account B's fresher opaque CLI token.
	profA := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "acct-a",
		Email:         "a@example.com",
		Fingerprint:   sha256Hex("rt-a"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "a@example.com",
				"access_token":  "tok-a",
				"refresh_token": "rt-a",
				"expiry":        now.Add(10 * time.Minute).Format(time.RFC3339),
			}),
			Files: map[string]string{
				"cliToken": encodeTestKeyring(t, map[string]any{
					"access_token":  "tok-b",
					"refresh_token": "rt-b",
					"expiry":        now.Add(50 * time.Minute).Format(time.RFC3339),
				}),
			},
		},
	}
	if err := mgr.saveProfile(profA); err != nil {
		t.Fatal(err)
	}

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pct := 0.15
		if r.Header.Get("Authorization") == "Bearer tok-b" {
			pct = 0.95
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
					"remainingFraction": pct,
					"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       cloudSrv.Client(),
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	snap, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Error != "" || len(snap.Groups) != 1 || len(snap.Groups[0].Buckets) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 15 {
		t.Fatalf("expected Account A's 15%% quota with no error (ignoring foreign cliToken B), got %+v", snap)
	}
}

func TestReviewExpired(t *testing.T) {
	kr := &memKeyring{available: true, secret: `{"email":"a@example.com","access_token":"expired","expiry":"2020-01-01T00:00:00Z"}`}
	mgr, _, _ := setupTestEnv(t, kr)
	ctx := context.Background()
	if _, err := mgr.SaveCurrentAccount(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	kr.secret = makeCredJSON("b@example.com", "fake")
	before := kr.secret
	res, err := mgr.SwitchAccount(ctx, "a", true, false)
	if err == nil || !strings.Contains(err.Error(), "expired sign-in credentials") || res != nil {
		t.Fatalf("expected expired sign-in error, got res=%+v err=%v", res, err)
	}
	if kr.secret != before || mgr.App.(*mockApp).quits != 0 {
		t.Fatalf("expired switch disturbed live session: secret=%q quits=%d", kr.secret, mgr.App.(*mockApp).quits)
	}
}
