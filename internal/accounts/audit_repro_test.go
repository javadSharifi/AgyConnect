package accounts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Bug 1: Unified Account A with stale legacy Account B (fresher expiry) must never
// fetch Account B's quota or poison Account A's saved profile.
func TestAuditRepro_Bug01_CrossAccountQuotaContamination(t *testing.T) {
	kr := &dualMemKeyring{memKeyring: memKeyring{available: true}}
	mgr, _, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx := context.Background()

	now := time.Now().UTC()
	// Account A in unified keyring: expires in 10 minutes, real quota 21%.
	uniA := encodeTestKeyring(t, map[string]any{
		"email":         "a@example.com",
		"access_token":  "tok-a",
		"refresh_token": "rt-a",
		"client_id":     "cid-test",
		"expiry":        now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	// Account B in stale legacy keyring: expires in 50 minutes, real quota 89%.
	legB := encodeTestKeyring(t, map[string]any{
		"email":         "b@example.com",
		"access_token":  "tok-b",
		"refresh_token": "rt-b",
		"client_id":     "cid-test",
		"expiry":        now.Add(50 * time.Minute).Format(time.RFC3339),
	})
	if err := kr.WriteUnified(uniA); err != nil {
		t.Fatal(err)
	}
	if err := kr.Write(legB); err != nil {
		t.Fatal(err)
	}
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "a@example.com"}, true); err != nil {
		t.Fatal(err)
	}

	// Save Account A profile cleanly.
	profA, err := mgr.SaveCurrentAccount(ctx, "acct-a")
	if err != nil {
		t.Fatalf("SaveCurrentAccount(acct-a): %v", err)
	}
	if profA.State.Keyring != "" {
		t.Fatalf("expected conflicting legacy keyring stripped on save, got %q", profA.State.Keyring)
	}

	// Simulate Account B's stale legacy keyring reappearing live while Account A is active.
	if err := kr.Write(legB); err != nil {
		t.Fatal(err)
	}

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		pct := 0.21
		if auth == "Bearer tok-b" {
			pct = 0.89
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
		case strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary"):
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
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       cloudSrv.Client(),
		OAuthURL:                   cloudSrv.URL + "/oauth",
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	snap, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a")
	if err != nil {
		t.Fatalf("RefreshAccountQuota: %v", err)
	}
	if len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 21 {
		t.Fatalf("cross-account quota contamination: got %+v, want 21%% for Account A", snap.Groups)
	}
	reloaded, err := mgr.loadProfile("acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.State.Keyring != "" {
		t.Fatalf("Account B's legacy keyring poisoned Account A's saved profile")
	}
}

// Bug 2: Mixed Desktop A + CLI B credentials must be rejected on manual SaveCurrentAccount.
func TestAuditRepro_Bug02_MixedCredentialsRejectedOnSave(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	cliPath := mgr.Locator.TokenFilePaths()["cliToken"]
	if err := os.MkdirAll(filepath.Dir(cliPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliPath, []byte(makeCredJSON("b@example.com", "rt-b")), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SaveCurrentAccount(ctx, "mixed"); err == nil {
		t.Fatal("expected SaveCurrentAccount to reject mixed Desktop A + CLI B credentials")
	}
}

// Bug 3: AutoSaveActiveAccount must not overwrite newer rotated OAuth credentials with an older snapshot.
func TestAuditRepro_Bug03_StaleAutoSaveDoesNotOverwriteRotatedCreds(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx := context.Background()

	now := time.Now().UTC()
	oldCred := encodeTestKeyring(t, map[string]any{
		"email":         "a@example.com",
		"access_token":  "old-access",
		"refresh_token": "old-refresh",
		"client_id":     "cid-test",
		"expiry":        now.Add(-30 * time.Minute).Format(time.RFC3339),
	})
	if err := kr.Write(oldCred); err != nil {
		t.Fatal(err)
	}
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "a@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
		t.Fatal(err)
	}

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "rotated-access",
			"refresh_token": "rotated-refresh",
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       oauthSrv.Client(),
		OAuthURL:                   oauthSrv.URL,
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	if _, err := mgr.RefreshAccountQuota(ctx, qc, "acct-a"); err != nil {
		t.Fatal(err)
	}
	afterRefresh, err := mgr.loadProfile("acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if DecodeTokenPayload(afterRefresh.State.Keyring)["refresh_token"] != "rotated-refresh" {
		t.Fatalf("expected rotated refresh token saved in profile, got %q", afterRefresh.State.Keyring)
	}

	// Simulate app restarting with the OLD credentials still cached in keyring.
	if err := kr.Write(oldCred); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.AutoSaveActiveAccount(ctx); err != nil {
		t.Fatal(err)
	}
	afterAutoSave, err := mgr.loadProfile("acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := DecodeTokenPayload(afterAutoSave.State.Keyring)["refresh_token"]; got != "rotated-refresh" {
		t.Fatalf("stale AutoSave overwrote rotated refresh token: got %v, want rotated-refresh", got)
	}
}

// Bug 4: Switching with restart=true must launch Antigravity even when it was initially closed.
func TestAuditRepro_Bug04_SwitchLaunchesWhenInitiallyClosed(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	app := &mockApp{running: false}
	mgr.App = app
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "rt-target")
	if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "prev@example.com", "rt-prev")
	res, err := mgr.SwitchAccount(ctx, "target", true, true)
	if err != nil {
		t.Fatalf("SwitchAccount: %v", err)
	}
	if !res.Restarted || app.relaunches != 1 {
		t.Fatalf("expected Antigravity launched when initially closed: restarted=%v relaunches=%d", res.Restarted, app.relaunches)
	}
}

// Bug 6: One conflicting active account must not block unrelated inactive account refresh.
func TestAuditRepro_Bug06_ConflictDoesNotBlockUnrelatedAccount(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: true}
	ctx := context.Background()
	now := time.Now().UTC()

	// Account A (conflicting with app_storage B)
	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	if _, err := mgr.SaveCurrentAccount(ctx, "acct-a"); err != nil {
		t.Fatal(err)
	}
	// Account C (completely unrelated, expired access token so it needs OAuth refresh)
	profC := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "acct-c",
		Email:         "c@example.com",
		Fingerprint:   sha256Hex("rt-c"),
		SavedAt:       now.Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"email":         "c@example.com",
				"access_token":  "expired-c",
				"refresh_token": "rt-c",
				"client_id":     "cid-test",
				"expiry":        now.Add(-time.Hour).Format(time.RFC3339),
			}),
		},
	}
	if err := mgr.saveProfile(profC); err != nil {
		t.Fatal(err)
	}
	// Introduce conflict between desktop A and app_storage B.
	if err := WriteAppStorageKeys(appPath, map[string]any{"agy.onboarding.lastLoginUsername": "b@example.com"}, true); err != nil {
		t.Fatal(err)
	}

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fresh-c", "expires_in": 3600})
	}))
	defer oauthSrv.Close()
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-c"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{map[string]any{
				"buckets": []any{map[string]any{
					"bucketId":          "gemini-weekly",
					"window":            "weekly",
					"remainingFraction": 0.77,
					"resetTime":         now.Add(48 * time.Hour).Format(time.RFC3339),
				}},
			}},
		})
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:                       oauthSrv.Client(),
		OAuthURL:                   oauthSrv.URL,
		CloudCodeURL:               cloudSrv.URL + "/v1internal:",
		GCPCloudURL:                cloudSrv.URL + "/v1internal:",
		DisableLocalOAuthDiscovery: true,
	}
	_, summaries, err := mgr.RefreshAllQuotas(ctx, qc)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]AccountSummary{}
	for _, s := range summaries {
		byName[s.Name] = s
	}
	if q := byName["acct-c"].Quota; q == nil || q.Error != "" || len(q.Groups) != 1 || q.Groups[0].Buckets[0].RemainingPercent != 77 {
		t.Fatalf("unrelated acct-c was blocked by acct-a/b conflict: %+v", q)
	}
	if q := byName["acct-a"].Quota; q == nil || !q.IdentityConflict || IsQuotaRefreshDeferred(q.Error) {
		t.Fatalf("conflicted acct-a should report identity conflict, not close-Antigravity deferred: %+v", q)
	}
}

// Bug 9: Claude/GPT model presence without quotaInfo must never fabricate 100% quota.
func TestAuditRepro_Bug09_NoSynthetic100PercentQuota(t *testing.T) {
	now := time.Now().UTC()
	models := map[string]any{
		"models": map[string]any{
			"claude-sonnet-4": map[string]any{},
			"gpt-oss-120b":    map[string]any{},
		},
	}
	groups := mergeModelFallbacks(nil, models, now)
	for _, g := range groups {
		for _, b := range g.Buckets {
			if b.Synthetic || b.RemainingPercent == 100 {
				t.Fatalf("fabricated synthetic quota bucket returned: %+v", b)
			}
		}
	}
}

// Bug 10: Multiple quota pools inside one summary group and missing resetTime must be handled accurately.
func TestAuditRepro_Bug10_MultiPoolGroupAndMissingResetTime(t *testing.T) {
	now := time.Now().UTC()
	summary := map[string]any{
		"groups": []any{
			map[string]any{
				"displayName": "All Pools",
				"buckets": []any{
					map[string]any{
						"bucketId":          "gemini-5h",
						"window":            "5h",
						"remainingFraction": 0.6,
						"resetTime":         now.Add(2 * time.Hour).Format(time.RFC3339),
					},
					map[string]any{
						"bucketId":          "gemini-weekly",
						"window":            "weekly",
						"remainingFraction": 0.45,
						// No resetTime — must NOT be discarded or given a fabricated resetTime!
					},
					map[string]any{
						"bucketId":          "3p-weekly",
						"window":            "weekly",
						"remainingFraction": 0.8,
						"resetTime":         now.Add(72 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
	}
	groups := parseQuotaGroupsFromSummary(summary, now)
	byID := map[string]QuotaGroup{}
	for _, g := range groups {
		byID[g.ID] = g
	}
	if _, ok := byID[poolThirdParty]; !ok {
		t.Fatalf("expected 3p-weekly bucket placed in third_party group, got %+v", groups)
	}
	gem, ok := byID[poolGemini]
	if !ok || len(gem.Buckets) != 2 {
		t.Fatalf("expected both gemini-5h and gemini-weekly (without resetTime) preserved, got %+v", gem)
	}
	for _, b := range gem.Buckets {
		if b.ID == "gemini-weekly" && b.ResetAt != "" {
			t.Fatalf("expected empty ResetAt for missing resetTime (no fabrication), got %q", b.ResetAt)
		}
	}
}

// Bug 12: Duplicate profiles for the same Google account must keep the explicitly switched profile active.
func TestAuditRepro_Bug12_DuplicateProfilesKeepSelectedActive(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "dup@example.com", "rt-dup")
	if _, err := mgr.SaveCurrentAccount(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "a2"); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(ctx, "a2", true, false); err != nil {
		t.Fatal(err)
	}
	active, list, err := mgr.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if active.ProfileName != "a2" {
		t.Fatalf("expected selected duplicate profile a2 to remain active, got %q (list=%+v)", active.ProfileName, list)
	}
}

type dualMemKeyring struct {
	memKeyring
	unified string
}

func (d *dualMemKeyring) ReadUnified() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.unified, nil
}
func (d *dualMemKeyring) WriteUnified(s string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unified = s
	return nil
}
func (d *dualMemKeyring) DeleteUnified() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unified = ""
	return nil
}
