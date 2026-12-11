package accounts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func encodeTestKeyring(t *testing.T, obj map[string]any) string {
	t.Helper()
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return GoKeyringPrefix + base64.StdEncoding.EncodeToString(b)
}

func TestQuotaClientRefreshAndFetch(t *testing.T) {
	fixedNow := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("refresh_token") != "rt-123" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fresh-access-token",
			"expires_in":   3600,
		})
	}))
	defer oauthSrv.Close()

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cloudaicompanionProject": "proj-abc",
				"paidTier": map[string]any{
					"id":   "g1-pro-tier",
					"name": "Google AI Pro",
				},
			})
		case strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []any{
					map[string]any{
						"displayName": "Gemini",
						"buckets": []any{
							map[string]any{
								"bucketId":          "gemini-5h",
								"displayName":       "5-Hour",
								"window":            "5h",
								"remainingFraction": 0.72,
								"resetTime":         "2026-12-06T14:00:00Z",
							},
							map[string]any{
								"bucketId":    "gemini-weekly",
								"displayName": "Weekly",
								"window":      "weekly",
								// Omitted remainingFraction means 0.0 when resetTime is present.
								"resetTime": "2026-12-10T00:00:00Z",
							},
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "fetchAvailableModels"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": map[string]any{
					"claude-sonnet-4": map[string]any{
						"quotaInfo": map[string]any{
							"remainingFraction": 0.45,
							"resetTime":         "2026-12-06T13:00:00Z",
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloudSrv.Close()

	client := &QuotaClient{
		HTTP:         oauthSrv.Client(),
		OAuthURL:     oauthSrv.URL,
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
		Now:          func() time.Time { return fixedNow },
	}

	state := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token":  "expired-access",
			"refresh_token": "rt-123",
			"client_id":     "test-client-id",
			"expiry":        fixedNow.Add(-10 * time.Minute).Format(time.RFC3339),
			"email":         "user@example.com",
		}),
	}

	snap, updated := client.FetchQuotaForState(context.Background(), &state)
	if !updated {
		t.Fatalf("expected state to be updated with refreshed token")
	}
	if snap.Error != "" {
		t.Fatalf("unexpected error: %s", snap.Error)
	}
	if snap.Tier == nil || snap.Tier.Name != "Google AI Pro" || !snap.Tier.Paid {
		t.Fatalf("unexpected tier: %+v", snap.Tier)
	}
	if len(snap.Groups) != 2 {
		t.Fatalf("expected 2 groups (gemini + third_party fallback), got %d: %+v", len(snap.Groups), snap.Groups)
	}
	if snap.VerificationWarning {
		t.Fatalf("expected VerificationWarning=false when weekly bucket is present")
	}
	if snap.Groups[0].ID != poolGemini || len(snap.Groups[0].Buckets) != 2 {
		t.Fatalf("unexpected gemini group: %+v", snap.Groups[0])
	}
	if snap.Groups[0].Buckets[0].RemainingPercent != 72 {
		t.Fatalf("expected 72%%, got %d%%", snap.Groups[0].Buckets[0].RemainingPercent)
	}
	if snap.Groups[0].Buckets[1].RemainingPercent != 0 {
		t.Fatalf("expected 0%% for omitted fraction, got %d%%", snap.Groups[0].Buckets[1].RemainingPercent)
	}
	if snap.Groups[1].ID != poolThirdParty || snap.Groups[1].Buckets[0].RemainingPercent != 45 {
		t.Fatalf("unexpected third_party group: %+v", snap.Groups[1])
	}

	decoded := DecodeTokenPayload(state.Keyring)
	if decoded["access_token"] != "fresh-access-token" {
		t.Fatalf("expected refreshed access_token persisted in keyring, got %v", decoded["access_token"])
	}
}

func TestQuotaClientReauthRequired(t *testing.T) {
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	defer oauthSrv.Close()

	client := &QuotaClient{
		HTTP:     oauthSrv.Client(),
		OAuthURL: oauthSrv.URL,
	}
	state := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"refresh_token": "revoked-rt",
			"client_id":     "test-client-id",
		}),
	}
	snap, _ := client.FetchQuotaForState(context.Background(), &state)
	if !snap.ReauthReq || snap.Error == "" {
		t.Fatalf("expected ReauthReq=true and error, got %+v", snap)
	}
}

func TestQuotaClientMissingClientIDNotReauth(t *testing.T) {
	client := &QuotaClient{DisableLocalOAuthDiscovery: true}
	state := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"refresh_token": "valid-rt-without-client-id",
		}),
	}
	snap, _ := client.FetchQuotaForState(context.Background(), &state)
	if snap.ReauthReq {
		t.Fatalf("expected ReauthReq=false when client_id is unavailable, got %+v", snap)
	}
	if snap.Error == "" {
		t.Fatalf("expected error message when client_id is unavailable, got %+v", snap)
	}
}

func TestScanFileRegex(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.bin")
	wantCID := "1234567890-abc123" + ".apps.googleusercontent.com"
	wantSec := "GOCSPX-" + "AbCdEfGhIjKlMnOpQrStUvWxYz12"
	content := strings.Repeat("x", 100) + wantCID + strings.Repeat("y", 50) + wantSec
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cids, err := scanFileRegex(p, googleClientIDRe)
	if err != nil {
		t.Fatal(err)
	}
	if len(cids) != 1 || cids[0] != wantCID {
		t.Fatalf("unexpected cids: %v", cids)
	}
	secs, err := scanFileRegex(p, googleClientSecretRe)
	if err != nil {
		t.Fatal(err)
	}
	if len(secs) != 1 || secs[0] != wantSec {
		t.Fatalf("unexpected secrets: %v", secs)
	}
}

func TestDiscoverOAuthPairsFromDirs_IncludesLanguageServerCIDsEvenWhenAsarHasCIDs(t *testing.T) {
	resDir := t.TempDir()
	binDir := filepath.Join(resDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cidSuffix := "apps.googleusercontent.com"
	asarCID1 := "1111111111-asar1." + cidSuffix
	asarCID2 := "2222222222-asar2." + cidSuffix
	lsOnlyCID := "3333333333-lsonly." + cidSuffix
	secPrefix := "GOCSPX-"
	lsSec1 := secPrefix + "FirstSecret123456789012"
	lsSec2 := secPrefix + "SecondSecret12345678901"

	if err := os.WriteFile(filepath.Join(resDir, "app.asar"), []byte(asarCID1+" "+asarCID2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "language_server.exe"), []byte(asarCID1+" "+lsOnlyCID+" "+lsSec1+" "+lsSec2), 0o600); err != nil {
		t.Fatal(err)
	}

	pairs := discoverOAuthPairsFromDirs([]string{resDir})
	if len(pairs) != 6 {
		t.Fatalf("expected 6 pairs (3 unique cids * 2 secrets), got %d: %+v", len(pairs), pairs)
	}
	// First pairs must prioritize language_server CIDs before app.asar-only CIDs.
	if pairs[0].ClientID != asarCID1 || pairs[2].ClientID != lsOnlyCID || pairs[4].ClientID != asarCID2 {
		t.Fatalf("unexpected pair priority ordering: %+v", pairs)
	}
	foundLSOnlyWithSec2 := false
	for _, p := range pairs {
		if p.ClientID == lsOnlyCID && p.ClientSecret == lsSec2 {
			foundLSOnlyWithSec2 = true
			break
		}
	}
	if !foundLSOnlyWithSec2 {
		t.Fatalf("expected pair (%s, %s) to be discovered, got %+v", lsOnlyCID, lsSec2, pairs)
	}
}

func TestDiscoverOAuthPairsFromDirs_TrimsPackedGoBinaryGOCSPXSecrets(t *testing.T) {
	resDir := t.TempDir()
	binDir := filepath.Join(resDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cid := "1098991175725-packedcid." + "apps.googleusercontent.com"
	realSecret := "GOCSPX-" + "AbCdEfGhIjKlMnOpQrStUvWxYz12" // exactly 35 chars
	// Simulate Go .rdata packing another string literal immediately after the secret without NUL.
	packedBinary := cid + "some_other_symbol" + realSecret + "https://cloudcode-pa.googleapis.com"
	if err := os.WriteFile(filepath.Join(binDir, "language_server.exe"), []byte(packedBinary), 0o600); err != nil {
		t.Fatal(err)
	}

	pairs := discoverOAuthPairsFromDirs([]string{resDir})
	if len(pairs) == 0 {
		t.Fatal("expected discovered pairs")
	}
	if pairs[0].ClientID != cid || pairs[0].ClientSecret != realSecret {
		t.Fatalf("expected first pair to have trimmed 35-char secret %q, got %+v", realSecret, pairs[0])
	}
}

func TestManagerRefreshAllQuotas(t *testing.T) {
	home := t.TempDir()
	paths := &config.Paths{BaseDir: home}
	loc := NewStoreLocator(home)
	kr := &memKeyring{}
	mgr, err := NewManager(paths, loc, kr, nil)
	if err != nil {
		t.Fatal(err)
	}

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cloudaicompanionProject": "proj-1",
				"currentTier":             map[string]any{"id": "free-tier"},
			})
		case strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []any{
					map[string]any{
						"buckets": []any{
							map[string]any{
								"bucketId":          "gemini-5h",
								"window":            "5h",
								"remainingFraction": 0.88,
								"resetTime":         "2026-12-06T15:00:00Z",
							},
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "fetchAvailableModels"):
			_ = json.NewEncoder(w).Encode(map[string]any{"models": map[string]any{}})
		}
	}))
	defer cloudSrv.Close()

	futureExp := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
	prof := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          "alice",
		Email:         "alice@example.com",
		Fingerprint:   "fp-alice",
		SavedAt:       time.Now().UTC().Format(time.RFC3339),
		State: LiveState{
			Keyring: encodeTestKeyring(t, map[string]any{
				"access_token":  "valid-tok",
				"refresh_token": "rt-alice",
				"expiry":        futureExp,
			}),
		},
	}
	if err := mgr.saveProfile(prof); err != nil {
		t.Fatal(err)
	}

	client := &QuotaClient{
		HTTP:         cloudSrv.Client(),
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
	}
	_, summaries, err := mgr.RefreshAllQuotas(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 1 || summaries[0].Quota == nil || len(summaries[0].Quota.Groups) != 1 {
		t.Fatalf("expected persisted quota in summary, got %+v", summaries)
	}
	if summaries[0].Quota.Groups[0].Buckets[0].RemainingPercent != 88 {
		t.Fatalf("expected 88%%, got %d%%", summaries[0].Quota.Groups[0].Buckets[0].RemainingPercent)
	}
	if !summaries[0].Quota.VerificationWarning {
		t.Fatalf("expected VerificationWarning=true when no weekly bucket is present")
	}
}

func TestFetchQuota_403NotReauthAndDBRefreshPersists(t *testing.T) {
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "region blocked", http.StatusForbidden)
	}))
	defer cloudSrv.Close()

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"new-access","expires_in":3600}`))
	}))
	defer oauthSrv.Close()

	client := &QuotaClient{
		HTTP:         cloudSrv.Client(),
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
		OAuthURL:     oauthSrv.URL,
	}

	st := LiveState{
		DBs: map[string]map[string]string{
			"globalStorage/state.vscdb": {
				"antigravityUnifiedStateSync.oauthToken": encodeTestKeyring(t, map[string]any{
					"access_token":  "expired",
					"refresh_token": "rt-db",
					"client_id":     "cid-test",
					"expiry":        time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
				}),
			},
		},
	}

	snap, updated := client.FetchQuotaForState(context.Background(), &st)
	if !updated {
		t.Fatal("expected updated=true when refreshing token from DB store")
	}
	if snap.ReauthReq {
		t.Fatal("expected ReauthReq=false on HTTP 403 regional block")
	}
	if !strings.Contains(DecodeTokenPayload(st.DBs["globalStorage/state.vscdb"]["antigravityUnifiedStateSync.oauthToken"])["access_token"].(string), "new-access") {
		t.Fatal("expected refreshed access_token persisted back into state.DBs")
	}
}

func TestFetchQuota_SplitBrainFallbackAndSync(t *testing.T) {
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"groups":[{"buckets":[{"bucketId":"g5h","window":"5h","remainingFraction":0.8,"resetTime":"2099-01-01T00:00:00Z"}]}]}`))
	}))
	defer cloudSrv.Close()

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"fresh-access","expires_in":3600}`))
	}))
	defer oauthSrv.Close()

	client := &QuotaClient{
		HTTP:         cloudSrv.Client(),
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
		OAuthURL:     oauthSrv.URL,
	}

	st := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token": "expired-no-refresh",
			"email":        "split@example.com",
			"expiry":       time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}),
		Files: map[string]string{
			"oauthCreds": `{"refresh_token":"rt-valid","client_id":"cid-test","email":"split@example.com"}`,
		},
	}

	snap, updated := client.FetchQuotaForState(context.Background(), &st)
	if !updated || snap.Error != "" || snap.ReauthReq {
		t.Fatalf("expected split-brain fallback success, got updated=%v snap=%+v", updated, snap)
	}
	krDec := DecodeTokenPayload(st.Keyring)
	if krDec == nil || krDec["access_token"] != "fresh-access" {
		t.Fatalf("expected keyring synced with fresh-access, got %+v", krDec)
	}
}

func TestParseQuotaGroups_CaseInsensitiveWindowAndNullRemaining(t *testing.T) {
	now := time.Now().UTC()
	summary := map[string]any{
		"groups": []any{
			map[string]any{
				"buckets": []any{
					map[string]any{
						"bucketId":          "gem-wk",
						"window":            "Weekly",
						"remainingFraction": nil,
						"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
	}
	groups := parseQuotaGroupsFromSummary(summary, now)
	if len(groups) != 1 || len(groups[0].Buckets) != 1 {
		t.Fatalf("expected 1 group with 1 bucket, got %+v", groups)
	}
	if groups[0].Buckets[0].Window != "weekly" || groups[0].Buckets[0].RemainingPercent != 0 {
		t.Fatalf("expected window='weekly' and 0%%, got %+v", groups[0].Buckets[0])
	}
}

func TestFetchQuota_PreservesDifferentOAuthClient(t *testing.T) {
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"groups":[{"buckets":[{"bucketId":"g5h","window":"5h","remainingFraction":0.8,"resetTime":"2099-01-01T00:00:00Z"}]}]}`))
	}))
	defer cloudSrv.Close()

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"fresh-cli","refresh_token":"rotated-rt-cli","expires_in":3600}`))
	}))
	defer oauthSrv.Close()

	client := &QuotaClient{
		HTTP:         cloudSrv.Client(),
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
		OAuthURL:     oauthSrv.URL,
	}

	st := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token":  "expired-cli",
			"refresh_token": "rt-cli",
			"client_id":     "cid-cli",
			"email":         "user@example.com",
			"expiry":        time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}),
		Files: map[string]string{
			"oauthCreds": `{"accessToken":"expired-desk","refreshToken":"rt-desktop","client_id":"cid-desktop","email":"user@example.com","expiry":"2020-01-01T00:00:00Z"}`,
		},
	}

	snap, updated := client.FetchQuotaForState(context.Background(), &st)
	if !updated || snap.Error != "" {
		t.Fatalf("FetchQuotaForState failed: updated=%v snap=%+v", updated, snap)
	}
	var desk map[string]any
	if err := json.Unmarshal([]byte(st.Files["oauthCreds"]), &desk); err != nil {
		t.Fatal(err)
	}
	if desk["accessToken"] != "expired-desk" {
		t.Fatal("access token from another OAuth client was overwritten")
	}
	if desk["refreshToken"] != "rt-desktop" || desk["refresh_token"] != nil {
		t.Fatalf("expected different-client refreshToken preserved as rt-desktop, got %+v", desk)
	}

	// Zero-value QuotaClient must not panic when httpClient() is used.
	var zeroClient QuotaClient
	if zeroClient.httpClient() == nil {
		t.Fatal("expected non-nil default httpClient on zero-value QuotaClient")
	}
}

func TestParseQuotaGroups_CaseAndDisabledFirstBucket(t *testing.T) {
	now := time.Now().UTC()
	summary := map[string]any{
		"groups": []any{
			map[string]any{
				"buckets": []any{
					map[string]any{
						"bucketId": "invalid-first",
						"window":   "5h",
						"disabled": true,
					},
					map[string]any{
						"bucketId":          "Gemini-Weekly",
						"window":            "Weekly",
						"remainingFraction": 0.5,
						"resetTime":         now.Add(24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
	}
	groups := parseQuotaGroupsFromSummary(summary, now)
	if len(groups) != 1 || groups[0].ID != poolGemini {
		t.Fatalf("expected poolGemini group ignoring disabled first bucket, got %+v", groups)
	}
	if pool := quotaPoolForBucket("Claude-Sonnet-Weekly", "Weekly"); pool != "claude_sonnet" {
		t.Fatalf("quotaPoolForBucket = %q, want claude_sonnet", pool)
	}
}

func TestWriteBackTokenSource_PreservesFormats(t *testing.T) {
	payloadMap := map[string]any{"access_token": "new-at", "refresh_token": "rt-1"}
	plainBytes, _ := json.Marshal(payloadMap)
	plain := string(plainBytes)

	gkRaw := GoKeyringPrefix + base64.StdEncoding.EncodeToString(plainBytes)
	doublePlainBytes, _ := json.Marshal(plain)
	doublePlain := string(doublePlainBytes)
	doubleGKBytes, _ := json.Marshal(gkRaw)
	doubleGK := string(doubleGKBytes)
	rawB64 := base64.StdEncoding.EncodeToString(plainBytes)

	st := LiveState{
		Keyring: doubleGK,
		Files: map[string]string{
			"cliToken":        rawB64,
			"standaloneToken": gkRaw,
			"oauthCreds":      plain,
		},
		DBs: map[string]map[string]string{
			"Antigravity/globalStorage/state.vscdb": {
				"antigravityUnifiedStateSync.oauthToken": doublePlain,
				"google.google-antigravity":              "  " + gkRaw + "  ",
			},
		},
	}

	if !writeBackTokenSource(&st, tokenSource{kind: "keyring", raw: st.Keyring}, payloadMap) {
		t.Fatal("keyring writeBackTokenSource returned false")
	}
	var unwrappedGK string
	if err := json.Unmarshal([]byte(st.Keyring), &unwrappedGK); err != nil || !strings.HasPrefix(unwrappedGK, GoKeyringPrefix) {
		t.Fatalf("expected double-encoded go-keyring-base64 preserved, got %q (err=%v)", st.Keyring, err)
	}
	if dec := DecodeTokenPayload(st.Keyring); dec["access_token"] != "new-at" {
		t.Fatalf("DecodeTokenPayload(keyring) = %+v", dec)
	}

	if !writeBackTokenSource(&st, tokenSource{kind: "file", key: "cliToken", raw: st.Files["cliToken"]}, payloadMap) {
		t.Fatal("cliToken writeBackTokenSource returned false")
	}
	if strings.HasPrefix(st.Files["cliToken"], "{") || strings.HasPrefix(st.Files["cliToken"], GoKeyringPrefix) {
		t.Fatalf("expected raw base64 preserved for cliToken, got %q", st.Files["cliToken"])
	}
	if dec := DecodeTokenPayload(st.Files["cliToken"]); dec["access_token"] != "new-at" {
		t.Fatalf("DecodeTokenPayload(cliToken) = %+v", dec)
	}

	if !writeBackTokenSource(&st, tokenSource{kind: "file", key: "standaloneToken", raw: st.Files["standaloneToken"]}, payloadMap) {
		t.Fatal("standaloneToken writeBackTokenSource returned false")
	}
	if !strings.HasPrefix(st.Files["standaloneToken"], GoKeyringPrefix) {
		t.Fatalf("expected go-keyring-base64 preserved for standaloneToken, got %q", st.Files["standaloneToken"])
	}

	dbKey := "Antigravity/globalStorage/state.vscdb"
	if !writeBackTokenSource(&st, tokenSource{kind: "db", key: dbKey, dbField: "antigravityUnifiedStateSync.oauthToken", raw: st.DBs[dbKey]["antigravityUnifiedStateSync.oauthToken"]}, payloadMap) {
		t.Fatal("db doublePlain writeBackTokenSource returned false")
	}
	var unwrappedPlain string
	if err := json.Unmarshal([]byte(st.DBs[dbKey]["antigravityUnifiedStateSync.oauthToken"]), &unwrappedPlain); err != nil || !strings.HasPrefix(unwrappedPlain, "{") {
		t.Fatalf("expected double-encoded JSON string preserved in DB, got %q (err=%v)", st.DBs[dbKey]["antigravityUnifiedStateSync.oauthToken"], err)
	}
	if dec := DecodeTokenPayload(st.DBs[dbKey]["antigravityUnifiedStateSync.oauthToken"]); dec["access_token"] != "new-at" {
		t.Fatalf("DecodeTokenPayload(db oauthToken) = %+v", dec)
	}

	if !writeBackTokenSource(&st, tokenSource{kind: "db", key: dbKey, dbField: "google.google-antigravity", raw: st.DBs[dbKey]["google.google-antigravity"]}, payloadMap) {
		t.Fatal("db gkRaw writeBackTokenSource returned false")
	}
	if !strings.HasPrefix(st.DBs[dbKey]["google.google-antigravity"], GoKeyringPrefix) {
		t.Fatalf("expected go-keyring-base64 preserved in DB even with surrounding spaces, got %q", st.DBs[dbKey]["google.google-antigravity"])
	}
}
