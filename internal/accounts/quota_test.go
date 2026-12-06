package accounts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		}),
	}
	snap, _ := client.FetchQuotaForState(context.Background(), &state)
	if !snap.ReauthReq || snap.Error == "" {
		t.Fatalf("expected ReauthReq=true and error, got %+v", snap)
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
