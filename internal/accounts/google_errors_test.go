package accounts

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyGoogleHTTPResponse_AllCategories(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		header     http.Header
		body       string
		wantCode   string
		wantCat    string
		wantRetry  bool
		wantReauth bool
	}{
		{
			name:     "UNSUPPORTED_LOCATION",
			status:   http.StatusForbidden,
			body:     `{"error":{"code":403,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"UNSUPPORTED_LOCATION","metadata":{"country":"IR"}}]}}`,
			wantCode: ErrCodeUnsupportedLocation,
			wantCat:  ErrCategoryEligibility,
		},
		{
			name:     "FAILED_PRECONDITION_400",
			status:   http.StatusBadRequest,
			body:     `{"error":{"code":400,"message":"Precondition check failed.","status":"FAILED_PRECONDITION"}}`,
			wantCode: ErrCodeRegionRestricted,
			wantCat:  ErrCategoryEligibility,
		},
		{
			name:       "UNAUTHORIZED_401",
			status:     http.StatusUnauthorized,
			body:       `{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}`,
			wantCode:   ErrCodeAuthInvalid,
			wantCat:    ErrCategoryAuth,
			wantReauth: true,
		},
		{
			name:     "NOT_FOUND_404",
			status:   http.StatusNotFound,
			body:     `{"error":{"code":404,"message":"Method not found.","status":"NOT_FOUND"}}`,
			wantCode: ErrCodeEndpointNotFound,
			wantCat:  ErrCategorySchema,
		},
		{
			name:      "RATE_LIMITED_429",
			status:    http.StatusTooManyRequests,
			header:    http.Header{"Retry-After": []string{"3"}},
			body:      `{"error":{"code":429,"message":"Quota exceeded.","status":"RESOURCE_EXHAUSTED"}}`,
			wantCode:  ErrCodeRateLimited,
			wantCat:   ErrCategoryRateLimit,
			wantRetry: true,
		},
		{
			name:      "UPSTREAM_503",
			status:    http.StatusServiceUnavailable,
			body:      `{"error":{"code":503,"message":"The service is currently unavailable.","status":"UNAVAILABLE"}}`,
			wantCode:  ErrCodeUpstreamUnavailable,
			wantCat:   ErrCategoryUpstream,
			wantRetry: true,
		},
		{
			name:     "CAPTIVE_PORTAL_HTML",
			status:   http.StatusOK,
			header:   http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
			body:     `<!DOCTYPE html><html><body>Captive Portal Login</body></html>`,
			wantCode: ErrCodeCaptivePortal,
			wantCat:  ErrCategoryNetwork,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ge := ClassifyGoogleHTTPResponse("loadCodeAssist", tc.status, tc.header, []byte(tc.body))
			if ge.Code != tc.wantCode {
				t.Fatalf("Code = %q, want %q", ge.Code, tc.wantCode)
			}
			if ge.Category != tc.wantCat {
				t.Fatalf("Category = %q, want %q", ge.Category, tc.wantCat)
			}
			if ge.Retryable != tc.wantRetry {
				t.Fatalf("Retryable = %v, want %v", ge.Retryable, tc.wantRetry)
			}
			if ge.ReauthRequired != tc.wantReauth {
				t.Fatalf("ReauthRequired = %v, want %v", ge.ReauthRequired, tc.wantReauth)
			}
		})
	}
}

func TestQuotaClient_CompressedTruncatedUnknownFieldsAndRetry(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch {
		case r.URL.Path == "/v1internal:loadCodeAssist":
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":503,"message":"unavailable","status":"UNAVAILABLE"}}`))
				return
			}
			// Return gzip-compressed JSON with unknown additive fields.
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte(`{
				"cloudaicompanionProject": "proj-compressed",
				"currentTier": {"id": "free-tier"},
				"experimentalFutureField": {"nested": [1, 2, 3]}
			}`))
			_ = gz.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(buf.Bytes())

		case r.URL.Path == "/v1internal:retrieveUserQuotaSummary":
			// Return deflate-compressed JSON.
			var buf bytes.Buffer
			fl, _ := flate.NewWriter(&buf, flate.DefaultCompression)
			_, _ = fl.Write([]byte(`{
				"groups": [{
					"buckets": [{
						"bucketId": "gemini-weekly",
						"window": "weekly",
						"remainingFraction": 0.91,
						"resetTime": "2099-01-01T00:00:00Z"
					}]
				}]
			}`))
			_ = fl.Close()
			w.Header().Set("Content-Encoding", "deflate")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(buf.Bytes())

		case r.URL.Path == "/v1internal:fetchAvailableModels":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": map[string]any{}})
		}
	}))
	defer srv.Close()

	client := &QuotaClient{
		HTTP:         srv.Client(),
		CloudCodeURL: srv.URL + "/v1internal:",
		GCPCloudURL:  srv.URL + "/v1internal:",
	}
	st := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token": "tok-valid",
			"expiry":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}),
	}

	snap, _ := client.FetchQuotaForState(context.Background(), &st)
	if snap.Error != "" {
		t.Fatalf("unexpected error: %s", snap.Error)
	}
	if snap.Project != "proj-compressed" || len(snap.Groups) != 1 || snap.Groups[0].Buckets[0].RemainingPercent != 91 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if attempts.Load() < 3 {
		t.Fatalf("expected retry on 503, total attempts = %d", attempts.Load())
	}
}

func TestQuotaClient_TierPreservedWithoutProject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"currentTier": map[string]any{"id": "g1-pro-tier", "name": "Google AI Pro"},
		})
	}))
	defer srv.Close()

	client := &QuotaClient{
		HTTP:         srv.Client(),
		CloudCodeURL: srv.URL + "/v1internal:",
		GCPCloudURL:  srv.URL + "/v1internal:",
	}
	st := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token": "tok-valid",
			"expiry":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}),
	}

	snap, _ := client.FetchQuotaForState(context.Background(), &st)
	if snap.Error == "" {
		t.Fatal("expected error when cloudaicompanionProject is missing")
	}
	if snap.Tier == nil || snap.Tier.ID != "g1-pro-tier" {
		t.Fatalf("expected tier preserved, got %+v", snap.Tier)
	}
}

func TestQuotaClient_TruncatedStreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"cloudaicompanionProject\":")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()

	client := &QuotaClient{
		HTTP:         srv.Client(),
		CloudCodeURL: srv.URL + "/v1internal:",
		GCPCloudURL:  srv.URL + "/v1internal:",
	}
	st := LiveState{
		Keyring: encodeTestKeyring(t, map[string]any{
			"access_token": "tok-valid",
			"expiry":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}),
	}

	snap, _ := client.FetchQuotaForState(context.Background(), &st)
	if snap.Error == "" {
		t.Fatal("expected error on truncated stream response")
	}
}

func TestRefreshAccountQuota_ActiveWritebackAndConcurrency(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "active@example.com", "rt-active")
	prof, err := mgr.SaveCurrentAccount(ctx, "activeacct")
	if err != nil {
		t.Fatal(err)
	}
	// Set expired access token in both profile and live keyring.
	expiredCred := `{"access_token":"old-expired","refresh_token":"rt-active","client_id":"cid-1","email":"active@example.com","expiry":"2020-01-01T00:00:00Z"}`
	prof.State.Keyring = expiredCred
	if err := mgr.saveProfile(prof); err != nil {
		t.Fatal(err)
	}
	_ = kr.Write(expiredCred)

	var refreshCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "refreshed-live-token",
			"expires_in":   3600,
		})
	}))
	defer oauthSrv.Close()

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1internal:loadCodeAssist":
			_ = json.NewEncoder(w).Encode(map[string]any{"cloudaicompanionProject": "proj-1"})
		case r.URL.Path == "/v1internal:retrieveUserQuotaSummary":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []any{map[string]any{
					"buckets": []any{map[string]any{
						"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 1.0, "resetTime": "2099-01-01T00:00:00Z",
					}},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"models": map[string]any{}})
		}
	}))
	defer cloudSrv.Close()

	qc := &QuotaClient{
		HTTP:         oauthSrv.Client(),
		OAuthURL:     oauthSrv.URL,
		CloudCodeURL: cloudSrv.URL + "/v1internal:",
		GCPCloudURL:  cloudSrv.URL + "/v1internal:",
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.RefreshAccountQuota(ctx, qc, "activeacct")
		}()
	}
	wg.Wait()

	if refreshCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 OAuth refresh call across concurrent callers, got %d", refreshCalls.Load())
	}
	liveSec, _ := kr.Read()
	dec := DecodeTokenPayload(liveSec)
	if dec == nil || dec["access_token"] != "refreshed-live-token" {
		t.Fatalf("expected live keyring updated with refreshed token, got %q", liveSec)
	}
}

func TestClassifyTransportError_WindowsWFP10013(t *testing.T) {
	directErr := errors.New(`Post "https://oauth2.googleapis.com/token": dial tcp 209.85.233.95:443: connectex: An attempt was made to access a socket in a way forbidden by its access permissions.`)
	ge := ClassifyTransportError("OAuthRefresh", directErr)
	if ge == nil || ge.Code != ErrCodeSocketAccessDenied {
		t.Fatalf("expected %s, got %+v", ErrCodeSocketAccessDenied, ge)
	}
	if ge.Retryable {
		t.Fatalf("expected Retryable=false for local socket block")
	}

	proxyErr := errors.New(`proxyconnect tcp: dial tcp 127.0.0.1:53130: connectex: An attempt was made to access a socket in a way forbidden by its access permissions.`)
	geProxy := ClassifyTransportError("OAuthRefresh", proxyErr)
	if geProxy == nil || geProxy.Code != ErrCodeProxyFailure {
		t.Fatalf("expected %s for proxyconnect error, got %+v", ErrCodeProxyFailure, geProxy)
	}
}
