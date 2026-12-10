package accounts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestBeginAddPreservesRecoverySnapshotAfterFailedRestore(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	seedLiveCreds(t, mgr, dbPath, appPath, "original@example.com", "original-token")
	app := &mockApp{running: true, failRelaunch: true}
	mgr.App = app
	kr.failWritesRemaining = 1

	if err := mgr.BeginAddAccount(context.Background(), false); err == nil {
		t.Fatal("expected add account to fail when the app fails to relaunch")
	}
	rbPath := filepath.Join(mgr.Paths.AccountsDir(), pendingAddRollbackFileName)
	if _, err := os.Stat(rbPath); err != nil {
		t.Fatalf("recoverable session was discarded after the rollback failed: %v", err)
	}
	if err := mgr.CancelAddAccount(context.Background(), false, false); err != nil {
		t.Fatalf("retry restoring original session: %v", err)
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "original@example.com" {
		t.Fatalf("original session was not restored: %+v (err=%v)", active, err)
	}
}

func TestQuotaDoesNotRefreshOAuthWhileAntigravityIsRunning(t *testing.T) {
	for _, tc := range []struct {
		name        string
		expiry      string
		cloudStatus int
	}{
		{name: "expired access token", expiry: "2020-01-01T00:00:00Z"},
		{name: "rejected access token", expiry: "2099-01-01T00:00:00Z", cloudStatus: http.StatusUnauthorized},
		{name: "valid access token", expiry: "2099-01-01T00:00:00Z", cloudStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := &memKeyring{available: true}
			mgr, _, _ := setupTestEnv(t, kr)
			ctx := context.Background()
			original := `{"token":{"access_token":"original","refresh_token":"refresh","client_id":"test","expiry":"` + tc.expiry + `"},"id_token_email":"user@example.com"}`
			if err := kr.Write(original); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.SaveCurrentAccount(ctx, "work"); err != nil {
				t.Fatal(err)
			}

			var oauthCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/oauth":
					oauthCalls.Add(1)
					_, _ = w.Write([]byte(`{"access_token":"refreshed","expires_in":3600}`))
				case "/v1internal:loadCodeAssist":
					if tc.cloudStatus == http.StatusUnauthorized {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"cloudaicompanionProject":"test"}`))
				case "/v1internal:retrieveUserQuotaSummary":
					_, _ = w.Write([]byte(`{"groups":[{"buckets":[{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.8,"resetTime":"2099-01-01T00:00:00Z"}]}]}`))
				default:
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer srv.Close()
			client := &QuotaClient{
				HTTP: srv.Client(), OAuthURL: srv.URL + "/oauth",
				CloudCodeURL: srv.URL + "/v1internal:", GCPCloudURL: srv.URL + "/v1internal:",
			}

			for _, name := range []string{"work", ""} {
				snap, err := mgr.RefreshAccountQuota(ctx, client, name)
				if err != nil {
					t.Fatal(err)
				}
				if tc.cloudStatus == http.StatusOK && len(snap.Groups) == 0 {
					t.Fatalf("available quota was not returned: %v", snap.Error)
				}
				if snap.ReauthReq {
					t.Error("quota probe incorrectly marked the Antigravity session as requiring a login")
				}
			}
			if _, _, err := mgr.RefreshAllQuotas(ctx, client); err != nil {
				t.Fatal(err)
			}
			if calls := oauthCalls.Load(); calls != 0 {
				t.Errorf("quota probing attempted %d OAuth refresh calls while Antigravity owns the session", calls)
			}
			if current, err := kr.Read(); err != nil || current != original {
				t.Fatal("quota probing changed the live credentials")
			}
		})
	}
}

func TestQuotaDoesNotReplaceNewerCredentialsForSameAccount(t *testing.T) {
	checkQuotaPreservesNewerAccountCredentials(t, false)
}

func TestQuotaDoesNotReplaceNewerSavedCredentials(t *testing.T) {
	checkQuotaPreservesNewerAccountCredentials(t, true)
}

func TestQuotaForUnsavedActiveAccountKeepsRotatedCredentials(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	if err := kr.Write(`{"access_token":"expired","refresh_token":"previous","client_id":"test","expiry":"2020-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth":
			_, _ = w.Write([]byte(`{"access_token":"replacement","refresh_token":"rotated","expires_in":3600}`))
		case "/v1internal:loadCodeAssist":
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"test"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	client := &QuotaClient{
		HTTP: srv.Client(), OAuthURL: srv.URL + "/oauth",
		CloudCodeURL: srv.URL + "/v1internal:", GCPCloudURL: srv.URL + "/v1internal:",
	}
	if _, _, err := mgr.RefreshAllQuotas(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	current, err := kr.Read()
	if err != nil || DecodeTokenPayload(current)["refresh_token"] != "rotated" {
		t.Fatalf("quota refresh discarded the new refresh token (err=%v)", err)
	}
}

func checkQuotaPreservesNewerAccountCredentials(t *testing.T, saveProfile bool) {
	t.Helper()
	kr := &memKeyring{available: true}
	mgr, _, _ := setupTestEnv(t, kr)
	mgr.App = &mockApp{running: false}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := kr.Write(`{"access_token":"expired","refresh_token":"same-grant","client_id":"test","expiry":"2020-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	name := ""
	if saveProfile {
		name = "saved"
		if _, err := mgr.SaveCurrentAccount(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth" {
			close(entered)
			select {
			case <-proceed:
			case <-ctx.Done():
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"quota","expires_in":3600}`))
			return
		}
		_, _ = w.Write([]byte(`{"cloudaicompanionProject":"test"}`))
	}))
	defer srv.Close()
	client := &QuotaClient{
		HTTP: srv.Client(), OAuthURL: srv.URL + "/oauth",
		CloudCodeURL: srv.URL + "/v1internal:", GCPCloudURL: srv.URL + "/v1internal:",
	}
	done := make(chan error, 1)
	go func() {
		_, err := mgr.RefreshAccountQuota(ctx, client, name)
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("quota refresh did not start")
	}
	newer := `{"access_token":"from-antigravity","refresh_token":"same-grant","client_id":"test","expiry":"2099-01-01T00:00:00Z"}`
	writeErr := kr.Write(newer)
	var saveErr error
	if writeErr == nil && saveProfile {
		_, _, saveErr = mgr.AutoSaveActiveAccount(ctx)
	}
	close(proceed)
	if writeErr != nil || saveErr != nil {
		t.Fatalf("save newer credentials: write=%v save=%v", writeErr, saveErr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if current, err := kr.Read(); err != nil || current != newer {
		t.Fatal("quota refresh overwrote newer credentials with the same refresh token")
	}
	if saveProfile {
		p, err := mgr.loadProfile(name)
		if err != nil || p.State.Keyring != newer {
			t.Fatalf("quota refresh overwrote newer saved credentials (err=%v)", err)
		}
	}
}

func TestSwitchAccountWithoutRestartLeavesRunningSessionIntact(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "next@example.com", "next-refresh")
	if _, err := mgr.SaveCurrentAccount(ctx, "next"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "current@example.com", "current-refresh")
	if _, err := mgr.SwitchAccount(ctx, "next", false, false); err == nil {
		t.Fatal("switched accounts while Antigravity was still running")
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "current@example.com" {
		t.Fatal("running session was changed")
	}
	mgr.App = &mockApp{running: false}
	if _, err := mgr.SwitchAccount(ctx, "next", false, false); err != nil {
		t.Fatalf("switch without restart failed while Antigravity was closed: %v", err)
	}
}

func TestCancelAddWithoutRestartPreservesRunningSession(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "previous@example.com", "previous-refresh")
	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "current@example.com", "current-refresh")
	if err := mgr.CancelAddAccount(ctx, false, false); err == nil {
		t.Error("restored a different account while Antigravity was still running")
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "current@example.com" || !mgr.HasPendingAdd() {
		t.Fatal("running session or pending rollback was changed")
	}
}

func TestQuotaRefreshPreservesIndependentCredentialGrants(t *testing.T) {
	st := LiveState{
		Keyring: `{"access_token":"old","refresh_token":"grant-one","client_id":"test","email":"user@example.com","expiry":"2020-01-01T00:00:00Z"}`,
		Files: map[string]string{
			"cliToken":        `{"accessToken":"other","refreshToken":"grant-two","client_id":"test","email":"user@example.com","expiry":"2020-01-01T00:00:00Z"}`,
			"standaloneToken": `{"accessToken":"old","refreshToken":"grant-one","client_id":"test","expiry":"2020-01-01T00:00:00Z"}`,
			"oauthCreds":      `{"accessToken":"unknown","refreshToken":"grant-three","client_id":"test","expiry":"2020-01-01T00:00:00Z"}`,
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth" {
			_, _ = w.Write([]byte(`{"access_token":"next","refresh_token":"rotated-one","expires_in":3600}`))
			return
		}
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := &QuotaClient{
		HTTP: srv.Client(), OAuthURL: srv.URL + "/oauth",
		CloudCodeURL: srv.URL + "/v1internal:", GCPCloudURL: srv.URL + "/v1internal:",
	}
	other := st.Files["cliToken"]
	unknown := st.Files["oauthCreds"]
	if _, updated := client.FetchQuotaForState(context.Background(), &st); !updated {
		t.Fatal("successful OAuth refresh was not retained")
	}
	if st.Files["cliToken"] != other || st.Files["oauthCreds"] != unknown {
		t.Error("refresh overwrote credentials belonging to a different grant")
	}
	duplicate := DecodeTokenPayload(st.Files["standaloneToken"])
	if duplicate["refreshToken"] != "rotated-one" || duplicate["accessToken"] != "next" {
		t.Error("same grant's duplicate did not receive the rotated credentials")
	}
}
