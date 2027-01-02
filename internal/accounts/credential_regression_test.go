package accounts

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func requireAccountSuccess(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newRotationTestClient(t *testing.T, gotB *atomic.Bool) *QuotaClient {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer access-b" {
			gotB.Store(true)
		}
		switch {
		case r.URL.Path == "/oauth":
			fmt.Fprint(w, `{"access_token":"new","refresh_token":"rotated","expires_in":3600}`)
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			fmt.Fprint(w, `{"cloudaicompanionProject":"test"}`)
		default:
			fmt.Fprint(w, `{"groups":[{"buckets":[{"bucketId":"gemini-weekly","window":"weekly","resetTime":"2099-01-01T00:00:00Z","remainingFraction":0.9}]}]}`)
		}
	}))
	t.Cleanup(s.Close)
	return &QuotaClient{HTTP: s.Client(), OAuthURL: s.URL + "/oauth", CloudCodeURL: s.URL + "/cloud:", GCPCloudURL: s.URL + "/cloud:", DisableLocalOAuthDiscovery: true}
}

func TestCredentialStaleMetadata(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("a@example.com", "rt-a")}
	m, _, path := setupTestEnv(t, kr)
	ctx := context.Background()
	orig, err := m.SaveCurrentAccount(ctx, "a")
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Keyring: `{"refresh_token":"rt-b","access_token":"access-b"}`, AppStorage: map[string]map[string]any{path: {"agy.onboarding.lastLoginUsername": "a@example.com"}}}, true))
	action, _, _ := m.AutoSaveActiveAccount(ctx)
	p, err := m.loadProfile("a")
	requireAccountSuccess(t, err)
	if p.Fingerprint != orig.Fingerprint {
		t.Errorf("unknown desktop overwrote A via lastLoginUsername alone, action=%s", action)
	}
}

func TestCredentialFilePrimary(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{})
	ctx := context.Background()
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Files: map[string]string{"standaloneToken": `{"email":"a@example.com","refresh_token":"rt-a","access_token":"access-a","expiry":"2098-01-01T00:00:00Z"}`, "cliToken": `{"refresh_token":"rt-b","access_token":"access-b","expiry":"2099-01-01T00:00:00Z"}`}}, true))
	p, err := m.SaveCurrentAccount(ctx, "a")
	requireAccountSuccess(t, err)
	var gotB atomic.Bool
	q, err := m.RefreshAccountQuota(ctx, newRotationTestClient(t, &gotB), "a")
	requireAccountSuccess(t, err)
	if gotB.Load() || p.Fingerprint != sha256Hex("rt-a") || q.Error != "" || len(q.Groups) == 0 {
		t.Errorf("foreign CLI used under %s, stored CLI FP=%t, quota groups=%d", p.Email, p.Fingerprint == sha256Hex("rt-b"), len(q.Groups))
	}
}

func TestCredentialConflictSwitch(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	ctx := context.Background()
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Keyring: makeCredJSON("c@example.com", "rt-c")}, true))
	_, err := m.SaveCurrentAccount(ctx, "c")
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Keyring: `{"refresh_token":"unknown-desktop"}`, Files: map[string]string{"cliToken": makeCredJSON("a@example.com", "rt-a")}}, true))
	app := &scriptableApp{}
	app.running = true
	m.App = app
	_, err = m.SwitchAccount(ctx, "c", true, false)
	if err == nil || !strings.Contains(err.Error(), "preserve the current session") {
		t.Fatalf("expected protective stop, got %v", err)
	}
	live, err := m.CaptureLiveStateWithErrors()
	requireAccountSuccess(t, err)
	if !app.running || TokenFingerprint(live.Keyring) != sha256Hex("unknown-desktop") || TokenFingerprint(live.Files["cliToken"]) != sha256Hex("rt-a") || m.hasPendingSwitchRollback() {
		t.Fatal("conflict failed to preserve the running session and both stores")
	}
}

func TestCredentialRotateInactiveCLI(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true, secret: makeCredJSON("b@example.com", "rt-b")})
	st := LiveState{Keyring: `{"email":"a@example.com","client_id":"desktop","access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`, Files: map[string]string{"cliToken": `{"email":"a@example.com","client_id":"test","refresh_token":"old"}`}}
	requireAccountSuccess(t, m.saveProfile(&Profile{Name: "a", Email: "a@example.com", Fingerprint: stateFingerprint(st), State: st}))
	var gotB atomic.Bool
	q, err := m.RefreshAccountQuota(context.Background(), newRotationTestClient(t, &gotB), "a")
	requireAccountSuccess(t, err)
	p, err := m.loadProfile("a")
	requireAccountSuccess(t, err)
	if q.Error != "" {
		t.Fatal(q.Error)
	}
	if TokenFingerprint(p.State.Files["cliToken"]) != sha256Hex("rotated") {
		t.Error("rotated CLI token lost after successful quota fetch")
	}
}

func TestCredentialDuplicateGrantChoice(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("a@example.com", "grant-1")}
	m, _, _ := setupTestEnv(t, kr)
	ctx := context.Background()
	first, err := m.SaveCurrentAccount(ctx, "first")
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, kr.Write(makeCredJSON("a@example.com", "grant-2")))
	second, err := m.SaveCurrentAccount(ctx, "second")
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, kr.Write(first.State.Keyring))
	active, err := m.GetActiveStatus()
	requireAccountSuccess(t, err)
	_, _, err = m.AutoSaveActiveAccount(ctx)
	requireAccountSuccess(t, err)
	updated, err := m.loadProfile("second")
	requireAccountSuccess(t, err)
	if active.ProfileName != "first" || updated.Fingerprint != second.Fingerprint {
		t.Errorf("exact grant first matched as %q, second overwritten", active.ProfileName)
	}
}

func TestCredentialLateQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kr := &memKeyring{available: true, secret: `{"email":"a@example.com","access_token":"sample","refresh_token":"rt-a"}`}
	m, _, _ := setupTestEnv(t, kr)
	_, err := m.SaveCurrentAccount(ctx, "a")
	requireAccountSuccess(t, err)
	other, err := NewManager(m.Paths, m.Locator, kr, m.App)
	requireAccountSuccess(t, err)
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "loadCodeAssist") {
			fmt.Fprint(w, `{"cloudaicompanionProject":"test"}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary") {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, `{"groups":[{"buckets":[{"bucketId":"gemini-weekly","window":"weekly","resetTime":"2099-01-01T00:00:00Z","remainingFraction":0.1}]}]}`)
	}))
	defer slow.Close()
	client := &QuotaClient{Now: func() time.Time { return time.Now().Add(-time.Minute) }, HTTP: slow.Client(), CloudCodeURL: slow.URL + "/cloud:", GCPCloudURL: slow.URL + "/cloud:", DisableLocalOAuthDiscovery: true}
	go func() { _, err := m.RefreshAccountQuota(ctx, client, "a"); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var gotB atomic.Bool
	q, err := other.RefreshAccountQuota(ctx, newRotationTestClient(t, &gotB), "a")
	close(release)
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, <-done)
	p, err := m.loadProfile("a")
	requireAccountSuccess(t, err)
	if p.Quota.Groups[0].Buckets[0].RemainingPercent != q.Groups[0].Buckets[0].RemainingPercent {
		t.Errorf("late result displaced 90%% with %d%%, revision advanced", p.Quota.Groups[0].Buckets[0].RemainingPercent)
	}
}

func TestCredentialSwitchVerifiesCLIAsDesktop(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	ctx := context.Background()
	cli := `{"email":"a@example.com","client_id":"cli-client","refresh_token":"cli"}`
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Keyring: `{"email":"a@example.com","client_id":"desktop-client","refresh_token":"desktop"}`, Files: map[string]string{"cliToken": cli}}, true))
	_, err := m.SaveCurrentAccount(ctx, "a")
	requireAccountSuccess(t, err)
	app := &scriptableApp{}
	m.App = app
	app.onRelaunch = func() error {
		app.running = true
		return m.ApplyLiveState(LiveState{Keyring: `{"client_id":"cli-client","refresh_token":"cli"}`, Files: map[string]string{"cliToken": cli}}, true)
	}
	res, err := m.SwitchAccount(ctx, "a", true, false)
	requireAccountSuccess(t, err)
	if res.PostLaunchVerified {
		t.Error("verified desktop using opaque CLI token")
	}
}

func TestCredentialLegacyFilePrimaryDoesNotClaimUnknownCLI(t *testing.T) {
	cli := `{"refresh_token":"unknown-b"}`
	st := LiveState{Files: map[string]string{"cliToken": cli, "standaloneToken": makeCredJSON("a@example.com", "standalone-a")}}
	p := &Profile{Email: "a@example.com", Fingerprint: TokenFingerprint(cli), State: st}
	owners := knownTokenOwnerMap([]*Profile{p})
	if isTokenOwnerMatch(cli, p.Email, p.Fingerprint, owners) {
		t.Fatal("old alphabetic CLI fingerprint wrongly authorized an unrelated token")
	}
}

func TestCredentialStaleMetadataCannotFinishNamedLogin(t *testing.T) {
	m, _, path := setupTestEnv(t, &memKeyring{available: true, secret: makeCredJSON("a@example.com", "rt-a")})
	ctx := context.Background()
	original, err := m.SaveCurrentAccount(ctx, "a")
	requireAccountSuccess(t, err)
	requireAccountSuccess(t, m.BeginAddAccount(ctx, false))
	requireAccountSuccess(t, m.ApplyLiveState(LiveState{Keyring: `{"refresh_token":"new-unconfirmed"}`, AppStorage: map[string]map[string]any{path: {"agy.onboarding.lastLoginUsername": "a@example.com"}}}, true))
	if _, err := m.FinishAddAccount(ctx, "a"); err == nil || !m.HasPendingAdd() {
		t.Error("unconfirmed token consumed pending recovery")
	}
	got, err := m.loadProfile("a")
	requireAccountSuccess(t, err)
	if got.Fingerprint != original.Fingerprint {
		t.Fatal("old login metadata replaced saved account")
	}
}

func TestCredentialForeignDesktopIsNotRestorable(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	live := LiveState{Keyring: makeCredJSON("b@example.com", "rt-b")}
	requireAccountSuccess(t, m.saveProfile(&Profile{Name: "a", Email: "a@example.com", Fingerprint: stateFingerprint(live), State: live}))
	if m.savedPrimaryExists(live) {
		t.Fatal("the only saved copy would be rejected at switch time")
	}
}
