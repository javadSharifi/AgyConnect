package accounts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReviewFinishWithStaleCLI(t *testing.T) {
	for _, name := range []string{"", "work"} {
		t.Run("name="+name, func(t *testing.T) {
			m, _, _ := setupTestEnv(t, &memKeyring{available: true})
			ctx := context.Background()
			if err := m.BeginAddAccount(ctx, false); err != nil {
				t.Fatal(err)
			}
			old := LiveState{Keyring: makeCredJSON("a@example.com", "old"), Files: map[string]string{"cliToken": makeCredJSON("a@example.com", "current-cli")}}
			p := &Profile{Name: "work", Email: "a@example.com", Fingerprint: stateFingerprint(old), State: old, SupersededRefreshFPs: []string{sha256Hex("old-cli")}}
			if err := m.saveProfile(p); err != nil {
				t.Fatal(err)
			}
			fresh := LiveState{Keyring: makeCredJSON("a@example.com", "new"), Files: map[string]string{"cliToken": makeCredJSON("a@example.com", "old-cli")}}
			if err := m.ApplyLiveState(fresh, true); err != nil {
				t.Fatal(err)
			}
			_, err := m.FinishAddAccount(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := m.loadProfile("work")
			if err != nil {
				t.Fatal(err)
			}
			if saved.State.Keyring != fresh.Keyring || saved.State.Files["cliToken"] != old.Files["cliToken"] || saved.StateRevision == 0 {
				t.Errorf("fresh login not saved correctly, pending=%v revision=%d", m.HasPendingAdd(), saved.StateRevision)
			}
		})
	}
}

func TestReviewCLIExpiryMasksDesktopRegression(t *testing.T) {
	mk := func(rt, year string) string {
		return `{"email":"a@example.com","refresh_token":"` + rt + `","access_token":"sample","expiry":"` + year + `-01-01T00:00:00Z"}`
	}
	p := &Profile{Email: "a@example.com", State: LiveState{Keyring: mk("desktop", "2031"), Files: map[string]string{"cliToken": mk("cli", "2035")}}}
	incoming := LiveState{Keyring: mk("desktop", "2029"), Files: p.State.Files}
	if _, rejected := reconcileCredentials(p, incoming); !rejected {
		t.Error("later CLI expiry masked older desktop grant")
	}
}

func TestReviewUnrelatedDBMetadata(t *testing.T) {
	st := LiveState{DBs: map[string]map[string]string{"db": {"antigravityAuthStatus": `{"email":"b@example.com"}`}}}
	clean, _ := sanitizeStateForAccount(st, "a@example.com", "", nil)
	if clean.DBs["db"]["antigravityAuthStatus"] != "" {
		t.Error("foreign auth metadata retained")
	}
}

func TestReviewStandaloneAndDB(t *testing.T) {
	st := LiveState{Files: map[string]string{"standaloneToken": `{"access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`}, DBs: map[string]map[string]string{"db": {"antigravityUnifiedStateSync.oauthToken": makeCredJSON("a@example.com", "desktop")}}}
	if switchLoginExpired(st, time.Now()) {
		t.Error("valid desktop database grant ignored")
	}
}

func TestReviewRevisionReset(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	before := m.bumpStateRevisionLocked()
	if err := os.Remove(filepath.Join(m.Paths.AccountsDir(), stateRevisionFileName)); err != nil {
		t.Fatal(err)
	}
	if after := m.bumpStateRevisionLocked(); after <= before {
		t.Errorf("revision reused after reset: %d -> %d", before, after)
	}
}

func TestReviewRejectedLoginKeepsRecovery(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	ctx := context.Background()
	if err := m.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	st := LiveState{Keyring: makeCredJSON("a@example.com", "current")}
	if err := m.saveProfile(&Profile{Name: "work", Email: "a@example.com", Fingerprint: stateFingerprint(st), State: st, SupersededRefreshFPs: []string{sha256Hex("old")}}); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyLiveState(LiveState{Keyring: makeCredJSON("a@example.com", "old")}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.FinishAddAccount(ctx, "work"); err == nil || !m.HasPendingAdd() {
		t.Error("untrusted older login silently accepted without recovery")
	}
}

func TestReviewConflictWithUnknownDesktop(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{true: "conflicting metadata", false: "CLI only"}[conflict], func(t *testing.T) {
			m, _, appStorage := setupTestEnv(t, &memKeyring{available: true})
			st := LiveState{Keyring: `{"refresh_token":"rotated-unknown"}`, Files: map[string]string{"cliToken": makeCredJSON("a@example.com", "rt-a")}}
			if conflict {
				st.AppStorage = map[string]map[string]any{appStorage: {"agy.onboarding.lastLoginUsername": "b@example.com"}}
			}
			if err := m.ApplyLiveState(st, true); err != nil {
				t.Fatal(err)
			}
			target := LiveState{Keyring: `{"refresh_token":"c","client_id":"test"}`}
			p := &Profile{Name: "third", Email: "c@example.com", State: target, Fingerprint: stateFingerprint(target)}
			if err := m.saveProfile(p); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unsafe OAuth request"); w.WriteHeader(400) }))
			defer server.Close()
			q, err := m.RefreshAccountQuota(context.Background(), &QuotaClient{HTTP: server.Client(), OAuthURL: server.URL, DisableLocalOAuthDiscovery: true}, p.Name)
			if err != nil || !q.RefreshDeferred {
				t.Fatalf("expected deferred refresh, err=%v quota=%+v", err, q)
			}
		})
	}
}

func TestReviewRevisionWriteFailure(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	if err := os.MkdirAll(filepath.Join(m.Paths.AccountsDir(), stateRevisionFileName), 0700); err != nil {
		t.Fatal(err)
	}
	a, b := m.bumpStateRevisionLocked(), m.bumpStateRevisionLocked()
	if b <= a || m.ReadStateRevision() != b {
		t.Fatalf("revision lost after failed writes: %d / %d / %d", a, b, m.ReadStateRevision())
	}
}

func TestReviewBeginAdvancesRevision(t *testing.T) {
	m, _, _ := setupTestEnv(t, &memKeyring{available: true})
	before := m.ReadStateRevision()
	if err := m.BeginAddAccount(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if m.ReadStateRevision() <= before {
		t.Fatal("pending add with no previous session did not advance revision")
	}
}

type shortLivedApp struct {
	mockApp
	launchedAt time.Time
}

func (a *shortLivedApp) Relaunch(bool) error {
	a.launchedAt = time.Now()
	return nil
}

func (a *shortLivedApp) IsRunning() bool {
	return !a.launchedAt.IsZero() && time.Since(a.launchedAt) < 50*time.Millisecond
}

func TestReviewDelayedAppExit(t *testing.T) {
	m, db, storage := setupTestEnv(t, &memKeyring{available: true})
	m.App = &shortLivedApp{}
	seedLiveCreds(t, m, db, storage, "work@example.com", "rt-work")
	if _, err := m.SaveCurrentAccount(context.Background(), "work"); err != nil {
		t.Fatal(err)
	}
	res, err := m.SwitchAccount(context.Background(), "work", true, false)
	if err != nil || res.Status != SwitchStatusAppExited {
		t.Fatalf("missed delayed exit: %+v, %v", res, err)
	}
}

func TestReviewStandaloneLoginWithStaleCLI(t *testing.T) {
	p := &Profile{Email: "a@example.com", State: LiveState{Files: map[string]string{
		"standaloneToken": makeCredJSON("a@example.com", "old-desktop"),
		"cliToken":        makeCredJSON("a@example.com", "current-cli"),
	}}, SupersededRefreshFPs: []string{sha256Hex("old-cli")}}
	incoming := LiveState{Files: map[string]string{
		"standaloneToken": makeCredJSON("a@example.com", "fresh-desktop"),
		"cliToken":        makeCredJSON("a@example.com", "old-cli"),
	}}
	merged, stale := reconcileCredentials(p, incoming)
	if stale || merged.Files["standaloneToken"] != incoming.Files["standaloneToken"] || merged.Files["cliToken"] != p.State.Files["cliToken"] {
		t.Fatal("alphabetically earlier CLI store blocked the standalone login")
	}
}

// Move the test rollback file out of reach only during switch finalization.
// The second write restores the previous session and makes cleanup possible.
type cleanupFailureKeyring struct {
	*memKeyring
	rollback string
	moved    bool
}

func (k *cleanupFailureKeyring) Write(value string) error {
	if err := k.memKeyring.Write(value); err != nil || k.rollback == "" {
		return err
	}
	from, to := k.rollback, k.rollback+".aside"
	if k.moved {
		from, to = to, from
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	k.moved = !k.moved
	return nil
}

func TestReviewRollbackRetainsPreferredProfile(t *testing.T) {
	kr := &cleanupFailureKeyring{memKeyring: &memKeyring{available: true}}
	m, db, storage := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, m, db, storage, "same@example.com", "same-login")
	for _, name := range []string{"target", "previous"} {
		if _, err := m.SaveCurrentAccount(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if m.readPreferredActiveProfile() != "previous" {
		t.Fatal("missing initial preference")
	}
	beforeTarget, err := m.loadProfile("target")
	if err != nil {
		t.Fatal(err)
	}
	kr.rollback = m.switchRollbackPath()
	result, err := m.SwitchAccount(ctx, "target", true, false)
	if err == nil || result == nil || !result.RolledBack || result.Status != SwitchStatusRolledBack {
		t.Fatalf("expected rollback after cleanup failure, got %+v and %v", result, err)
	}
	if got := m.readPreferredActiveProfile(); got != "previous" {
		t.Fatalf("preferred profile changed to %q", got)
	}
	afterTarget, err := m.loadProfile("target")
	if err != nil {
		t.Fatal(err)
	}
	if afterTarget.LastSwitchedAt != beforeTarget.LastSwitchedAt || afterTarget.StateRevision != beforeTarget.StateRevision {
		t.Fatalf("rollback left target metadata mutated: before=(%q,%d) after=(%q,%d)",
			beforeTarget.LastSwitchedAt, beforeTarget.StateRevision,
			afterTarget.LastSwitchedAt, afterTarget.StateRevision)
	}
}

func TestSwitchDoesNotVerifyLostDesktopLogin(t *testing.T) {
	for scenario, desktop := range map[string]string{
		"CLI only":                         "",
		"expired access":                   `{"email":"work@example.com","access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`,
		"unknown desktop with stale email": `{"refresh_token":"unidentified"}`,
	} {
		t.Run(scenario, func(t *testing.T) {
			kr := &memKeyring{available: true}
			m, db, storage := setupTestEnv(t, kr)
			ctx := context.Background()
			seedLiveCreds(t, m, db, storage, "work@example.com", "rt-work")
			if _, err := m.SaveCurrentAccount(ctx, "work"); err != nil {
				t.Fatal(err)
			}
			app := &scriptableApp{}
			m.App = app
			app.onRelaunch = func() error {
				app.mu.Lock()
				app.running = true
				app.mu.Unlock()
				return m.ApplyLiveState(LiveState{Keyring: desktop, Files: map[string]string{"cliToken": makeCredJSON("work@example.com", "rt-work")}}, true)
			}
			result, err := m.SwitchAccount(ctx, "work", true, false)
			if err != nil || result.Status != SwitchStatusPostLaunchMismatch || result.PostLaunchVerified || result.Warning == "" {
				t.Fatalf("unverified desktop was accepted: %+v, %v", result, err)
			}
		})
	}
}

func TestBeginAddRelaunchesOriginalSessionAfterTransientStartupFailure(t *testing.T) {
	m, db, storage := setupTestEnv(t, &memKeyring{available: true})
	seedLiveCreds(t, m, db, storage, "work@example.com", "rt-work")
	app := &scriptableApp{mockApp: mockApp{running: true}}
	m.App = app
	app.onRelaunch = func() error {
		if !hasDesktopLogin(m.CaptureLiveState()) {
			return os.ErrInvalid
		}
		return app.mockApp.Relaunch(false)
	}
	if err := m.BeginAddAccount(context.Background(), false); err == nil {
		t.Fatal("expected failure starting sign-in")
	}
	active, err := m.GetActiveStatus()
	if err != nil || !app.IsRunning() || active.Email != "work@example.com" || m.HasPendingAdd() {
		t.Fatalf("original session was not reopened: running=%v active=%q err=%v", app.IsRunning(), active.Email, err)
	}
}

func TestUnverifiedDesktopCannotReplaceSavedProfile(t *testing.T) {
	for scenario, desktop := range map[string]string{
		"unknown desktop with CLI email": `{"refresh_token":"unidentified"}`,
		"expired access":                 `{"email":"work@example.com","access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`,
	} {
		t.Run(scenario, func(t *testing.T) {
			kr := &memKeyring{available: true, secret: makeCredJSON("work@example.com", "verified")}
			m, _, _ := setupTestEnv(t, kr)
			ctx := context.Background()
			original, err := m.SaveCurrentAccount(ctx, "work")
			if err != nil {
				t.Fatal(err)
			}
			if err := m.ApplyLiveState(LiveState{Keyring: desktop, Files: map[string]string{"cliToken": makeCredJSON("work@example.com", "verified")}}, true); err != nil {
				t.Fatal(err)
			}
			live, err := m.GetActiveStatus()
			if err != nil {
				t.Fatal(err)
			}
			if live.ProfileName == "work" {
				t.Error("unverified desktop marked as the active profile")
			}
			_, _, _ = m.AutoSaveActiveAccount(ctx)
			saved, err := m.loadProfile("work")
			if err != nil || saved.State.Keyring != original.State.Keyring {
				t.Fatal("unverified desktop replaced the previous working login")
			}
		})
	}
}

func TestFinishAddRejectsExpiredLoginWithoutLosingRecovery(t *testing.T) {
	m, db, storage := setupTestEnv(t, &memKeyring{available: true})
	ctx := context.Background()
	seedLiveCreds(t, m, db, storage, "previous@example.com", "previous")
	if err := m.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyLiveState(LiveState{Keyring: `{"email":"new@example.com","access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.FinishAddAccount(ctx, "new"); err == nil || !m.HasPendingAdd() {
		t.Fatal("expired login consumed the recovery session")
	}
	if err := m.CancelAddAccount(ctx, false, true); err != nil {
		t.Fatal(err)
	}
	active, err := m.GetActiveStatus()
	if err != nil || active.Email != "previous@example.com" {
		t.Fatal("original login was not restored")
	}
}
