package accounts

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestStress_RepeatedAndManyAccountSwitching(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	const numAccounts = 12
	for i := 0; i < numAccounts; i++ {
		name := fmt.Sprintf("acct-%02d", i)
		email := fmt.Sprintf("user%02d@example.com", i)
		seedLiveCreds(t, mgr, dbPath, appPath, email, fmt.Sprintf("rt-fake-%02d", i))
		if _, err := mgr.SaveCurrentAccount(ctx, name); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
	}

	app := mgr.App.(*mockApp)
	for round := 0; round < 3; round++ {
		for i := 0; i < numAccounts; i++ {
			app.running = (i%2 == 0)
			target := fmt.Sprintf("acct-%02d", i)
			res, err := mgr.SwitchAccount(ctx, target, true, false)
			if err != nil {
				t.Fatalf("round %d switch to %s failed: %v", round, target, err)
			}
			if res.SwitchedTo != target {
				t.Fatalf("got %q, want %q", res.SwitchedTo, target)
			}
			active, err := mgr.GetActiveStatus()
			if err != nil || !active.SignedIn || active.ProfileName != target {
				t.Fatalf("active mismatch after switch to %s: %+v (err=%v)", target, active, err)
			}
		}
	}
}

func TestStress_SimultaneousSwitchRequestsSerialized(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-a")
	seedLiveCreds(t, mgr, dbPath, appPath, "b@example.com", "rt-b")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-b")

	var wg sync.WaitGroup
	var errCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		target := "acct-a"
		if i%2 == 1 {
			target = "acct-b"
		}
		go func(name string) {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if _, err := mgr.SwitchAccount(c, name, true, false); err != nil {
				errCount.Add(1)
			}
		}(target)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("expected 0 errors under concurrent switching, got %d", errCount.Load())
	}
	doc, err := mgr.DoctorAccounts()
	if err != nil || !doc.Healthy {
		t.Fatalf("expected healthy stores after concurrent switches, got %+v (err=%v)", doc, err)
	}
}

func TestStress_NonTokenDBMetadataDoesNotBreakSwitch(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "meta@example.com", "rt-meta")
	if err := WriteDBAuth(dbPath, map[string]string{
		"antigravityUnifiedStateSync.userStatus":   `{"tier":"g1-pro-tier","active":true}`,
		"antigravityUnifiedStateSync.modelCredits": `{"remaining":42}`,
		"antigravityAuthStatus":                    `{"authenticated":true}`,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "meta"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "other@example.com", "rt-other")
	if _, err := mgr.SaveCurrentAccount(ctx, "other"); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(ctx, "meta", true, false); err != nil {
		t.Fatalf("BUG-02 regression: switch failed when non-token DB keys present: %v", err)
	}
	doc, err := mgr.DoctorAccounts()
	if err != nil || !doc.Healthy {
		t.Fatalf("BUG-02 regression: DoctorAccounts false conflict: %+v (err=%v)", doc, err)
	}
}

func TestStress_LockedSQLiteDatabaseRollsBackCleanly(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-a")
	seedLiveCreds(t, mgr, dbPath, appPath, "b@example.com", "rt-b")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-b")

	locker, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	if _, err := locker.Exec("BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}

	_, switchErr := mgr.SwitchAccount(ctx, "acct-a", true, false)
	_, _ = locker.Exec("ROLLBACK")
	if switchErr == nil {
		t.Fatal("expected SwitchAccount to fail while state.vscdb is exclusively locked")
	}
}

func TestStress_CorruptedSnapshotAndCrashRecovery(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "good@example.com", "rt-good")
	_, _ = mgr.SaveCurrentAccount(ctx, "good")

	corruptPath := filepath.Join(mgr.Paths.AccountsDir(), "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte(`{"name":"corrupt", BROKEN`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SwitchAccount(ctx, "corrupt", true, false); err == nil {
		t.Fatal("expected error switching to corrupt profile")
	}

	rbPath := filepath.Join(mgr.Paths.AccountsDir(), rollbackFileName)
	prev := mgr.CaptureLiveState()
	if err := mgr.writeEncryptedState(rbPath, prev); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "half@example.com", "rt-half")

	mgr2, err := NewManager(mgr.Paths, mgr.Locator, kr, &mockApp{running: false})
	if err != nil {
		t.Fatal(err)
	}
	active, err := mgr2.GetActiveStatus()
	if err != nil || active.Email != "good@example.com" {
		t.Fatalf("expected crash recovery to restore good@example.com, got %+v (err=%v)", active, err)
	}
}

func TestStress_FailedRollbackDoesNotRelaunchApp(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "a@example.com", "rt-a")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-a")
	seedLiveCreds(t, mgr, dbPath, appPath, "b@example.com", "rt-b")
	_, _ = mgr.SaveCurrentAccount(ctx, "acct-b")

	app := mgr.App.(*mockApp)
	app.running = true
	relaunchesBefore := app.relaunches
	kr.failWritesRemaining = 2

	res, err := mgr.SwitchAccount(ctx, "acct-a", true, false)
	if err == nil || res == nil || res.RolledBack {
		t.Fatalf("expected failed rollback error, got res=%+v err=%v", res, err)
	}
	if app.relaunches != relaunchesBefore {
		t.Fatalf("BUG-10 regression: app relaunched despite failed rollback (relaunches=%d)", app.relaunches)
	}
}

func TestAudit_SignedOutWithStaleAppStorageEmail(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	// Seed only stale email in app_storage.json with no usable tokens anywhere.
	if err := mgr.ApplyLiveState(LiveState{
		AppStorage: map[string]map[string]any{
			appPath: {"agy.onboarding.lastLoginUsername": "stale@example.com"},
		},
	}, true); err != nil {
		t.Fatal(err)
	}
	_ = dbPath

	active, err := mgr.GetActiveStatus()
	if err != nil {
		t.Fatal(err)
	}
	if active.SignedIn {
		t.Fatalf("BUG-17 regression: expected SignedIn=false when no usable token exists, got %+v", active)
	}

	// BUG-11 regression: BeginAddAccount should succeed even when stale lastLoginUsername remains.
	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatalf("BUG-11 regression: BeginAddAccount failed after sign-out: %v", err)
	}
}

func TestAudit_ProfileNameValidationAndUTF8Disambiguate(t *testing.T) {
	for _, bad := range []string{"CON", "nul", "COM1.json", "work.", "work "} {
		if err := ValidateProfileName(bad); err == nil {
			t.Fatalf("BUG-12 regression: expected %q to be rejected by ValidateProfileName", bad)
		}
	}

	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	// 63-rune Persian name
	longBase := "حساب-کاربری-شماره-اول-برای-تست-طولانی-بودن-نام-پروفایل-در-سیستم"
	for len([]rune(longBase)) < 63 {
		longBase += "ا"
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "u1@example.com", "rt-u1")
	if _, err := mgr.SaveCurrentAccount(ctx, longBase); err != nil {
		t.Fatalf("save unicode profile: %v", err)
	}

	cand := mgr.disambiguateName(longBase, "u2@example.com")
	if !utf8.ValidString(cand) {
		t.Fatalf("BUG-19 regression: disambiguateName produced invalid UTF-8: %x", cand)
	}
	if utf8.RuneCountInString(cand) > 64 {
		t.Fatalf("BUG-19 regression: disambiguateName exceeded 64 runes: %d", utf8.RuneCountInString(cand))
	}

	// Symlink guard
	target := filepath.Join(t.TempDir(), "outside.json")
	_ = os.WriteFile(target, []byte("{}"), 0o600)
	linkPath := filepath.Join(mgr.Paths.AccountsDir(), "symlinked.json")
	if err := os.Symlink(target, linkPath); err == nil {
		if _, err := mgr.profilePath("symlinked"); err == nil {
			t.Fatal("BUG-12 regression: expected symlinked profile path to be rejected")
		}
	}
}

func TestRecoverPendingRollback_QuarantinesCorruptSnapshot(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, _, _ := setupTestEnv(t, kr)

	rbPath := filepath.Join(mgr.Paths.AccountsDir(), rollbackFileName)
	if err := os.MkdirAll(filepath.Dir(rbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rbPath, []byte("not-valid-encrypted-rollback"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewManager(mgr.Paths, mgr.Locator, kr, mgr.App); err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := os.Stat(rbPath); !os.IsNotExist(err) {
		t.Fatalf("expected original corrupt rollback file to be moved, stat err=%v", err)
	}
	matches, err := filepath.Glob(rbPath + ".corrupt.*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected quarantined .corrupt.* file, got %v (err=%v)", matches, err)
	}
}
