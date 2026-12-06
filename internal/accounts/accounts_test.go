package accounts

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

type memKeyring struct {
	mu                  sync.Mutex
	available           bool
	secret              string
	failWritesRemaining int
}

func (m *memKeyring) Kind() string    { return "mem-keyring" }
func (m *memKeyring) Available() bool { return m.available }
func (m *memKeyring) Read() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.secret, nil
}
func (m *memKeyring) Write(s string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failWritesRemaining > 0 {
		m.failWritesRemaining--
		return os.ErrPermission
	}
	m.secret = s
	return nil
}
func (m *memKeyring) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secret = ""
	return nil
}

type mockApp struct {
	running   bool
	quits     int
	relaunches int
}

func (a *mockApp) IsRunning() bool              { return a.running }
func (a *mockApp) Quit(time.Duration) bool      { a.running = false; a.quits++; return true }
func (a *mockApp) Relaunch(bool) error          { a.running = true; a.relaunches++; return nil }

func makeJWT(email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"` + email + `"}`))
	return hdr + "." + pay + ".sig"
}

func makeCredJSON(email, refresh string) string {
	b, _ := json.Marshal(map[string]any{
		"refresh_token": refresh,
		"id_token":      makeJWT(email),
	})
	return string(b)
}

func setupTestEnv(t *testing.T, kr KeyringStore) (*Manager, string, string) {
	t.Helper()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	paths, err := config.ResolvePaths(filepath.Join(base, "agy-proxy"))
	if err != nil {
		t.Fatal(err)
	}

	var appDir string
	switch runtime.GOOS {
	case "darwin":
		appDir = filepath.Join(home, "Library", "Application Support", "Antigravity")
	case "windows":
		appDir = filepath.Join(home, "AppData", "Roaming", "Antigravity")
	default:
		appDir = filepath.Join(home, ".config", "Antigravity")
	}
	dbPath := filepath.Join(appDir, "User", "globalStorage", "state.vscdb")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	appStoragePath := filepath.Join(appDir, "app_storage.json")
	if err := os.WriteFile(appStoragePath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(paths, NewStoreLocator(home), kr, &mockApp{running: true})
	if err != nil {
		t.Fatal(err)
	}
	return mgr, dbPath, appStoragePath
}

func seedLiveCreds(t *testing.T, mgr *Manager, dbPath, appStoragePath, email, refresh string) {
	t.Helper()
	cred := makeCredJSON(email, refresh)
	gk := GoKeyringPrefix + base64.StdEncoding.EncodeToString([]byte(cred))
	st := LiveState{
		Keyring: gk,
		Files: map[string]string{
			"cliToken":        cred,
			"standaloneToken": cred,
			"oauthCreds":      cred,
		},
		DBs: map[string]map[string]string{
			dbPath: {
				"antigravityUnifiedStateSync.oauthToken": cred,
				"google.google-antigravity":              cred,
			},
		},
		AppStorage: map[string]map[string]any{
			appStoragePath: {
				"agy.onboarding.lastLoginUsername": email,
			},
		},
	}
	if err := mgr.ApplyLiveState(st, true); err != nil {
		t.Fatal(err)
	}
}

func TestTokenExtractionAndGoKeyringPrefix(t *testing.T) {
	cred := makeCredJSON("Alice@Example.com", "rt-123")
	encoded := GoKeyringPrefix + base64.StdEncoding.EncodeToString([]byte(cred))

	if got := ExtractEmail(encoded); got != "alice@example.com" {
		t.Fatalf("ExtractEmail = %q, want alice@example.com", got)
	}
	fp1 := TokenFingerprint(cred)
	fp2 := TokenFingerprint(encoded)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("fingerprint mismatch: %q vs %q", fp1, fp2)
	}
	if !HasUsableToken(encoded) || HasUsableToken("{}") {
		t.Fatal("HasUsableToken returned unexpected result")
	}
}

func TestSaveSwitchRollbackAndClear(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "alice@example.com", "rt-alice")
	if _, err := mgr.SaveCurrentAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}

	seedLiveCreds(t, mgr, dbPath, appPath, "bob@example.com", "rt-bob")
	if _, err := mgr.SaveCurrentAccount(ctx, "bob"); err != nil {
		t.Fatal(err)
	}

	// Switch to alice -> succeeds and removes .rollback.json
	res, err := mgr.SwitchAccount(ctx, "alice", true, false)
	if err != nil {
		t.Fatalf("SwitchAccount(alice) error: %v", err)
	}
	if res.SwitchedTo != "alice" || !res.Restarted || res.RolledBack {
		t.Fatalf("unexpected SwitchResult: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(mgr.Paths.AccountsDir(), rollbackFileName)); !os.IsNotExist(err) {
		t.Fatal("expected .rollback.json to be deleted after successful switch")
	}

	// Simulate failure during switch to bob -> must roll back to alice
	kr.failWritesRemaining = 1
	resFail, err := mgr.SwitchAccount(ctx, "bob", false, false)
	if err == nil {
		t.Fatal("expected error when keyring write fails")
	}
	if resFail == nil || !resFail.RolledBack {
		t.Fatalf("expected rollback on failure, got %+v", resFail)
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "alice@example.com" {
		t.Fatalf("expected rollback to restore alice, got %+v (err=%v)", active, err)
	}

	// ClearActiveSession must clear all 5 DBAuthKeys including google.google-antigravity
	if err := mgr.ClearActiveSession(); err != nil {
		t.Fatal(err)
	}
	dbMap, err := ReadDBAuth(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(dbMap) != 0 {
		t.Fatalf("expected all DBAuthKeys cleared, got %v", dbMap)
	}
}

func TestAddAccountWizardCancelAndFinish(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "alice@example.com", "rt-alice")

	// Begin -> Cancel restores alice
	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	if st, _ := mgr.GetActiveStatus(); st.SignedIn {
		t.Fatal("expected signed out after BeginAddAccount")
	}
	if err := mgr.CancelAddAccount(ctx, false, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := mgr.GetActiveStatus(); !st.SignedIn || st.Email != "alice@example.com" {
		t.Fatalf("expected alice restored after CancelAddAccount, got %+v", st)
	}

	// Begin -> sign in as carol -> Finish saves carol
	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "carol@example.com", "rt-carol")
	prof, err := mgr.FinishAddAccount(ctx, "carol")
	if err != nil || prof.Email != "carol@example.com" {
		t.Fatalf("FinishAddAccount failed: %+v, err=%v", prof, err)
	}
}

func TestDoctorAndHeadlessAndLockContention(t *testing.T) {
	// Headless (keyring unavailable)
	kr := &memKeyring{available: false}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "headless@example.com", "rt-headless")
	if _, err := mgr.SaveCurrentAccount(ctx, "headless"); err != nil {
		t.Fatalf("headless SaveCurrentAccount error: %v", err)
	}
	if _, list, err := mgr.ListAccounts(); err != nil || len(list) != 1 {
		t.Fatalf("headless ListAccounts = %v, err=%v", list, err)
	}

	// Doctor conflict detection: write conflicting email to oauthCreds
	paths := mgr.Locator.TokenFilePaths()
	if err := os.WriteFile(paths["oauthCreds"], []byte(makeCredJSON("other@example.com", "rt-other")), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := mgr.DoctorAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if rep.Healthy || len(rep.Conflicts) == 0 {
		t.Fatalf("expected DoctorAccounts to report conflict, got %+v", rep)
	}

	// OS lock contention
	unlock, err := AcquireSwitchLock(ctx, mgr.Paths.AccountsDir())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	if u2, err := AcquireSwitchLock(shortCtx, mgr.Paths.AccountsDir()); err == nil {
		u2()
		t.Fatal("expected second AcquireSwitchLock to fail while lock is held")
	}
}

func TestDPAPIOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DPAPI test only runs on Windows")
	}
	if enc, err := ProtectSecret(""); err != nil || enc != "" {
		t.Fatalf("ProtectSecret(\"\") = (%q, %v)", enc, err)
	}
	if dec, err := UnprotectSecret("dpapi-b64:"); err != nil || dec != "" {
		t.Fatalf("UnprotectSecret(\"dpapi-b64:\") = (%q, %v)", dec, err)
	}
	for i := 0; i < 50; i++ {
		secret := "refresh-token-secret-value"
		enc, err := ProtectSecret(secret)
		if err != nil {
			t.Fatalf("ProtectSecret iter %d: %v", i, err)
		}
		if !strings.HasPrefix(enc, dpapiPrefix) {
			t.Fatalf("expected dpapi-b64: prefix, got %q", enc)
		}
		dec, err := UnprotectSecret(enc)
		if err != nil {
			t.Fatalf("UnprotectSecret iter %d: %v", i, err)
		}
		if dec != secret {
			t.Fatalf("round-trip mismatch: %q", dec)
		}
	}

	// Verify saved profile on disk uses dpapi-b64: and contains no plaintext refresh token.
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	seedLiveCreds(t, mgr, dbPath, appPath, "win@example.com", "super-secret-rt-999")
	if _, err := mgr.SaveCurrentAccount(context.Background(), "win"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(mgr.Paths.AccountsDir(), "win.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), dpapiPrefix) || strings.Contains(string(raw), "super-secret-rt-999") {
		t.Fatalf("expected encrypted dpapi-b64: tokens on disk, got:\n%s", string(raw))
	}
}

func TestV1FlatProfileCompatibility(t *testing.T) {
	v1JSON := `{"schema_version":1,"name":"legacy","email":"v1@example.com","fingerprint":"fp1","saved_at":1700000000,"keyring":"kr-val","files":{"oauthCreds":"{}"},"dbs":{},"app_storage":{}}`
	var p Profile
	if err := json.Unmarshal([]byte(v1JSON), &p); err != nil {
		t.Fatalf("Unmarshal v1 flat profile error: %v", err)
	}
	if p.Email != "v1@example.com" || p.State.Keyring != "kr-val" || p.State.Files["oauthCreds"] != "{}" {
		t.Fatalf("unexpected v1 profile decoded: %+v", p)
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `"state"`) || !strings.Contains(string(out), `"keyring":"kr-val"`) {
		t.Fatalf("expected v1 flat JSON output, got: %s", out)
	}
}

func TestBeginAddAutoSavesPreviousAndChecksAccess(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()

	seedLiveCreds(t, mgr, dbPath, appPath, "prev@example.com", "rt-prev-1")

	if access := mgr.CheckStoreAccess(); !access.Accessible {
		t.Fatalf("expected CheckStoreAccess accessible, got %+v", access)
	}

	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatalf("BeginAddAccount error: %v", err)
	}

	// Previous unsaved account must now be persisted in saved accounts.
	_, list, err := mgr.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Email != "prev@example.com" {
		t.Fatalf("expected prev@example.com auto-saved before clear, got %+v", list)
	}

	// Simulate failed add (user did not sign in before clicking Finish).
	if _, err := mgr.FinishAddAccount(ctx, "failed-new"); err == nil {
		t.Fatal("expected FinishAddAccount to fail with no signed-in session")
	}

	// Previous account must still remain in saved accounts.
	_, listAfterFail, err := mgr.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(listAfterFail) != 1 || listAfterFail[0].Email != "prev@example.com" {
		t.Fatalf("expected prev@example.com preserved after failed add, got %+v", listAfterFail)
	}

	// Read-only Antigravity state.vscdb must be reported by CheckStoreAccess.
	if os.Geteuid() != 0 {
		if err := os.Chmod(dbPath, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })

		access := mgr.CheckStoreAccess()
		if access.Accessible || len(access.Issues) == 0 {
			t.Fatalf("expected CheckStoreAccess to report read-only dbPath, got %+v", access)
		}
	}
}
