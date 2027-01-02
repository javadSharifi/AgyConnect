package accounts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type observingKeyring struct {
	*memKeyring
	read bool
}

func (k *observingKeyring) Read() (string, error) {
	k.read = true
	return k.memKeyring.Read()
}

func TestAutomaticRecoveryWaitsBeforeSelectingActiveAccount(t *testing.T) {
	kr := &observingKeyring{memKeyring: &memKeyring{available: true}}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "active@example.com", "active-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "active"); err != nil {
		t.Fatal(err)
	}
	kr.read = false
	unlock, err := AcquireSwitchLock(ctx, mgr.Paths.AccountsDir())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	shortCtx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()

	if err := mgr.ReapplyActiveAccount(shortCtx, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected recovery to wait for the in-flight switch, got %v", err)
	}
	if kr.read {
		t.Error("automatic recovery read the active account before it owned the switch lock")
	}
}

func TestSwitchDoesNotOverwriteTargetFromConflictingLiveStores(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "target-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "previous@example.com", "previous-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "previous"); err != nil {
		t.Fatal(err)
	}
	if err := kr.Write(makeCredJSON("target@example.com", "target-token")); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(ctx, "target", true, false); err != nil {
		t.Fatalf("switch to intact saved profile: %v", err)
	}
	got, err := ReadDBAuth(dbPath)
	if err != nil || ExtractEmail(got["antigravityUnifiedStateSync.oauthToken"]) != "target@example.com" {
		t.Fatalf("desktop did not switch to the target account (err=%v)", err)
	}
	savedTarget, err := mgr.loadProfile("target")
	if err != nil || savedTarget.Fingerprint != sha256Hex("target-token") {
		t.Fatalf("target profile was corrupted by conflicting live stores: %+v (err=%v)", savedTarget, err)
	}
}

func TestSwitchDoesNotSaveOpaqueTokenFromAnotherKnownAccount(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "first@example.com", "first-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "second@example.com", "second-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "first@example.com", "first-token")
	if err := kr.Write(`{"refresh_token":"second-token"}`); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(ctx, "first", true, false); err != nil {
		t.Fatal(err)
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.ProfileName != "first" || active.Fingerprint != sha256Hex("first-token") {
		t.Fatalf("switch loaded credentials from another saved account: %+v (err=%v)", active, err)
	}
}

func TestSwitchRestoresDeferredRollbackBeforeSavingLiveSession(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "target-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "previous@example.com", "previous-token")
	rbPath := filepath.Join(mgr.Paths.AccountsDir(), rollbackFileName)
	if err := mgr.writeEncryptedState(rbPath, mgr.CaptureLiveState()); err != nil {
		t.Fatal(err)
	}
	// An interrupted switch only managed to apply the target's keyring value.
	if err := mgr.ApplyLiveState(LiveState{Keyring: makeCredJSON("target@example.com", "target-token")}, true); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(mgr.Paths, mgr.Locator, kr, mgr.App)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(ctx, "target", true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.loadProfile("previous"); err != nil {
		t.Fatalf("previous account was lost instead of saved after recovery: %v", err)
	}
	got, err := ReadDBAuth(dbPath)
	if err != nil || ExtractEmail(got["antigravityUnifiedStateSync.oauthToken"]) != "target@example.com" {
		t.Fatalf("target's saved desktop credentials were lost (err=%v)", err)
	}
	if _, err := os.Stat(rbPath); !os.IsNotExist(err) {
		t.Fatalf("rollback snapshot remains after recovery and successful switch: %v", err)
	}
}

func TestSwitchRejectsEmptySavedProfile(t *testing.T) {
	mgr, dbPath, appPath := setupTestEnv(t, &memKeyring{available: true})
	seedLiveCreds(t, mgr, dbPath, appPath, "current@example.com", "current-token")
	if err := mgr.saveProfile(&Profile{Name: "empty"}); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(context.Background(), "empty", true, false); err == nil {
		t.Error("an empty profile was accepted as an account")
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || !active.SignedIn || active.Email != "current@example.com" {
		t.Fatalf("active session changed after selecting an empty profile: %+v (err=%v)", active, err)
	}
}

func TestSwitchRejectsLegacyProfileWhenItsOnlyStoreIsMissing(t *testing.T) {
	mgr, dbPath, appPath := setupTestEnv(t, &memKeyring{available: true})
	seedLiveCreds(t, mgr, dbPath, appPath, "current@example.com", "current-token")
	legacyData := `{"name":"legacy","dbs":{"globalStorage/state.vscdb":{"antigravityUnifiedStateSync.oauthToken":"{\"refresh_token\":\"legacy-token\"}"}}}`
	profilePath := filepath.Join(mgr.Paths.AccountsDir(), "legacy.json")
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, []byte(legacyData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dbPath); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.SwitchAccount(context.Background(), "legacy", true, false); err == nil {
		t.Error("switch reported success even though the target's token could not be installed")
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "current@example.com" {
		t.Fatalf("current sign-in was lost: %+v (err=%v)", active, err)
	}
}

func TestSwitchLeavesPendingAddSessionIntact(t *testing.T) {
	mgr, dbPath, appPath := setupTestEnv(t, &memKeyring{available: true})
	ctx := context.Background()
	seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "target-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "original@example.com", "original-token")
	if err := mgr.BeginAddAccount(ctx, false); err != nil {
		t.Fatal(err)
	}
	seedLiveCreds(t, mgr, dbPath, appPath, "new@example.com", "new-token")
	if _, err := mgr.SwitchAccount(ctx, "target", true, false); err == nil {
		t.Error("switch succeeded while another sign-in was in progress")
	}
	active, err := mgr.GetActiveStatus()
	if err != nil || active.Email != "new@example.com" || !mgr.HasPendingAdd() {
		t.Fatalf("pending sign-in was changed by the switch: %+v (err=%v)", active, err)
	}
}

func TestActiveQuotaRefreshKeepsOriginalProfileAfterSwitch(t *testing.T) {
	kr := &memKeyring{available: true}
	mgr, dbPath, appPath := setupTestEnv(t, kr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seedLiveCreds(t, mgr, dbPath, appPath, "target@example.com", "target-token")
	if _, err := mgr.SaveCurrentAccount(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ApplyLiveState(LiveState{Keyring: `{"email":"original@example.com","access_token":"access-original"}`}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SaveCurrentAccount(ctx, "original"); err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
			_, _ = io.WriteString(w, `{"cloudaicompanionProject":"original-project"}`)
		case strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary"):
			_, _ = io.WriteString(w, `{"groups":[{"buckets":[{"bucketId":"g5h","window":"5h","remainingFraction":0.9}]}]}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()
	client := &QuotaClient{HTTP: srv.Client(), CloudCodeURL: srv.URL + "/v1internal:"}
	done := make(chan error, 1)
	go func() {
		_, err := mgr.RefreshAccountQuota(ctx, client, "")
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("quota request never reached the server")
	}
	_, switchErr := mgr.SwitchAccount(ctx, "target", true, false)
	close(release)
	if switchErr != nil {
		t.Fatal(switchErr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	target, err := mgr.loadProfile("target")
	if err != nil {
		t.Fatal(err)
	}
	if target.Quota != nil {
		t.Error("the target received quota data from the account active before the switch")
	}
	original, err := mgr.loadProfile("original")
	if err != nil {
		t.Fatal(err)
	}
	if original.Quota == nil || original.Quota.Project != "original-project" {
		t.Error("original profile did not receive its own quota data")
	}
}
