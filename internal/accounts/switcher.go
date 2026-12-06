package accounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	rollbackFileName           = ".rollback.json"
	pendingAddRollbackFileName = ".pending_add_rollback.json"
)

// Manager orchestrates account snapshots, switching, rollback, and store sync.
type Manager struct {
	Paths   *config.Paths
	Locator *StoreLocator
	Keyring KeyringStore
	App     AppController
}

// NewManager creates an account Manager.
func NewManager(paths *config.Paths, locator *StoreLocator, kr KeyringStore, app AppController) (*Manager, error) {
	if paths == nil {
		return nil, fmt.Errorf("accounts manager requires non-nil paths")
	}
	if locator == nil {
		locator = NewStoreLocator("")
	}
	if kr == nil {
		kr = NewOSKeyring()
	}
	return &Manager{
		Paths:   paths,
		Locator: locator,
		Keyring: kr,
		App:     app,
	}, nil
}

// CaptureLiveState reads the current credentials across all 4 stores.
func (m *Manager) CaptureLiveState() LiveState {
	st := LiveState{
		Files:      make(map[string]string),
		DBs:        make(map[string]map[string]string),
		AppStorage: make(map[string]map[string]any),
	}

	if m.Keyring != nil && m.Keyring.Available() {
		if secret, err := m.Keyring.Read(); err == nil && secret != "" {
			st.Keyring = secret
		}
	}

	for name, path := range m.Locator.TokenFilePaths() {
		if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
			st.Files[name] = string(data)
		}
	}

	for _, dbPath := range m.Locator.DBPaths() {
		if kvs, err := ReadDBAuth(dbPath); err == nil && len(kvs) > 0 {
			st.DBs[dbPath] = kvs
		}
	}

	for _, appPath := range m.Locator.AppStoragePaths() {
		if kvs, err := ReadAppStorageKeys(appPath); err == nil && len(kvs) > 0 {
			st.AppStorage[appPath] = kvs
		}
	}
	return st
}

// ApplyLiveState writes state to all 4 stores, clearing missing keys when clearMissing is true.
func (m *Manager) ApplyLiveState(state LiveState, clearMissing bool) error {
	if m.Keyring != nil && m.Keyring.Available() {
		if state.Keyring != "" {
			if err := m.Keyring.Write(state.Keyring); err != nil {
				return fmt.Errorf("write keyring: %w", err)
			}
		} else if clearMissing {
			if err := m.Keyring.Delete(); err != nil {
				return fmt.Errorf("delete keyring: %w", err)
			}
		}
	}

	for name, path := range m.Locator.TokenFilePaths() {
		if content, ok := state.Files[name]; ok && content != "" {
			if err := config.AtomicWriteFile(path, []byte(content), 0o600); err != nil {
				return fmt.Errorf("write token file %s: %w", name, err)
			}
		} else if clearMissing {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove token file %s: %w", name, err)
			}
		}
	}

	for _, dbPath := range m.Locator.DBPaths() {
		var kvs map[string]string
		if state.DBs != nil {
			kvs = state.DBs[dbPath]
		}
		if err := WriteDBAuth(dbPath, kvs, clearMissing); err != nil {
			return fmt.Errorf("sync db %q: %w", dbPath, err)
		}
	}

	for _, appPath := range m.Locator.AppStoragePaths() {
		var kvs map[string]any
		if state.AppStorage != nil {
			kvs = state.AppStorage[appPath]
		}
		if err := WriteAppStorageKeys(appPath, kvs, clearMissing); err != nil {
			return fmt.Errorf("sync app_storage %q: %w", appPath, err)
		}
	}
	return nil
}

// ClearActiveSession removes credentials from all 4 stores.
func (m *Manager) ClearActiveSession() error {
	return m.ApplyLiveState(LiveState{}, true)
}

// VerifyLiveState checks that the live stores match expectedEmail and expectedFP without conflicts.
func (m *Manager) VerifyLiveState(expectedEmail, expectedFP string) error {
	st := m.CaptureLiveState()
	identities, _, _, _ := inspectLiveState(st)

	var matchedFP, matchedEmail bool
	for _, id := range identities {
		if expectedFP != "" && id.Fingerprint == expectedFP {
			matchedFP = true
		}
		if expectedEmail != "" && id.Email != "" {
			if id.Email != NormalizeEmail(expectedEmail) {
				return fmt.Errorf("store %s has conflicting email %q (want %q)", id.Store, id.Email, expectedEmail)
			}
			matchedEmail = true
		}
	}
	if expectedFP != "" && !matchedFP {
		return fmt.Errorf("expected token fingerprint %s not found in live stores", expectedFP)
	}
	if expectedEmail != "" && !matchedEmail {
		return fmt.Errorf("expected email %q not found in live stores", expectedEmail)
	}
	return nil
}

// GetActiveStatus returns the currently signed-in account and matches it to saved profiles.
func (m *Manager) GetActiveStatus() (ActiveStatus, error) {
	st := m.CaptureLiveState()
	_, email, fp, source := inspectLiveState(st)
	if fp == "" && email == "" {
		return ActiveStatus{SignedIn: false}, nil
	}

	status := ActiveStatus{
		SignedIn:    true,
		Email:       email,
		Fingerprint: fp,
		Source:      source,
	}

	profiles, err := m.loadAllProfiles()
	if err != nil {
		return status, nil
	}
	for _, p := range profiles {
		if fp != "" && p.Fingerprint == fp {
			status.ProfileName = p.Name
			status.Quota = p.Quota
			if status.Email == "" {
				status.Email = p.Email
			}
			return status, nil
		}
	}
	for _, p := range profiles {
		if email != "" && NormalizeEmail(p.Email) == NormalizeEmail(email) {
			status.ProfileName = p.Name
			status.Quota = p.Quota
			if fp != "" && fp != p.Fingerprint {
				// Sync refreshed local token into saved profile.
				p.Fingerprint = fp
				p.State = st
				_ = m.saveProfile(p)
			}
			return status, nil
		}
	}
	return status, nil
}

// ListAccounts returns the active status and all saved account summaries.
func (m *Manager) ListAccounts() (ActiveStatus, []AccountSummary, error) {
	active, err := m.GetActiveStatus()
	if err != nil {
		return ActiveStatus{}, nil, err
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return active, nil, err
	}

	summaries := make([]AccountSummary, 0, len(profiles))
	for _, p := range profiles {
		summaries = append(summaries, AccountSummary{
			Name:           p.Name,
			Email:          p.Email,
			Fingerprint:    p.Fingerprint,
			SavedAt:        p.SavedAt,
			LastSwitchedAt: p.LastSwitchedAt,
			Active:         active.SignedIn && active.ProfileName == p.Name,
			Quota:          p.Quota,
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].Name < summaries[j].Name
	})
	return active, summaries, nil
}

// SaveCurrentAccount snapshots the active session to a named profile.
func (m *Manager) SaveCurrentAccount(ctx context.Context, name string) (*Profile, error) {
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return nil, err
	}
	defer unlock()

	return m.saveCurrentLocked(name)
}

func (m *Manager) saveCurrentLocked(name string) (*Profile, error) {
	st := m.CaptureLiveState()
	return m.saveStateAsProfileLocked(st, name, false)
}

func (m *Manager) saveStateAsProfileLocked(st LiveState, name string, updateExisting bool) (*Profile, error) {
	_, email, fp, _ := inspectLiveState(st)
	if fp == "" && email == "" {
		return nil, fmt.Errorf("no active signed-in session found")
	}

	if updateExisting && name == "" {
		profiles, _ := m.loadAllProfiles()
		for _, p := range profiles {
			if (fp != "" && p.Fingerprint == fp) || (email != "" && NormalizeEmail(p.Email) == NormalizeEmail(email)) {
				p.Email = email
				p.Fingerprint = fp
				p.SavedAt = time.Now().UTC().Format(time.RFC3339)
				p.State = st
				if err := m.saveProfile(p); err != nil {
					return nil, err
				}
				return p, nil
			}
		}
	}

	if name == "" {
		base := SanitizeProfileName(email)
		if base == "" {
			base = "account"
		}
		name = m.disambiguateName(base, email)
	}
	if err := ValidateProfileName(name); err != nil {
		return nil, err
	}

	prof := &Profile{
		SchemaVersion: SchemaVersion,
		Name:          name,
		Email:         email,
		Fingerprint:   fp,
		SavedAt:       time.Now().UTC().Format(time.RFC3339),
		State:         st,
	}
	if err := m.saveProfile(prof); err != nil {
		return nil, err
	}
	return prof, nil
}

// AutoSaveActiveAccount saves or updates the active session unless a lock or pending add is active.
func (m *Manager) AutoSaveActiveAccount(ctx context.Context) (string, string, error) {
	pendingPath := filepath.Join(m.Paths.AccountsDir(), pendingAddRollbackFileName)
	if _, err := os.Stat(pendingPath); err == nil {
		return "skipped", "", nil
	}

	lockCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return "skipped", "", nil
	}
	defer unlock()

	st := m.CaptureLiveState()
	_, email, fp, _ := inspectLiveState(st)
	if fp == "" && email == "" {
		return "none", "", nil
	}

	profiles, _ := m.loadAllProfiles()
	for _, p := range profiles {
		if (fp != "" && p.Fingerprint == fp) || (email != "" && NormalizeEmail(p.Email) == NormalizeEmail(email)) {
			p.Email = email
			p.Fingerprint = fp
			p.State = st
			if err := m.saveProfile(p); err != nil {
				return "", "", err
			}
			return "updated", p.Name, nil
		}
	}

	prof, err := m.saveStateAsProfileLocked(st, "", false)
	if err != nil {
		return "", "", err
	}
	return "created", prof.Name, nil
}

// SwitchAccount atomically switches the active session to the named profile with rollback on failure.
func (m *Manager) SwitchAccount(ctx context.Context, name string, restart bool, attachProxy bool) (*SwitchResult, error) {
	if err := ValidateProfileName(name); err != nil {
		return nil, err
	}
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return nil, err
	}
	defer unlock()

	target, err := m.loadProfile(name)
	if err != nil {
		return nil, fmt.Errorf("load profile %q: %w", name, err)
	}

	previous := m.CaptureLiveState()
	rbPath := filepath.Join(m.Paths.AccountsDir(), rollbackFileName)
	if err := m.writeEncryptedState(rbPath, previous); err != nil {
		return nil, fmt.Errorf("save rollback snapshot: %w", err)
	}

	if restart && m.App != nil && m.App.IsRunning() {
		_ = m.App.Quit(10 * time.Second)
	}

	rollback := func(cause error) (*SwitchResult, error) {
		rbErr := m.ApplyLiveState(previous, true)
		if rbErr != nil {
			return &SwitchResult{RolledBack: false}, fmt.Errorf("switch failed (%v) and rollback failed (%w)", cause, rbErr)
		}
		return &SwitchResult{RolledBack: true}, fmt.Errorf("switch failed and rolled back: %w", cause)
	}

	if err := m.ApplyLiveState(target.State, true); err != nil {
		return rollback(err)
	}
	if err := m.VerifyLiveState(target.Email, target.Fingerprint); err != nil {
		return rollback(err)
	}

	target.LastSwitchedAt = time.Now().UTC().Format(time.RFC3339)
	if err := m.saveProfile(target); err != nil {
		return rollback(err)
	}
	_ = os.Remove(rbPath)

	restarted := false
	var warn string
	if restart && m.App != nil {
		if err := m.App.Relaunch(attachProxy); err != nil {
			warn = err.Error()
		} else {
			restarted = true
		}
	}

	return &SwitchResult{
		SwitchedTo: target.Name,
		Email:      target.Email,
		Restarted:  restarted,
		RolledBack: false,
		Warning:    warn,
	}, nil
}

// DeleteAccount removes a saved profile JSON file.
func (m *Manager) DeleteAccount(name string) error {
	if err := ValidateProfileName(name); err != nil {
		return err
	}
	p := filepath.Join(m.Paths.AccountsDir(), name+".json")
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("delete profile %q: %w", name, err)
	}
	return nil
}

// RefreshAccountQuota fetches live remaining quota for a saved profile (or the active session if name is empty).
func (m *Manager) RefreshAccountQuota(ctx context.Context, client *QuotaClient, name string) (*QuotaSnapshot, error) {
	if client == nil {
		client = NewQuotaClient(nil)
	}
	if name == "" {
		st := m.CaptureLiveState()
		snap, _ := client.FetchQuotaForState(ctx, &st)
		if active, err := m.GetActiveStatus(); err == nil && active.ProfileName != "" {
			if prof, err := m.loadProfile(active.ProfileName); err == nil {
				prof.Quota = snap
				_ = m.saveProfile(prof)
			}
		}
		return snap, nil
	}
	if err := ValidateProfileName(name); err != nil {
		return nil, err
	}
	prof, err := m.loadProfile(name)
	if err != nil {
		return nil, fmt.Errorf("load profile %q: %w", name, err)
	}
	snap, updated := client.FetchQuotaForState(ctx, &prof.State)
	prof.Quota = snap
	if updated {
		prof.Fingerprint = stateFingerprint(prof.State)
	}
	if err := m.saveProfile(prof); err != nil {
		return snap, err
	}
	return snap, nil
}

// RefreshAllQuotas fetches live remaining quota for all saved profiles (and active session if unsaved).
func (m *Manager) RefreshAllQuotas(ctx context.Context, client *QuotaClient) (ActiveStatus, []AccountSummary, error) {
	return m.RefreshStaleQuotas(ctx, client, 0)
}

// RefreshStaleQuotas refreshes quota only for profiles whose cached quota is missing or older than maxAge.
// If maxAge <= 0, all profiles are refreshed.
func (m *Manager) RefreshStaleQuotas(ctx context.Context, client *QuotaClient, maxAge time.Duration) (ActiveStatus, []AccountSummary, error) {
	if client == nil {
		client = NewQuotaClient(nil)
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return ActiveStatus{}, nil, err
	}

	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, prof := range profiles {
		if maxAge > 0 && !isQuotaStale(prof.Quota, maxAge) {
			continue
		}
		wg.Add(1)
		go func(p *Profile) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			snap, updated := client.FetchQuotaForState(ctx, &p.State)
			p.Quota = snap
			if updated {
				p.Fingerprint = stateFingerprint(p.State)
			}
			mu.Lock()
			_ = m.saveProfile(p)
			mu.Unlock()
		}(prof)
	}
	wg.Wait()

	active, summaries, err := m.ListAccounts()
	if err != nil {
		return active, summaries, err
	}
	if active.SignedIn && (active.Quota == nil || (maxAge > 0 && isQuotaStale(active.Quota, maxAge))) {
		st := m.CaptureLiveState()
		snap, _ := client.FetchQuotaForState(ctx, &st)
		active.Quota = snap
	}
	return active, summaries, nil
}

func isQuotaStale(q *QuotaSnapshot, maxAge time.Duration) bool {
	if q == nil || q.ObservedAt == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, q.ObservedAt)
	if err != nil {
		return true
	}
	return time.Since(t) > maxAge
}

func stateFingerprint(st LiveState) string {
	_, _, fp, _ := inspectLiveState(st)
	return fp
}
