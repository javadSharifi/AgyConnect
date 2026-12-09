package accounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	Paths          *config.Paths
	Locator        *StoreLocator
	Keyring        KeyringStore
	App            AppController
	quotaRefreshMu sync.Mutex
	fileMu         sync.RWMutex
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
	mgr := &Manager{
		Paths:   paths,
		Locator: locator,
		Keyring: kr,
		App:     app,
	}
	mgr.recoverPendingRollback()
	return mgr, nil
}

func (m *Manager) recoverPendingRollback() {
	rbPath := filepath.Join(m.Paths.AccountsDir(), rollbackFileName)
	if _, err := os.Stat(rbPath); err != nil {
		return
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return
	}
	defer unlock()
	if _, err := os.Stat(rbPath); err != nil {
		return
	}
	prev, err := m.readEncryptedState(rbPath)
	if err != nil {
		quarantine := fmt.Sprintf("%s.corrupt.%d", rbPath, time.Now().Unix())
		_ = os.Rename(rbPath, quarantine)
		return
	}
	if err := m.ApplyLiveState(prev, true); err == nil {
		_ = os.Remove(rbPath)
	}
}

func logicalDBKey(dbPath string) string {
	low := strings.ToLower(filepath.ToSlash(dbPath))
	if strings.Contains(low, "/globalstorage/") {
		return "globalStorage/" + filepath.Base(dbPath)
	}
	return filepath.Base(dbPath)
}

func logicalAppStorageKey(appPath string) string {
	return filepath.Base(appPath)
}

func lookupMapCaseOrLogical[V any](m map[string]V, absPath, logicalKey string) V {
	var zero V
	if m == nil {
		return zero
	}
	if v, ok := m[logicalKey]; ok {
		return v
	}
	if v, ok := m[absPath]; ok {
		return v
	}
	normAbs := strings.ToLower(filepath.Clean(absPath))
	for k, v := range m {
		if strings.ToLower(filepath.Clean(k)) == normAbs || strings.EqualFold(k, logicalKey) {
			return v
		}
	}
	return zero
}

// CaptureLiveStateWithErrors reads the current credentials across all 4 stores,
// returning an error if any existing store fails to read.
func (m *Manager) CaptureLiveStateWithErrors() (LiveState, error) {
	st := LiveState{
		Files:      make(map[string]string),
		DBs:        make(map[string]map[string]string),
		AppStorage: make(map[string]map[string]any),
	}
	var errs []error

	if m.Keyring != nil && m.Keyring.Available() {
		secret, err := m.Keyring.Read()
		if err != nil {
			errs = append(errs, fmt.Errorf("read keyring: %w", err))
		} else if secret != "" {
			st.Keyring = secret
		}
	}

	for name, path := range m.Locator.TokenFilePaths() {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("read token file %s: %w", name, err))
			continue
		}
		if len(data) > 0 {
			st.Files[name] = string(data)
		}
	}

	for _, dbPath := range m.Locator.DBPaths() {
		kvs, err := ReadDBAuth(dbPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("read db %s: %w", filepath.Base(dbPath), err))
			continue
		}
		if len(kvs) > 0 {
			st.DBs[logicalDBKey(dbPath)] = kvs
		}
	}

	for _, appPath := range m.Locator.AppStoragePaths() {
		kvs, err := ReadAppStorageKeys(appPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("read app storage %s: %w", filepath.Base(appPath), err))
			continue
		}
		if len(kvs) > 0 {
			st.AppStorage[logicalAppStorageKey(appPath)] = kvs
		}
	}
	return st, errors.Join(errs...)
}

// CaptureLiveState reads the current credentials across all 4 stores.
func (m *Manager) CaptureLiveState() LiveState {
	st, _ := m.CaptureLiveStateWithErrors()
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
		kvs := lookupMapCaseOrLogical(state.DBs, dbPath, logicalDBKey(dbPath))
		if err := WriteDBAuth(dbPath, kvs, clearMissing); err != nil {
			return fmt.Errorf("sync db %q: %w", dbPath, err)
		}
	}

	for _, appPath := range m.Locator.AppStoragePaths() {
		kvs := lookupMapCaseOrLogical(state.AppStorage, appPath, logicalAppStorageKey(appPath))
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
	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return fmt.Errorf("verify live state capture failed: %w", err)
	}
	identities, _, _, _ := inspectLiveState(st)

	var matchedFP, matchedEmail, hasAnyToken bool
	normExpected := NormalizeEmail(expectedEmail)
	for _, id := range identities {
		if id.HasToken {
			hasAnyToken = true
			if expectedFP != "" && id.Fingerprint != "" {
				if id.Fingerprint == expectedFP {
					matchedFP = true
				} else if normExpected == "" || (id.Email != "" && id.Email != normExpected) {
					return fmt.Errorf("store %s has conflicting token fingerprint %s (want %s)", id.Store, id.Fingerprint, expectedFP)
				}
			}
		}
		if normExpected != "" && id.Email != "" {
			if id.Email != normExpected {
				return fmt.Errorf("store %s has conflicting email %q (want %q)", id.Store, id.Email, expectedEmail)
			}
			matchedEmail = true
		}
	}
	if expectedFP != "" && !matchedFP && !(normExpected != "" && matchedEmail && hasAnyToken) {
		return fmt.Errorf("expected token fingerprint %s not found in live stores", expectedFP)
	}
	if normExpected != "" && !matchedEmail {
		return fmt.Errorf("expected email %q not found in live stores", expectedEmail)
	}
	return nil
}

// GetActiveStatus returns the currently signed-in account and matches it to saved profiles.
func (m *Manager) GetActiveStatus() (ActiveStatus, error) {
	st := m.CaptureLiveState()
	_, email, fp, source := inspectLiveState(st)
	if fp == "" {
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
	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return nil, fmt.Errorf("capture live state: %w", err)
	}
	return m.saveStateAsProfileLocked(st, name, false)
}

func (m *Manager) saveStateAsProfileLocked(st LiveState, name string, updateExisting bool) (*Profile, error) {
	_, email, fp, _ := inspectLiveState(st)
	if fp == "" {
		return nil, fmt.Errorf("no active signed-in session found")
	}

	if updateExisting && name == "" {
		profiles, _ := m.loadAllProfiles()
		for _, p := range profiles {
			if p.Fingerprint == fp || (email != "" && NormalizeEmail(p.Email) == NormalizeEmail(email)) {
				if email != "" {
					p.Email = email
				}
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

	if name != "" {
		name = NormalizeProfileNameInput(name)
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
	var preservedQuota *QuotaSnapshot
	var preservedSwitchedAt string
	profiles, _ := m.loadAllProfiles()
	for _, existing := range profiles {
		if strings.EqualFold(existing.Name, name) {
			if !updateExisting || (existing.Email != "" && email != "" && NormalizeEmail(existing.Email) != NormalizeEmail(email)) {
				return nil, fmt.Errorf("profile %q already exists (conflicts with %q)", name, existing.Name)
			}
			preservedQuota = existing.Quota
			preservedSwitchedAt = existing.LastSwitchedAt
		} else if existing.Fingerprint == fp || (email != "" && NormalizeEmail(existing.Email) == NormalizeEmail(email)) {
			if preservedQuota == nil {
				preservedQuota = existing.Quota
			}
			if preservedSwitchedAt == "" {
				preservedSwitchedAt = existing.LastSwitchedAt
			}
		}
	}

	prof := &Profile{
		SchemaVersion:  SchemaVersion,
		Name:           name,
		Email:          email,
		Fingerprint:    fp,
		SavedAt:        time.Now().UTC().Format(time.RFC3339),
		LastSwitchedAt: preservedSwitchedAt,
		Quota:          preservedQuota,
		State:          st,
	}
	if err := m.saveProfile(prof); err != nil {
		return nil, err
	}
	return prof, nil
}

func (m *Manager) syncStateToProfileLocked(st LiveState) (string, string, error) {
	_, email, fp, _ := inspectLiveState(st)
	if fp == "" {
		return "none", "", nil
	}

	profiles, _ := m.loadAllProfiles()
	for _, p := range profiles {
		if p.Fingerprint == fp || (email != "" && NormalizeEmail(p.Email) == NormalizeEmail(email)) {
			if email != "" {
				p.Email = email
			}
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

// AutoSaveActiveAccount captures and saves/updates the currently logged-in account if not already pending add.
func (m *Manager) AutoSaveActiveAccount(ctx context.Context) (string, string, error) {
	lockCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return "skipped", "", nil
	}
	defer unlock()

	if m.HasPendingAdd() {
		return "skipped", "", nil
	}

	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return "skipped", "", err
	}
	return m.syncStateToProfileLocked(st)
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

	wasRunning := false
	if restart && m.App != nil && m.App.IsRunning() {
		wasRunning = true
		if !m.App.Quit(10 * time.Second) {
			return &SwitchResult{RolledBack: false}, fmt.Errorf("failed to quit Antigravity before switching")
		}
	}

	previous, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		if wasRunning && m.App != nil {
			_ = m.App.Relaunch(attachProxy)
		}
		return &SwitchResult{RolledBack: false}, fmt.Errorf("capture live state: %w", err)
	}

	// Preserve refreshed tokens or an unsaved logged-in session before overwriting live stores.
	if _, _, syncErr := m.syncStateToProfileLocked(previous); syncErr == nil {
		// Re-load target in case target itself was just updated from live stores.
		if reloaded, err := m.loadProfile(name); err == nil {
			target = reloaded
		}
	}

	rbPath := filepath.Join(m.Paths.AccountsDir(), rollbackFileName)
	if err := m.writeEncryptedState(rbPath, previous); err != nil {
		if wasRunning && m.App != nil {
			_ = m.App.Relaunch(attachProxy)
		}
		return nil, fmt.Errorf("save rollback snapshot: %w", err)
	}

	rollback := func(cause error) (*SwitchResult, error) {
		rbErr := m.ApplyLiveState(previous, true)
		if rbErr == nil {
			if _, prevEmail, prevFP, _ := inspectLiveState(previous); prevFP != "" {
				rbErr = m.VerifyLiveState(prevEmail, prevFP)
			}
		}
		if rbErr == nil {
			_ = os.Remove(rbPath)
			if wasRunning && m.App != nil {
				_ = m.App.Relaunch(attachProxy)
			}
			return &SwitchResult{RolledBack: true}, fmt.Errorf("switch failed and rolled back: %w", cause)
		}
		// Do NOT relaunch Antigravity on failed rollback to prevent corrupting split-brain stores.
		return &SwitchResult{RolledBack: false}, fmt.Errorf("switch failed (%v) and rollback failed (%w); Antigravity kept stopped for recovery", cause, rbErr)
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
	if restart && wasRunning && m.App != nil {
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
	if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		return fmt.Errorf("invalid profile name %q", name)
	}
	p, err := m.profilePath(name)
	if err != nil {
		return err
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return err
	}
	defer unlock()
	m.fileMu.Lock()
	var removeErr error
	for attempt := 0; attempt < 5; attempt++ {
		removeErr = os.Remove(p)
		if removeErr == nil || os.IsNotExist(removeErr) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.fileMu.Unlock()
	if removeErr != nil {
		return fmt.Errorf("delete profile %q: %w", name, removeErr)
	}
	return nil
}

func (m *Manager) mergeAndSaveQuotaLocked(ctx context.Context, name, oldFP string, snap *QuotaSnapshot, updatedState *LiveState) error {
	reqCtxErr := error(nil)
	if ctx != nil {
		reqCtxErr = ctx.Err()
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return err
	}
	defer unlock()
	latest, err := m.loadProfile(name)
	if err != nil {
		return err // Profile was deleted concurrently; do not resurrect it.
	}
	transientErr := reqCtxErr != nil || (snap != nil && snap.Error != "" && !snap.ReauthReq)
	hasValidCached := latest.Quota != nil && len(latest.Quota.Groups) > 0
	if !transientErr || !hasValidCached {
		latest.Quota = snap
	}
	if updatedState != nil && (oldFP == "" || latest.Fingerprint == oldFP) {
		latest.State = *updatedState
		latest.Fingerprint = stateFingerprint(latest.State)
	}
	return m.saveProfile(latest)
}

// RefreshAccountQuota fetches live remaining quota for a saved profile (or the active session if name is empty).
func (m *Manager) RefreshAccountQuota(ctx context.Context, client *QuotaClient, name string) (*QuotaSnapshot, error) {
	m.quotaRefreshMu.Lock()
	defer m.quotaRefreshMu.Unlock()

	if client == nil {
		client = NewQuotaClient(nil)
	}
	if name == "" {
		st := m.CaptureLiveState()
		oldFP := stateFingerprint(st)
		snap, updated := client.FetchQuotaForState(ctx, &st)
		var updatedState *LiveState
		if updated {
			updatedState = &st
			_ = m.ApplyLiveState(st, false)
		}
		if active, err := m.GetActiveStatus(); err == nil && active.ProfileName != "" {
			_ = m.mergeAndSaveQuotaLocked(ctx, active.ProfileName, oldFP, snap, updatedState)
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
	oldFP := prof.Fingerprint
	stCopy := prof.State
	isActive := false
	var liveCaptured *LiveState
	if active, aErr := m.GetActiveStatus(); aErr == nil && active.SignedIn &&
		(active.ProfileName == name || (active.Email != "" && NormalizeEmail(active.Email) == NormalizeEmail(prof.Email))) {
		isActive = true
		live := m.CaptureLiveState()
		if _, _, fp, _ := inspectLiveState(live); fp != "" {
			stCopy = live
			liveCaptured = &live
		}
	}
	snap, updated := client.FetchQuotaForState(ctx, &stCopy)
	var updatedState *LiveState
	if updated {
		updatedState = &stCopy
		if isActive {
			_ = m.ApplyLiveState(stCopy, false)
		}
	} else if liveCaptured != nil && snap != nil && snap.Error == "" {
		updatedState = liveCaptured
	}
	if err := m.mergeAndSaveQuotaLocked(ctx, name, oldFP, snap, updatedState); err != nil {
		if os.IsNotExist(err) {
			return snap, nil
		}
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
	m.quotaRefreshMu.Lock()
	defer m.quotaRefreshMu.Unlock()

	if client == nil {
		client = NewQuotaClient(nil)
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return ActiveStatus{}, nil, err
	}

	activePre, _ := m.GetActiveStatus()
	var livePre *LiveState
	if activePre.SignedIn {
		live := m.CaptureLiveState()
		if _, _, fp, _ := inspectLiveState(live); fp != "" {
			livePre = &live
		}
	}

	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup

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
			oldFP := p.Fingerprint
			stCopy := p.State
			usedLive := false
			if livePre != nil && activePre.SignedIn &&
				(activePre.ProfileName == p.Name || (activePre.Email != "" && NormalizeEmail(activePre.Email) == NormalizeEmail(p.Email))) {
				stCopy = *livePre
				usedLive = true
			}
			snap, updated := client.FetchQuotaForState(ctx, &stCopy)
			var updatedState *LiveState
			if updated {
				updatedState = &stCopy
				if usedLive {
					_ = m.ApplyLiveState(stCopy, false)
				}
			} else if usedLive && snap != nil && snap.Error == "" {
				updatedState = &stCopy
			}
			_ = m.mergeAndSaveQuotaLocked(ctx, p.Name, oldFP, snap, updatedState)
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
