package accounts

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	rollbackFileName           = ".rollback.json"
	pendingAddRollbackFileName = ".pending_add_rollback.json"
)

// Manager orchestrates account snapshots, switching, rollback, and store sync.
type Manager struct {
	Paths                 *config.Paths
	Locator               *StoreLocator
	Keyring               KeyringStore
	App                   AppController
	PostLaunchVerifyDelay time.Duration
	revision              atomic.Uint64
	quotaRefreshMu        sync.Mutex
	fileMu                sync.RWMutex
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
		Paths:                 paths,
		Locator:               locator,
		Keyring:               kr,
		App:                   app,
		PostLaunchVerifyDelay: 150 * time.Millisecond,
	}
	// Status readers have no way to confirm that the app has closed.
	if app != nil {
		mgr.recoverPendingRollback()
	}
	return mgr, nil
}

func (m *Manager) isAppRunning() bool {
	return m != nil && m.App != nil && m.App.IsRunning()
}

func (m *Manager) mainAppRunning() bool {
	if app, ok := m.App.(interface{ MainRunning() bool }); ok {
		return app.MainRunning()
	}
	return m.isAppRunning()
}

func stateWithoutCachedModelStatus(in LiveState) LiveState {
	out := in
	if len(in.DBs) == 0 {
		return out
	}
	out.DBs = make(map[string]map[string]string, len(in.DBs))
	for dbKey, kvs := range in.DBs {
		next := make(map[string]string, len(kvs))
		for k, v := range kvs {
			if k == "antigravityUnifiedStateSync.userStatus" || k == "antigravityUnifiedStateSync.modelCredits" {
				continue
			}
			next[k] = v
		}
		out.DBs[dbKey] = next
	}
	return out
}

func logicalDBKey(dbPath string) string {
	slash := filepath.ToSlash(dbPath)
	low := strings.ToLower(slash)
	if idx := strings.Index(low, "/user/globalstorage/"); idx >= 0 {
		appDir := filepath.Base(slash[:idx])
		if appDir != "" && appDir != "." && appDir != "/" {
			return appDir + "/globalStorage/" + filepath.Base(dbPath)
		}
	}
	if strings.Contains(low, "/globalstorage/") {
		return "globalStorage/" + filepath.Base(dbPath)
	}
	return filepath.Base(dbPath)
}

func logicalAppStorageKey(appPath string) string {
	parent := filepath.Base(filepath.Dir(appPath))
	if parent != "" && parent != "." && parent != "/" {
		return parent + "/" + filepath.Base(appPath)
	}
	return filepath.Base(appPath)
}

func legacyLogicalKey(logicalKey string) string {
	low := strings.ToLower(logicalKey)
	if idx := strings.Index(low, "/globalstorage/"); idx >= 0 {
		return "globalStorage/" + filepath.Base(logicalKey)
	}
	return filepath.Base(logicalKey)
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
	legacyKey := legacyLogicalKey(logicalKey)
	if legacyKey != "" && legacyKey != logicalKey {
		if v, ok := m[legacyKey]; ok {
			return v
		}
		for k, v := range m {
			if strings.EqualFold(k, legacyKey) {
				return v
			}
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
		unified, err := m.readUnifiedKeyring()
		if err != nil {
			errs = append(errs, fmt.Errorf("read unified keyring: %w", err))
		} else if unified != "" {
			st.UnifiedKeyring = unified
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
	if scopes, err := m.captureUserScopes(); err != nil {
		errs = append(errs, err)
	} else if len(scopes) > 0 {
		st.UserScopes = scopes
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
		if state.UnifiedKeyring != "" {
			if err := m.writeUnifiedKeyring(state.UnifiedKeyring); err != nil {
				return fmt.Errorf("write unified keyring: %w", err)
			}
		} else if clearMissing {
			if err := m.deleteUnifiedKeyring(); err != nil {
				return fmt.Errorf("delete unified keyring: %w", err)
			}
		}
	}
	if err := m.syncUnifiedSessionMarker(state, clearMissing); err != nil {
		return err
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
	return m.applyUserScopes(state.UserScopes, clearMissing)
}

// ClearActiveSession removes credentials from all 4 stores.
func (m *Manager) ClearActiveSession() error {
	return m.ApplyLiveState(LiveState{}, true)
}

// VerifyLiveState checks that the live stores match expectedEmail and expectedFP without conflicts.
func (m *Manager) VerifyLiveState(expectedEmail, expectedFP string) error {
	return m.verifyLiveStateAgainst(nil, expectedEmail, expectedFP)
}

func (m *Manager) verifyLiveStateAgainst(expectedState *LiveState, expectedEmail, expectedFP string) error {
	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return fmt.Errorf("verify live state capture failed: %w", err)
	}
	identities, _, _, _ := inspectLiveState(st)

	var allowedFPs, desktopFPs map[string]bool
	if expectedState != nil {
		// The CLI can survive a desktop sign-out or a failed startup.
		if losesDesktopLogin(m.installableState(*expectedState), st) {
			return errIncompleteDesktopLogin
		}
		if switchLoginExpired(st, time.Now()) {
			return errors.New("desktop sign-in expired during account switch")
		}
		expIDs, _, _, _ := inspectLiveState(*expectedState)
		allowedFPs = make(map[string]bool, len(expIDs))
		desktopFPs = make(map[string]bool)
		for _, eid := range expIDs {
			if eid.HasToken && eid.Fingerprint != "" {
				allowedFPs[eid.Fingerprint] = true
				if isDesktopStore(eid.Store) {
					desktopFPs[eid.Fingerprint] = true
				}
			}
		}
	}

	var matchedFP, matchedEmail, hasAnyToken, matchedSavedToken bool
	normExpected := NormalizeEmail(expectedEmail)
	if err := checkSessionEmails(identities, normExpected); err != nil {
		return err
	}
	unifiedActive := hasAuthoritativeUnifiedSession(identities)
	for _, id := range identities {
		if unifiedActive && id.Store == "keyring" {
			continue
		}
		if id.HasToken {
			if expectedState != nil && id.Email == "" {
				if isDesktopStore(id.Store) && !desktopFPs[id.Fingerprint] {
					return fmt.Errorf("cannot verify the account for the new desktop credential in %s", id.Store)
				}
				if !isDesktopStore(id.Store) && !allowedFPs[id.Fingerprint] {
					return fmt.Errorf("cannot verify the account for the new credential in %s", id.Store)
				}
			}
			hasAnyToken = true
			matchedSavedToken = matchedSavedToken || allowedFPs[id.Fingerprint]
			if expectedFP != "" && id.Fingerprint != "" {
				if id.Fingerprint == expectedFP {
					matchedFP = true
				} else if allowedFPs[id.Fingerprint] {
					// Secondary token from the same target profile (e.g. CLI vs Desktop).
				} else if normExpected == "" || (id.Email != "" && id.Email != normExpected) {
					return fmt.Errorf("store %s has conflicting token fingerprint %s (want %s)", id.Store, id.Fingerprint, expectedFP)
				}
			}
		}
		if normExpected != "" && id.Email == normExpected {
			matchedEmail = true
		}
	}
	if expectedState != nil && expectedFP == "" && !matchedSavedToken {
		return fmt.Errorf("no saved sign-in credentials found in live stores")
	}
	if expectedFP != "" && !matchedFP && !(normExpected != "" && matchedEmail && hasAnyToken) {
		return fmt.Errorf("expected token fingerprint %s not found in live stores", expectedFP)
	}
	if normExpected != "" && !matchedEmail && !(expectedFP != "" && matchedFP) {
		return fmt.Errorf("expected email %q not found in live stores", expectedEmail)
	}
	return nil
}

// GetActiveStatus returns the currently signed-in account and matches it to saved profiles.
func (m *Manager) GetActiveStatus() (ActiveStatus, error) {
	active, _, err := m.accountSnapshot()
	return active, err
}

// Read the revision first so an old list never receives a newer revision.
func (m *Manager) accountSnapshot() (ActiveStatus, []*Profile, error) {
	rev := m.ReadStateRevision()
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return ActiveStatus{}, nil, err
	}
	live := m.CaptureLiveState()
	_, email, fp, source, conflict := resolveSessionIdentity(live, profiles)
	if fp == "" || conflict != nil || switchLoginExpired(live, time.Now()) {
		return ActiveStatus{StateRevision: rev}, profiles, nil
	}
	status, matched := matchActiveProfilePreferred(email, fp, source, profiles, m.readPreferredActiveProfile())
	if matched != nil && losesDesktopLogin(m.installableState(matched.State), live) {
		return ActiveStatus{StateRevision: rev}, profiles, nil
	}
	status.StateRevision = rev
	return status, profiles, nil
}

func matchActiveProfilePreferred(email, fp, source string, profiles []*Profile, preferredName string) (ActiveStatus, *Profile) {
	if fp == "" {
		return ActiveStatus{}, nil
	}

	status := ActiveStatus{
		SignedIn:    true,
		Email:       email,
		Fingerprint: fp,
		Source:      source,
	}

	// The preferred name breaks ties only within the best match class.
	// An exact token always outranks a preferred profile sharing just an email.
	var matched *Profile
	best := 0
	for _, p := range profiles {
		owner := NormalizeEmail(p.Email)
		if email != "" && owner != "" && owner != NormalizeEmail(email) {
			continue
		}
		score := 0
		if email != "" && owner == NormalizeEmail(email) {
			score = 1
		}
		if p.Fingerprint == fp {
			score = 2
		}
		if score > 0 && (score > best || score == best && p.Name == preferredName) {
			best, matched = score, p
		}
	}
	if matched != nil {
		status.ProfileName = matched.Name
		status.Quota = matched.Quota
		if status.Email == "" {
			status.Email = matched.Email
		}
		return status, matched
	}
	return status, nil
}

// ListAccounts returns the active status and all saved account summaries.
func (m *Manager) ListAccounts() (ActiveStatus, []AccountSummary, error) {
	active, profiles, err := m.accountSnapshot()
	if err != nil {
		return ActiveStatus{}, nil, err
	}

	summaries := make([]AccountSummary, 0, len(profiles))
	for _, p := range profiles {
		summaries = append(summaries, AccountSummary{
			Name:           p.Name,
			Email:          p.Email,
			Fingerprint:    p.Fingerprint,
			SavedAt:        p.SavedAt,
			LastSwitchedAt: p.LastSwitchedAt,
			StateRevision:  p.StateRevision,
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
	st = sanitizeUnifiedSnapshot(st)
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return nil, err
	}
	_, email, fp, _, conflictErr := resolveSessionIdentity(st, profiles)
	if fp == "" {
		return nil, fmt.Errorf("no active signed-in session found")
	}
	if conflictErr != nil {
		return nil, fmt.Errorf("cannot save mixed-account credentials: %w", conflictErr)
	}

	knownOwners := knownTokenOwnerMap(profiles)
	if updateExisting && name == "" {
		_, matched := matchActiveProfilePreferred(email, fp, "", profiles, m.readPreferredActiveProfile())
		if matched != nil {
			if losesDesktopLogin(matched.State, st) {
				return nil, errIncompleteDesktopLogin
			}
			var stale bool
			st, stale = reconcileCredentialsMode(matched, st, knownOwners, false)
			if stale {
				return nil, errors.New("the sign-in is older than the saved session; sign in again or cancel to restore the previous session")
			}
			if email != "" {
				matched.Email = email
			}
			matched.Fingerprint = stateFingerprint(st)
			matched.SavedAt = time.Now().UTC().Format(time.RFC3339)
			matched.State = st
			matched.StateRevision = m.bumpStateRevisionLocked()
			if err := m.saveProfile(matched); err != nil {
				return nil, err
			}
			_ = m.writePreferredActiveProfile(matched.Name)
			return matched, nil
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
	var preservedSuperseded []string
	for _, existing := range profiles {
		if strings.EqualFold(existing.Name, name) {
			if !updateExisting || (existing.Fingerprint != fp && (email == "" || existing.Email == "")) || (existing.Email != "" && email != "" && NormalizeEmail(existing.Email) != NormalizeEmail(email)) {
				return nil, fmt.Errorf("profile %q already exists (conflicts with %q)", name, existing.Name)
			}
			if losesDesktopLogin(existing.State, st) {
				return nil, errIncompleteDesktopLogin
			}
			var stale bool
			st, stale = reconcileCredentialsMode(existing, st, knownOwners, false)
			if stale {
				return nil, errors.New("the sign-in is older than the saved session; sign in again or cancel to restore the previous session")
			}
			fp = stateFingerprint(st)
			preservedQuota = existing.Quota
			preservedSwitchedAt = existing.LastSwitchedAt
			preservedSuperseded = existing.SupersededRefreshFPs
		} else if existing.Fingerprint == fp || (email != "" && NormalizeEmail(existing.Email) == NormalizeEmail(email)) {
			if preservedQuota == nil {
				preservedQuota = existing.Quota
			}
			if preservedSwitchedAt == "" {
				preservedSwitchedAt = existing.LastSwitchedAt
			}
		}
	}

	rev := m.bumpStateRevisionLocked()
	prof := &Profile{
		SchemaVersion:        SchemaVersion,
		Name:                 name,
		Email:                email,
		Fingerprint:          fp,
		SavedAt:              time.Now().UTC().Format(time.RFC3339),
		LastSwitchedAt:       preservedSwitchedAt,
		StateRevision:        rev,
		SupersededRefreshFPs: preservedSuperseded,
		Quota:                preservedQuota,
		State:                st,
	}
	if err := m.saveProfile(prof); err != nil {
		return nil, err
	}
	_ = m.writePreferredActiveProfile(prof.Name)
	return prof, nil
}

func (m *Manager) syncStateToProfileLocked(st LiveState) (string, string, error) {
	st = sanitizeUnifiedSnapshot(st)
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return "", "", err
	}
	_, email, fp, _, conflictErr := resolveSessionIdentity(st, profiles)
	if fp == "" {
		return "none", "", nil
	}
	if conflictErr != nil {
		return "", "", conflictErr
	}

	_, matched := matchActiveProfilePreferred(email, fp, "", profiles, m.readPreferredActiveProfile())
	if matched != nil {
		if losesDesktopLogin(matched.State, st) {
			return "skipped", matched.Name, nil
		}
		var stale bool
		st, stale = reconcileCredentialsMode(matched, st, knownTokenOwnerMap(profiles), false)
		if stale {
			config.DefaultLogger().Log("INFO", "accounts", "skipped auto-save for %s: live snapshot is older than rotated credentials", matched.Name)
			return "skipped_stale", matched.Name, nil
		}
		if email != "" {
			matched.Email = email
		}
		matched.Fingerprint = stateFingerprint(st)
		matched.State = st
		matched.StateRevision = m.bumpStateRevisionLocked()
		if err := m.saveProfile(matched); err != nil {
			return "", "", err
		}
		return "updated", matched.Name, nil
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

	if m.HasPendingAdd() || m.hasPendingSwitchRollback() {
		return "skipped", "", nil
	}

	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return "skipped", "", err
	}
	return m.syncStateToProfileLocked(st)
}

func (m *Manager) savedPrimaryExists(st LiveState) bool {
	ids := inspectStateTokens(st)
	primary := primaryToken(ids)
	profiles, err := m.loadAllProfiles()
	if err != nil || primary.Fingerprint == "" {
		return false
	}
	unifiedActive := hasAuthoritativeUnifiedSession(ids)
	owners := knownTokenOwnerMap(profiles)

	restorableDesktop := make(map[string]bool)
	restorablePrimaryNonDesktop := make(map[string]bool)
	for _, p := range profiles {
		candidate, err := m.validatedSwitchTarget(p, owners)
		if err != nil {
			continue
		}
		candIDs := inspectStateTokens(candidate)
		candUnified := hasAuthoritativeUnifiedSession(candIDs)
		candPrimary := primaryToken(candIDs)
		if !isDesktopStore(candPrimary.Store) && candPrimary.Fingerprint != "" {
			restorablePrimaryNonDesktop[candPrimary.Fingerprint] = true
		}
		for _, sid := range candIDs {
			if candUnified && sid.Store == "keyring" {
				continue
			}
			if sid.HasToken && sid.Fingerprint != "" && isDesktopStore(sid.Store) {
				restorableDesktop[sid.Fingerprint] = true
			}
		}
	}

	if isDesktopStore(primary.Store) {
		foundDesktop := false
		for _, id := range ids {
			if unifiedActive && id.Store == "keyring" {
				continue
			}
			if !id.HasToken || !isDesktopStore(id.Store) {
				continue
			}
			foundDesktop = true
			if id.Fingerprint == "" || !restorableDesktop[id.Fingerprint] {
				return false
			}
		}
		return foundDesktop
	}
	return restorablePrimaryNonDesktop[primary.Fingerprint]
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
	released := false
	releaseLock := func() {
		if !released {
			released = true
			unlock()
		}
	}
	defer releaseLock()
	return m.switchAccountLockedWithContext(ctx, releaseLock, name, restart, attachProxy)
}

// prepareSwitchTarget runs before quitting and again after the outgoing
// session is saved. Never fall back to the original unfiltered snapshot.
func (m *Manager) prepareSwitchTarget(target *Profile) (LiveState, error) {
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return LiveState{}, err
	}
	return m.validatedSwitchTarget(target, knownTokenOwnerMap(profiles))
}

func (m *Manager) validatedSwitchTarget(target *Profile, owners map[string]string) (LiveState, error) {
	clean, changed := filterAccountState(target.State, target.Email, target.Fingerprint, owners, true)
	if losesDesktopLogin(target.State, clean) {
		return LiveState{}, errIncompleteDesktopLogin
	}
	candidate := m.installableState(stateWithoutCachedModelStatus(clean))
	if stateFingerprint(candidate) == "" {
		return LiveState{}, fmt.Errorf("profile %q has no saved sign-in credentials", target.Name)
	}
	if switchLoginExpired(candidate, time.Now()) {
		return LiveState{}, fmt.Errorf("profile %q has expired sign-in credentials; sign in again before switching", target.Name)
	}
	if changed {
		target.State = clean
		target.Fingerprint = stateFingerprint(clean)
	}
	return candidate, nil
}

func (m *Manager) switchAccountLocked(name string, restart bool, attachProxy bool) (*SwitchResult, error) {
	return m.switchAccountLockedWithContext(context.Background(), nil, name, restart, attachProxy)
}

func (m *Manager) switchAccountLockedWithContext(ctx context.Context, releaseLock func(), name string, restart bool, attachProxy bool) (*SwitchResult, error) {
	if m.HasPendingAdd() {
		return nil, fmt.Errorf("finish or cancel adding the new account before switching")
	}

	target, err := m.loadProfile(name)
	if err != nil {
		return nil, fmt.Errorf("load profile %q: %w", name, err)
	}
	candidate, err := m.prepareSwitchTarget(target)
	if err != nil {
		return nil, err
	}
	if !HasUsableToken(candidate.Keyring) && !HasUsableToken(candidate.UnifiedKeyring) && !m.hasPendingSwitchRollback() {
		live, err := m.CaptureLiveStateWithErrors()
		if err != nil {
			return nil, fmt.Errorf("check desktop session before switch: %w", err)
		}
		if losesDesktopLogin(live, candidate) {
			return nil, errIncompleteDesktopLogin
		}
	}

	wasRunning := m.isAppRunning()
	if wasRunning {
		if !restart {
			return nil, errors.New("close Antigravity before switching accounts without a restart")
		}
		if !m.App.Quit(10 * time.Second) {
			return &SwitchResult{RolledBack: false}, fmt.Errorf("failed to quit Antigravity before switching")
		}
	}
	if err := m.restorePendingSwitchLocked(); err != nil {
		return &SwitchResult{RolledBack: false}, fmt.Errorf("recover previous account switch: %w", err)
	}

	previous, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		if wasRunning && m.App != nil {
			_ = m.App.Relaunch(attachProxy)
		}
		return &SwitchResult{RolledBack: false}, fmt.Errorf("capture live state: %w", err)
	}

	// Preserve refreshed tokens or an unsaved logged-in session before overwriting live stores.
	var syncWarn string
	// Re-load target in case target itself was just updated from live stores.
	if _, _, syncErr := m.syncStateToProfileLocked(previous); syncErr == nil {
		target, err = m.loadProfile(name)
		if err == nil {
			_, err = m.prepareSwitchTarget(target)
		}
		if err != nil {
			if wasRunning {
				err = errors.Join(err, m.App.Relaunch(attachProxy))
			}
			return nil, err
		}
	} else {
		// Never discard an unsaved desktop login. A known primary can still
		// be restored when only its secondary stores conflict.
		var conflict *sessionConflictError
		if !errors.As(syncErr, &conflict) || !m.savedPrimaryExists(previous) {
			if wasRunning {
				syncErr = errors.Join(syncErr, m.App.Relaunch(attachProxy))
			}
			return nil, fmt.Errorf("switch stopped to preserve the current session: %w", syncErr)
		}
		syncWarn = fmt.Sprintf("previous credentials conflict with another store; kept the saved profile unchanged: %v", syncErr)
	}

	// The app can flush a newer session on quit, and recovery may have
	// restored a different session since the initial preflight.
	if losesDesktopLogin(previous, m.installableState(target.State)) {
		if wasRunning {
			_ = m.App.Relaunch(attachProxy)
		}
		return nil, errIncompleteDesktopLogin
	}
	rbPath := m.switchRollbackPath()
	if err := m.writeEncryptedState(rbPath, previous); err != nil {
		if wasRunning && m.App != nil {
			_ = m.App.Relaunch(attachProxy)
		}
		return nil, fmt.Errorf("save rollback snapshot: %w", err)
	}

	log := config.DefaultLogger()
	log.Log("INFO", "accounts", "account switch started app_was_running=%t", wasRunning)
	prevLastSwitchedAt := target.LastSwitchedAt
	prevRev := target.StateRevision
	savedTarget := false
	rollback := func(cause error) (*SwitchResult, error) {
		if savedTarget {
			target.LastSwitchedAt = prevLastSwitchedAt
			target.StateRevision = prevRev
			if restoreErr := m.saveProfile(target); restoreErr != nil {
				log.Log("WARN", "accounts", "failed to restore profile metadata on rollback for %s: %v", target.Name, restoreErr)
			}
		}
		rbErr := m.ApplyLiveState(previous, true)
		if rbErr == nil {
			rbErr = os.Remove(rbPath)
		}
		if rbErr == nil {
			if wasRunning && m.App != nil {
				_ = m.App.Relaunch(attachProxy)
			}
			log.Log("WARN", "accounts", "account switch failed and previous credentials were restored")
			return &SwitchResult{Status: SwitchStatusRolledBack, RolledBack: true}, fmt.Errorf("switch failed and rolled back: %w", cause)
		}
		log.Log("ERROR", "accounts", "account switch failed with incomplete credential rollback")
		return &SwitchResult{RolledBack: false}, fmt.Errorf("switch failed (%v) and rollback failed (%w); Antigravity kept stopped for recovery", cause, rbErr)
	}

	// Clear stale cached model entitlements (userStatus/modelCredits) so Antigravity fetches fresh
	// model definitions for the target account instead of referencing retired placeholder model keys.
	appliedTarget := stateWithoutCachedModelStatus(target.State)
	if err := m.ApplyLiveState(appliedTarget, true); err != nil {
		return rollback(err)
	}
	if err := m.verifyLiveStateAgainst(&appliedTarget, target.Email, target.Fingerprint); err != nil {
		return rollback(err)
	}

	rev := m.bumpStateRevisionLocked()
	target.LastSwitchedAt = time.Now().UTC().Format(time.RFC3339)
	target.StateRevision = rev
	if err := m.saveProfile(target); err != nil {
		return rollback(err)
	}
	savedTarget = true
	if err := os.Remove(rbPath); err != nil {
		return rollback(fmt.Errorf("complete account switch: %w", err))
	}

	if err := m.writePreferredActiveProfile(target.Name); err != nil {
		log.Log("WARN", "accounts", "failed to persist active profile preference: %v", err)
	}
	restarted := false
	launchRequested := false
	appStarted := false
	postLaunchVerified := false
	status := SwitchStatusCredentialsInstalled
	warn := syncWarn
	appendWarn := func(msg string) {
		if msg == "" {
			return
		}
		if warn != "" {
			warn += "; " + msg
		} else {
			warn = msg
		}
	}

	if restart && m.App != nil {
		launchRequested = true
		if err := m.App.Relaunch(attachProxy); err != nil {
			status = SwitchStatusLaunchFailed
			appendWarn(fmt.Sprintf("failed to launch Antigravity: %v", err))
		} else {
			restarted = true
			if releaseLock != nil {
				releaseLock()
			}
			if m.PostLaunchVerifyDelay > 0 {
				timer := time.NewTimer(m.PostLaunchVerifyDelay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
				}
			}
			if !m.mainAppRunning() {
				status = SwitchStatusAppExited
				restarted = false
				appendWarn("Antigravity exited shortly after launch")
			} else {
				appStarted = true
				if vErr := m.verifyLiveStateAgainst(&appliedTarget, target.Email, target.Fingerprint); vErr != nil {
					status = SwitchStatusPostLaunchMismatch
					appendWarn(fmt.Sprintf("post-launch account verification failed: %v", vErr))
				} else {
					postLaunchVerified = true
					status = SwitchStatusVerified
				}
			}
		}
	}

	log.Log("INFO", "accounts", "account switch complete status=%s app_was_running=%t app_relaunched=%t app_started=%t post_verified=%t", status, wasRunning, restarted, appStarted, postLaunchVerified)
	return &SwitchResult{
		SwitchedTo:          target.Name,
		Email:               target.Email,
		Status:              status,
		CredentialsVerified: true,
		LaunchRequested:     launchRequested,
		AppStarted:          appStarted,
		PostLaunchVerified:  postLaunchVerified,
		Restarted:           restarted,
		RolledBack:          false,
		StateRevision:       rev,
		Warning:             warn,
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
	if m.readPreferredActiveProfile() == name {
		_ = m.clearPreferredActiveProfile()
	}
	m.bumpStateRevisionLocked()
	return nil
}

// applyRefreshedTokensOnly writes back only token-bearing stores (keyring, token files,
// and OAuth DB keys) without touching app_storage.json or cached model/tier status keys.
func (m *Manager) applyRefreshedTokensOnly(state LiveState) error {
	tokensOnly := LiveState{
		Keyring:        state.Keyring,
		UnifiedKeyring: state.UnifiedKeyring,
		Files:          state.Files,
	}
	if len(state.DBs) > 0 {
		tokensOnly.DBs = make(map[string]map[string]string, len(state.DBs))
		for dbKey, kvs := range state.DBs {
			next := make(map[string]string)
			for _, field := range []string{"antigravityUnifiedStateSync.oauthToken", "google.google-antigravity"} {
				if v, ok := kvs[field]; ok && v != "" {
					next[field] = v
				}
			}
			if len(next) > 0 {
				tokensOnly.DBs[dbKey] = next
			}
		}
	}
	if m.Keyring != nil && m.Keyring.Available() {
		if tokensOnly.Keyring != "" {
			if err := m.Keyring.Write(tokensOnly.Keyring); err != nil {
				return fmt.Errorf("write keyring: %w", err)
			}
		}
		if tokensOnly.UnifiedKeyring != "" {
			if err := m.writeUnifiedKeyring(tokensOnly.UnifiedKeyring); err != nil {
				return fmt.Errorf("write unified keyring: %w", err)
			}
		}
	}
	for name, path := range m.Locator.TokenFilePaths() {
		if content, ok := tokensOnly.Files[name]; ok && content != "" {
			if err := config.AtomicWriteFile(path, []byte(content), 0o600); err != nil {
				return fmt.Errorf("write token file %s: %w", name, err)
			}
		}
	}
	for _, dbPath := range m.Locator.DBPaths() {
		kvs := lookupMapCaseOrLogical(tokensOnly.DBs, dbPath, logicalDBKey(dbPath))
		if len(kvs) == 0 {
			continue
		}
		if err := WriteDBAuth(dbPath, kvs, false); err != nil {
			return fmt.Errorf("sync db %q: %w", dbPath, err)
		}
	}
	return nil
}

func (m *Manager) applyRefreshedLiveIfUnchanged(expected, updated LiveState) {
	lockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := AcquireSwitchLock(lockCtx, m.Paths.AccountsDir())
	if err != nil {
		return
	}
	defer unlock()
	m.applyRefreshedLiveLocked(expected, updated)
}

func (m *Manager) applyRefreshedLiveLocked(expected, updated LiveState) {
	if !m.canRefreshQuotaOAuth() {
		return
	}
	live, err := m.CaptureLiveStateWithErrors()
	if err != nil || live.Keyring != expected.Keyring || live.UnifiedKeyring != expected.UnifiedKeyring ||
		!maps.Equal(live.Files, expected.Files) ||
		!maps.EqualFunc(live.DBs, expected.DBs, maps.Equal[map[string]string]) || m.isAppRunning() {
		return
	}
	log := config.DefaultLogger()
	if err := m.applyRefreshedTokensOnly(updated); err != nil {
		log.Log("WARN", "accounts", "local credential update incomplete after quota refresh")
		return
	}
	log.Log("INFO", "accounts", "quota refresh stored credentials while Antigravity was closed")
}

func sameQuotaAccount(before, latest *Profile) bool {
	if before.Email != "" && latest.Email != "" {
		return NormalizeEmail(before.Email) == NormalizeEmail(latest.Email)
	}
	return (before.Fingerprint != "" && before.Fingerprint == latest.Fingerprint) ||
		reflect.DeepEqual(before.State, latest.State)
}

func quotaAttempt(q *QuotaSnapshot) time.Time {
	if q == nil {
		return time.Time{}
	}
	stamp := q.AttemptedAt
	if stamp == "" {
		stamp = q.ObservedAt
	}
	parsed, _ := time.Parse(time.RFC3339Nano, stamp)
	return parsed
}

func (m *Manager) mergeAndSaveQuotaLocked(ctx context.Context, before *Profile, snap *QuotaSnapshot, updatedState, expectedLive *LiveState) error {
	return m.mergeAndSaveQuotaStateLocked(ctx, before, snap, updatedState, expectedLive, updatedState != nil && expectedLive != nil)
}

func (m *Manager) mergeAndSaveQuotaStateLocked(ctx context.Context, before *Profile, snap *QuotaSnapshot, updatedState, expectedLive *LiveState, didRotate bool) error {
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
	latest, err := m.loadProfile(before.Name)
	if err != nil {
		return err // Profile was deleted concurrently; do not resurrect it.
	}
	if !sameQuotaAccount(before, latest) {
		return nil
	}
	// Managers in different processes can complete out of order. Compare
	// attempts under the OS lock, including transient errors on a cached result.
	// The pre-request snapshot also permits a fresh probe after clock correction.
	staleQuota := latest.Quota != nil && !reflect.DeepEqual(before.Quota, latest.Quota) &&
		!quotaAttempt(snap).After(quotaAttempt(latest.Quota))
	if staleQuota {
		if snap != nil {
			*snap = *latest.Quota
		}
		if !didRotate {
			return nil
		}
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return err
	}
	knownOwners := knownTokenOwnerMap(profiles)
	if updatedState != nil {
		sanitized, _ := sanitizeStateForAccount(*updatedState, latest.Email, latest.Fingerprint, knownOwners)
		merged, stale := reconcileCredentialsMode(latest, sanitized, knownOwners, didRotate)
		if stale || !reflect.DeepEqual(before.State, latest.State) || losesDesktopLogin(latest.State, merged) {
			updatedState = nil
		} else {
			updatedState = &merged
		}
	}
	if updatedState != nil && expectedLive != nil {
		m.applyRefreshedLiveLocked(*expectedLive, *updatedState)
	}

	if !staleQuota {
		transientErr := reqCtxErr != nil || (snap != nil && snap.Error != "" && !snap.ReauthReq)
		hasValidCached := latest.Quota != nil && len(latest.Quota.Groups) > 0
		if !transientErr || !hasValidCached {
			latest.Quota = snap
		} else if snap != nil && snap.Error != "" {
			cached := *latest.Quota
			cached.RefreshError = snap.Error
			cached.AttemptedAt = snap.AttemptedAt
			if cached.AttemptedAt == "" {
				cached.AttemptedAt = snap.ObservedAt
			}
			cached.Cached = true
			cached.RefreshDeferred = snap.RefreshDeferred
			cached.IdentityConflict = snap.IdentityConflict
			latest.Quota = &cached
			*snap = cached
		}
	} else if updatedState == nil {
		return nil
	}
	if updatedState != nil {
		if didRotate {
			if superseded := collectSupersededFPs(latest.State, *updatedState); len(superseded) > 0 {
				latest.SupersededRefreshFPs = mergeSupersededFPs(latest.SupersededRefreshFPs, superseded)
			}
		}
		latest.State = *updatedState
		latest.Fingerprint = stateFingerprint(latest.State)
	}
	latest.StateRevision = m.bumpStateRevisionLocked()
	return m.saveProfile(latest)
}

// captureQuotaSession ties the active profile to the same snapshot used for quota requests.
func (m *Manager) captureQuotaSession(ctx context.Context) (LiveState, ActiveStatus, *Profile, error) {
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return LiveState{}, ActiveStatus{}, nil, err
	}
	defer unlock()
	return m.captureSessionLocked()
}

func (m *Manager) captureSessionLocked() (LiveState, ActiveStatus, *Profile, error) {
	if m.HasPendingAdd() || m.hasPendingSwitchRollback() {
		return LiveState{}, ActiveStatus{}, nil, fmt.Errorf("account change in progress")
	}
	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return LiveState{}, ActiveStatus{}, nil, fmt.Errorf("capture live session: %w", err)
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return LiveState{}, ActiveStatus{}, nil, err
	}
	_, email, fp, source, conflictErr := resolveSessionIdentity(st, profiles)
	if conflictErr != nil {
		return LiveState{}, ActiveStatus{}, nil, conflictErr
	}
	status, prof := matchActiveProfilePreferred(email, fp, source, profiles, m.readPreferredActiveProfile())
	return st, status, prof, nil
}

// The running app owns OAuth refresh for the active session. Quota probes can use
// a valid access token without competing with the app for the same refresh grant.
func (m *Manager) canRefreshQuotaOAuth() bool {
	return m.App != nil && !m.isAppRunning() && !m.HasPendingAdd() && !m.hasPendingSwitchRollback()
}

func (m *Manager) makeLiveRereadCallback(email, fp string, knownOwners map[string]string) func() (LiveState, bool) {
	return func() (LiveState, bool) {
		st, err := m.CaptureLiveStateWithErrors()
		if err != nil {
			return LiveState{}, false
		}
		sanitized, _ := sanitizeStateForAccount(st, email, fp, knownOwners)
		return sanitized, true
	}
}

// fetchSavedQuota keeps ordinary Cloud requests outside the switch lock.
// An inactive profile can become active while those requests are in flight.
func (m *Manager) fetchSavedQuota(ctx context.Context, client *QuotaClient, p *Profile, state *LiveState, inactive bool, knownOwners map[string]string) (*QuotaSnapshot, bool, *Profile) {
	filter := quotaAccountFilter{
		Email:       p.Email,
		Fingerprint: p.Fingerprint,
		KnownOwners: knownOwners,
	}
	if !inactive {
		filter.Saved = p
		filter.RereadLive = m.makeLiveRereadCallback(p.Email, p.Fingerprint, knownOwners)
		snap, updated := client.fetchQuotaWithRefreshAccount(ctx, state, m.canRefreshQuotaOAuth(), filter, func() (string, string, bool, error) {
			return client.ensureAccessTokenForAccount(ctx, state, true, m.canRefreshQuotaOAuth, p.Email, p.Fingerprint, knownOwners)
		})
		return snap, updated, nil
	}
	var rotated *Profile
	snap, updated := client.fetchQuotaWithRefreshAccount(ctx, state, true, filter, func() (string, string, bool, error) {
		unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
		if err != nil {
			return "", "", false, err
		}
		defer unlock()
		live, status, active, capErr := m.captureSessionLocked()
		if capErr != nil {
			var conflict *sessionConflictError
			if isSessionConflictForAccount(capErr, p) || (errors.As(capErr, &conflict) && conflict.UnresolvedDesktop && m.isAppRunning()) {
				return "", "", false, errQuotaRefreshDeferred
			}
			// Unrelated live-session identity conflict must not block this inactive profile.
		} else {
			if active != nil && (active.Name == p.Name || sameQuotaAccount(p, active)) {
				return "", "", false, errQuotaRefreshDeferred
			}
			// A temporary gap in desktop credentials is not evidence that the
			// running app has released the saved profile's OAuth grant.
			if m.App == nil || (m.isAppRunning() && (!hasDesktopLogin(live) || (active == nil && status.Email == ""))) {
				return "", "", false, errQuotaRefreshDeferred
			}
		}
		if m.HasPendingAdd() || m.hasPendingSwitchRollback() || m.App == nil {
			return "", "", false, errQuotaRefreshDeferred
		}
		latest, err := m.loadProfile(p.Name)
		if err != nil || !sameQuotaAccount(p, latest) || !reflect.DeepEqual(p.State, latest.State) {
			return "", "", false, errQuotaRefreshDeferred
		}
		allProfiles, err := m.loadAllProfiles()
		if err != nil {
			return "", "", false, errQuotaRefreshDeferred
		}
		curOwners := knownTokenOwnerMap(allProfiles)
		// CLI email alone cannot establish who owns a rotated desktop grant.
		if capErr == nil && hasUnresolvedDesktop(live, curOwners) && m.isAppRunning() {
			return "", "", false, errQuotaRefreshDeferred
		}
		beforeState := *state
		access, method, updated, err := client.ensureAccessTokenForAccount(ctx, state, true, nil, latest.Email, latest.Fingerprint, curOwners)
		if err != nil || !updated {
			return access, method, false, err
		}
		// Persist rotated credentials before a switch can read the target.
		sanitized, _ := sanitizeStateForAccount(*state, latest.Email, latest.Fingerprint, curOwners)
		if sanitized, stale := reconcileCredentialsMode(latest, sanitized, curOwners, true); !stale {
			if superseded := collectSupersededFPs(beforeState, sanitized); len(superseded) > 0 {
				latest.SupersededRefreshFPs = mergeSupersededFPs(latest.SupersededRefreshFPs, superseded)
			}
			latest.State = sanitized
			latest.Fingerprint = stateFingerprint(sanitized)
			latest.StateRevision = m.bumpStateRevisionLocked()
			if err := m.saveProfile(latest); err != nil {
				return "", "", false, err
			}
			savedCopy := *latest
			rotated = &savedCopy
		} else {
			return "", "", false, errors.New("cannot save renewed credentials over a newer login")
		}
		// Only quota remains to be merged by the caller.
		return access, method, false, nil
	})
	return snap, updated, rotated
}

func (m *Manager) saveQuotaConflict(ctx context.Context, p *Profile, conflict error, clean LiveState, changed bool) (*QuotaSnapshot, error) {
	snap := identityConflictQuotaSnapshot(conflict)
	var persist *LiveState
	if changed && stateFingerprint(clean) != "" && !losesDesktopLogin(p.State, clean) {
		persist = &clean
	}
	if err := m.mergeAndSaveQuotaLocked(ctx, p, snap, persist, nil); err != nil && !os.IsNotExist(err) {
		return snap, fmt.Errorf("save conflict status for %q: %w", p.Name, err)
	}
	return snap, nil
}

func identityConflictQuotaSnapshot(err error) *QuotaSnapshot {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return &QuotaSnapshot{
		ObservedAt:       now,
		AttemptedAt:      now,
		Error:            fmt.Sprintf("identity conflict across credential stores: %s", err.Error()),
		IdentityConflict: true,
	}
}

// RefreshAccountQuota fetches live remaining quota for a saved profile (or the active session if name is empty).
func (m *Manager) RefreshAccountQuota(ctx context.Context, client *QuotaClient, name string) (*QuotaSnapshot, error) {
	m.quotaRefreshMu.Lock()
	defer m.quotaRefreshMu.Unlock()

	if client == nil {
		client = NewQuotaClient(nil)
	}
	profiles, err := m.loadAllProfiles()
	if err != nil {
		return nil, err
	}
	knownOwners := knownTokenOwnerMap(profiles)

	if name == "" {
		st, status, prof, err := m.captureQuotaSession(ctx)
		if err != nil {
			return nil, err
		}
		original := st
		targetEmail := status.Email
		targetFP := status.Fingerprint
		if prof != nil {
			if targetEmail == "" {
				targetEmail = prof.Email
			}
			if targetFP == "" {
				targetFP = prof.Fingerprint
			}
		}
		sanitized, _ := sanitizeStateForAccount(st, targetEmail, targetFP, knownOwners)
		filter := quotaAccountFilter{
			Saved:       prof,
			Email:       targetEmail,
			Fingerprint: targetFP,
			KnownOwners: knownOwners,
			RereadLive:  m.makeLiveRereadCallback(targetEmail, targetFP, knownOwners),
		}
		snap, updated := client.fetchQuotaWithRefreshAccount(ctx, &sanitized, m.canRefreshQuotaOAuth(), filter, func() (string, string, bool, error) {
			return client.ensureAccessTokenForAccount(ctx, &sanitized, true, m.canRefreshQuotaOAuth, targetEmail, targetFP, knownOwners)
		})
		var updatedState, expectedLive *LiveState
		if updated {
			updatedState = &sanitized
			expectedLive = &original
		}
		if prof != nil {
			if saveErr := m.mergeAndSaveQuotaLocked(ctx, prof, snap, updatedState, expectedLive); saveErr != nil && !os.IsNotExist(saveErr) {
				return snap, fmt.Errorf("save refreshed quota for %q: %w", prof.Name, saveErr)
			}
		} else if updated {
			m.applyRefreshedLiveIfUnchanged(original, sanitized)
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
	stCopy, stateSanitized := sanitizeStateForAccount(prof.State, prof.Email, prof.Fingerprint, knownOwners)
	var liveCaptured *LiveState
	inactive := false
	live, _, activeProfile, aErr := m.captureQuotaSession(ctx)
	if aErr == nil {
		if activeProfile != nil && (activeProfile.Name == name || sameQuotaAccount(prof, activeProfile)) {
			if activeProfile.Name == name && sameQuotaAccount(prof, activeProfile) {
				sanitizedLive, _ := sanitizeStateForAccount(live, prof.Email, prof.Fingerprint, knownOwners)
				stCopy = sanitizedLive
				liveCaptured = &live
			}
		} else {
			inactive = true
		}
	} else {
		var ce *sessionConflictError
		if errors.As(aErr, &ce) {
			if isSessionConflictForAccount(aErr, prof) {
				return m.saveQuotaConflict(ctx, prof, aErr, stCopy, stateSanitized)
			}
			inactive = true
		} else {
			return nil, aErr
		}
	}
	snap, updated, rotated := m.fetchSavedQuota(ctx, client, prof, &stCopy, inactive, knownOwners)
	before := prof
	var updatedState, expectedLive *LiveState
	if rotated != nil {
		nextBefore := *rotated
		nextBefore.Quota = prof.Quota
		before = &nextBefore
	} else if updated {
		updatedState = &stCopy
		expectedLive = liveCaptured
	} else if (stateSanitized || (liveCaptured != nil && snap != nil && snap.Error == "")) &&
		stateFingerprint(stCopy) != "" && !losesDesktopLogin(prof.State, stCopy) {
		// Persist the sanitized snapshot so demonstrably foreign tokens cannot
		// remain in saved profiles and break subsequent account switches.
		updatedState = &stCopy
	}
	if err := m.mergeAndSaveQuotaStateLocked(ctx, before, snap, updatedState, expectedLive, updated); err != nil {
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
	knownOwners := knownTokenOwnerMap(profiles)

	livePre, _, activeProfile, liveErr := m.captureQuotaSession(ctx)
	var liveConflictErr *sessionConflictError
	if liveErr != nil && !errors.As(liveErr, &liveConflictErr) {
		active, summaries, listErr := m.ListAccounts()
		if listErr != nil {
			return active, summaries, errors.Join(liveErr, listErr)
		}
		return active, summaries, liveErr
	}

	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var saveErrMu sync.Mutex
	var saveErrs []error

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
			stCopy, stateSanitized := sanitizeStateForAccount(p.State, p.Email, p.Fingerprint, knownOwners)
			if liveConflictErr != nil && isSessionConflictForAccount(liveConflictErr, p) {
				if _, saveErr := m.saveQuotaConflict(ctx, p, liveConflictErr, stCopy, stateSanitized); saveErr != nil {
					saveErrMu.Lock()
					saveErrs = append(saveErrs, saveErr)
					saveErrMu.Unlock()
				}
				return
			}
			isActiveSession := (liveErr != nil && liveConflictErr == nil) || (activeProfile != nil && (activeProfile.Name == p.Name || sameQuotaAccount(p, activeProfile)))
			usedLive := liveErr == nil && activeProfile != nil && activeProfile.Name == p.Name && sameQuotaAccount(p, activeProfile)
			if usedLive {
				stCopy, _ = sanitizeStateForAccount(livePre, p.Email, p.Fingerprint, knownOwners)
			}
			snap, updated, rotated := m.fetchSavedQuota(ctx, client, p, &stCopy, !isActiveSession, knownOwners)
			before := p
			var updatedState, expectedLive *LiveState
			if rotated != nil {
				nextBefore := *rotated
				nextBefore.Quota = p.Quota
				before = &nextBefore
			} else if updated {
				updatedState = &stCopy
				if usedLive {
					expectedLive = &livePre
				}
			} else if (stateSanitized || (usedLive && snap != nil && snap.Error == "")) &&
				stateFingerprint(stCopy) != "" && !losesDesktopLogin(p.State, stCopy) {
				updatedState = &stCopy
			}
			if saveErr := m.mergeAndSaveQuotaStateLocked(ctx, before, snap, updatedState, expectedLive, updated); saveErr != nil && !os.IsNotExist(saveErr) {
				config.DefaultLogger().Log("ERROR", "accounts", "failed to save refreshed quota for %s: %v", p.Name, saveErr)
				saveErrMu.Lock()
				saveErrs = append(saveErrs, fmt.Errorf("save refreshed quota for %q: %w", p.Name, saveErr))
				saveErrMu.Unlock()
			}
		}(prof)
	}
	wg.Wait()

	active, summaries, err := m.ListAccounts()
	if err != nil {
		return active, summaries, err
	}
	if active.SignedIn && active.ProfileName == "" {
		if st, quotaActive, _, cErr := m.captureQuotaSession(ctx); cErr == nil && quotaActive.Fingerprint == active.Fingerprint {
			original := st
			sanitized, _ := sanitizeStateForAccount(st, quotaActive.Email, quotaActive.Fingerprint, knownOwners)
			filter := quotaAccountFilter{
				Email:       quotaActive.Email,
				Fingerprint: quotaActive.Fingerprint,
				KnownOwners: knownOwners,
				RereadLive:  m.makeLiveRereadCallback(quotaActive.Email, quotaActive.Fingerprint, knownOwners),
			}
			snap, updated := client.fetchQuotaWithRefreshAccount(ctx, &sanitized, m.canRefreshQuotaOAuth(), filter, func() (string, string, bool, error) {
				return client.ensureAccessTokenForAccount(ctx, &sanitized, true, m.canRefreshQuotaOAuth, quotaActive.Email, quotaActive.Fingerprint, knownOwners)
			})
			if updated {
				m.applyRefreshedLiveIfUnchanged(original, sanitized)
			}
			active.Quota = snap
		}
	}
	if len(saveErrs) > 0 {
		return active, summaries, errors.Join(saveErrs...)
	}
	return active, summaries, nil
}

func isQuotaStale(q *QuotaSnapshot, maxAge time.Duration) bool {
	if q == nil || q.ObservedAt == "" || q.Error != "" || q.RefreshError != "" {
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
