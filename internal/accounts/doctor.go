package accounts

import (
	"fmt"
	"sort"
)

// DoctorAccounts inspects all 4 credential stores and reports any identity conflicts.
func (m *Manager) DoctorAccounts() (*DoctorReport, error) {
	st, err := m.CaptureLiveStateWithErrors()
	if err != nil {
		return nil, fmt.Errorf("capture live state for doctor: %w", err)
	}
	profiles, err := m.loadAllProfiles()
	identities, _, _, _, conflictErr := resolveSessionIdentity(st, profiles)

	var conflicts []string
	if err != nil {
		conflicts = append(conflicts, fmt.Sprintf("failed to read saved profiles: %v", err))
	}
	if conflictErr != nil {
		conflicts = append(conflicts, conflictErr.Conflicts...)
	}

	return &DoctorReport{
		Healthy:    len(conflicts) == 0,
		Conflicts:  conflicts,
		Identities: identities,
	}, nil
}

func inspectLiveState(st LiveState) (identities []StoreIdentity, primaryEmail, primaryFP, source string) {
	if st.UnifiedKeyring != "" {
		email := ExtractEmail(st.UnifiedKeyring)
		fp := TokenFingerprint(st.UnifiedKeyring)
		has := HasUsableToken(st.UnifiedKeyring)
		identities = append(identities, StoreIdentity{
			Store:       "keyring:unified",
			Email:       email,
			Fingerprint: fp,
			HasToken:    has,
		})
	}

	if st.Keyring != "" {
		email := ExtractEmail(st.Keyring)
		fp := TokenFingerprint(st.Keyring)
		has := HasUsableToken(st.Keyring)
		identities = append(identities, StoreIdentity{
			Store:       "keyring",
			Email:       email,
			Fingerprint: fp,
			HasToken:    has,
		})
	}

	fileKeys := make([]string, 0, len(st.Files))
	for k := range st.Files {
		fileKeys = append(fileKeys, k)
	}
	sort.Strings(fileKeys)
	for _, name := range fileKeys {
		raw := st.Files[name]
		email := ExtractEmail(raw)
		fp := TokenFingerprint(raw)
		has := HasUsableToken(raw)
		identities = append(identities, StoreIdentity{
			Store:       "file:" + name,
			Email:       email,
			Fingerprint: fp,
			HasToken:    has,
		})
	}

	dbPaths := make([]string, 0, len(st.DBs))
	for p := range st.DBs {
		dbPaths = append(dbPaths, p)
	}
	sort.Strings(dbPaths)
	for _, dbPath := range dbPaths {
		kvs := st.DBs[dbPath]
		for _, k := range DBAuthKeys {
			raw, ok := kvs[k]
			if !ok || raw == "" {
				continue
			}
			email := ExtractEmail(raw)
			fp := TokenFingerprint(raw)
			has := HasUsableToken(raw)
			identities = append(identities, StoreIdentity{
				Store:       "sqlite:" + k,
				Path:        dbPath,
				Email:       email,
				Fingerprint: fp,
				HasToken:    has,
			})
		}
	}

	appPaths := make([]string, 0, len(st.AppStorage))
	for p := range st.AppStorage {
		appPaths = append(appPaths, p)
	}
	sort.Strings(appPaths)
	for _, appPath := range appPaths {
		kvs := st.AppStorage[appPath]
		if v, ok := kvs["agy.onboarding.lastLoginUsername"].(string); ok && IsValidEmail(v) {
			email := NormalizeEmail(v)
			identities = append(identities, StoreIdentity{
				Store: "app_storage",
				Path:  appPath,
				Email: email,
			})
		}
	}

	// Email and fingerprint must come from the same credential. A CLI file
	// sorting first and lastLoginUsername alone cannot identify the desktop.
	primary := primaryToken(identities)
	return identities, primary.Email, primary.Fingerprint, primary.Store
}

func checkSessionEmails(identities []StoreIdentity, email string) error {
	unifiedActive := hasAuthoritativeUnifiedSession(identities)
	for _, id := range identities {
		if unifiedActive && id.Store == "keyring" {
			continue
		}
		if email != "" && id.Email != "" && id.Email != email {
			return fmt.Errorf("store %s has conflicting email %q (want %q)", id.Store, id.Email, email)
		}
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
