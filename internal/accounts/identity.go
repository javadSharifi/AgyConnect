package accounts

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	activeProfileFileName = ".active_profile"
	stateRevisionFileName = ".state_revision"
	maxSupersededFPs      = 16
)

// sessionConflictError describes a cross-store identity conflict along with the
// specific accounts (emails/fingerprints) implicated in that conflict so that
// unrelated saved profiles can continue refreshing independently.
type sessionConflictError struct {
	Conflicts         []string
	Emails            map[string]bool
	Fingerprints      map[string]bool
	UnresolvedDesktop bool
}

func (e *sessionConflictError) Error() string {
	if e == nil || len(e.Conflicts) == 0 {
		return "identity conflict across credential stores"
	}
	return strings.Join(e.Conflicts, "; ")
}

func isSessionConflictForAccount(err error, prof *Profile) bool {
	if err == nil || prof == nil {
		return false
	}
	var ce *sessionConflictError
	if !errors.As(err, &ce) {
		// Non-conflict errors (e.g., pending switch, unreadable store) remain ambiguous.
		return true
	}
	// If the conflict involves no identifiable emails or fingerprints at all, fail closed.
	if len(ce.Emails) == 0 && len(ce.Fingerprints) == 0 {
		return true
	}
	normEmail := NormalizeEmail(prof.Email)
	if normEmail != "" && ce.Emails[normEmail] {
		return true
	}
	if prof.Fingerprint != "" && ce.Fingerprints[prof.Fingerprint] {
		return true
	}
	for _, fp := range extractAllTokenFPs(prof.State) {
		if ce.Fingerprints[fp] {
			return true
		}
	}
	return false
}

// knownTokenOwnerMap returns a map from token fingerprint to normalized email
// for tokens whose ownership is unambiguous across saved profiles.
// If two profiles with different non-empty emails share the same fingerprint,
// that fingerprint is mapped to "" (ambiguous) so it is never attributed wrongly.
func knownTokenOwnerMap(profiles []*Profile) map[string]string {
	owners := make(map[string]string)
	ambiguous := make(map[string]bool)
	record := func(fp, email string) {
		email = NormalizeEmail(email)
		if fp == "" || email == "" || ambiguous[fp] {
			return
		}
		if prev, exists := owners[fp]; exists && prev != "" && prev != email {
			owners[fp] = ""
			ambiguous[fp] = true
			return
		}
		owners[fp] = email
	}
	for _, p := range profiles {
		if p == nil {
			continue
		}
		owner := NormalizeEmail(p.Email)
		if owner == "" {
			continue
		}
		tokens := inspectStateTokens(p.State)
		primary := primaryToken(tokens)
		// Older file-only profiles used the first file alphabetically.
		// Never bootstrap ownership from that secondary token.
		if p.Fingerprint != "" && (primary.Fingerprint == "" || p.Fingerprint == primary.Fingerprint) && (primary.Email == "" || primary.Email == owner) {
			record(p.Fingerprint, owner)
		}
		// Old snapshots may lack a SHA-256 fingerprint. A single opaque
		// credential is only a fallback in the absence of contrary evidence.
		decoded, err := hex.DecodeString(p.Fingerprint)
		legacy := err != nil || len(decoded) != 32
		uniqueFPs := make(map[string]bool)
		for _, id := range tokens {
			if id.Email != "" && id.Email != owner {
				legacy = false
			}
			if id.HasToken && id.Fingerprint != "" {
				uniqueFPs[id.Fingerprint] = true
			}
		}
		soleLegacyDesktopToken := legacy && len(uniqueFPs) == 1 &&
			(HasUsableToken(p.State.Keyring) || HasUsableToken(p.State.UnifiedKeyring))
		for _, id := range tokens {
			if !id.HasToken || id.Fingerprint == "" {
				continue
			}
			// Attribute a token to p.Email when:
			// 1. Its embedded email explicitly matches p.Email,
			// 2. It is the profile's primary fingerprint, or
			// 3. It is the sole legacy desktop token with no conflicting email.
			// Never claim ownership of an unrelated opaque secondary token inside a mixed profile.
			if id.Email == "" && id.Fingerprint == p.Fingerprint && id.Fingerprint != primary.Fingerprint {
				// An explicit empty owner prevents fallback to the legacy fingerprint.
				if _, ok := owners[id.Fingerprint]; !ok {
					owners[id.Fingerprint] = ""
				}
				continue
			}
			if id.Email == owner || (id.Email == "" && soleLegacyDesktopToken) {
				record(id.Fingerprint, owner)
			}
		}
	}
	return owners
}

func inspectStateTokens(st LiveState) []StoreIdentity {
	st = sanitizeUnifiedSnapshot(st)
	ids, _, _, _ := inspectLiveState(st)
	return ids
}

func isDesktopStore(store string) bool {
	switch store {
	case "keyring", "keyring:unified", "file:standaloneToken", "sqlite:antigravityUnifiedStateSync.oauthToken", "sqlite:google.google-antigravity":
		return true
	}
	return false
}

func primaryToken(ids []StoreIdentity) StoreIdentity {
	var first StoreIdentity
	for _, id := range ids {
		if !id.HasToken {
			continue
		}
		if isDesktopStore(id.Store) {
			return id
		}
		if first.Store == "" {
			first = id
		}
	}
	return first
}

func hasUnresolvedDesktop(st LiveState, owners map[string]string) bool {
	for _, id := range inspectStateTokens(st) {
		if isDesktopStore(id.Store) && id.HasToken && id.Email == "" && owners[id.Fingerprint] == "" {
			return true
		}
	}
	return false
}

// resolveSessionIdentity validates that all authoritative stores in st agree on
// a single account identity and returns any structured conflict details.
func resolveSessionIdentity(st LiveState, profiles []*Profile) (identities []StoreIdentity, email, fp, source string, conflictErr *sessionConflictError) {
	identities, email, fp, source = inspectLiveState(sanitizeUnifiedSnapshot(st))
	unifiedActive := hasAuthoritativeUnifiedSession(identities)

	emails := make(map[string]bool)
	fps := make(map[string]bool)
	var conflicts []string
	identified := make(map[string]string)

	for _, id := range identities {
		if unifiedActive && id.Store == "keyring" {
			continue
		}
		if id.Email != "" {
			emails[id.Email] = true
		}
		if id.HasToken && id.Fingerprint != "" && id.Store != "app_storage" {
			fps[id.Fingerprint] = true
			if id.Email != "" {
				identified[id.Fingerprint] = id.Email
			}
		}
	}

	unresolvedDesktop := false
	// Check opaque tokens against known profile owners.
	owners := knownTokenOwnerMap(profiles)
	if email == "" && fp != "" {
		email = identified[fp]
		if email == "" {
			email = owners[fp]
		}
	}
	if email != "" {
		emails[email] = true
	}
	for _, id := range identities {
		if unifiedActive && id.Store == "keyring" {
			continue
		}
		if !id.HasToken || id.Email != "" || id.Fingerprint == "" {
			continue
		}
		owner, hasOwner := owners[id.Fingerprint]
		if owner == "" {
			if isDesktopStore(id.Store) && ((hasOwner && owner == "") || (!hasOwner && identified[id.Fingerprint] == "")) {
				unresolvedDesktop = true
			}
			continue
		}
		if email != "" && owner != email {
			emails[owner] = true
			emails[email] = true
			conflicts = append(conflicts, fmt.Sprintf("store %s has a sign-in token from another saved account", id.Store))
		} else {
			emails[owner] = true
		}
	}

	if len(emails) > 1 {
		conflicts = append(conflicts, fmt.Sprintf("multiple emails across stores: %v", sortedKeys(emails)))
	}
	// Metadata alone cannot identify a new opaque desktop login.
	if len(fps) > 1 || len(emails) > 0 {
		for _, id := range identities {
			if unifiedActive && id.Store == "keyring" {
				continue
			}
			if !id.HasToken || !isDesktopStore(id.Store) || id.Email != "" {
				continue
			}
			owner, hasOwner := owners[id.Fingerprint]
			if (hasOwner && owner == "") || (!hasOwner && identified[id.Fingerprint] == "") {
				unresolvedDesktop = true
				conflicts = append(conflicts, "cannot confirm desktop ownership from the available credentials")
				break
			}
		}
	}

	// Multiple differing fingerprints without a single agreed email is also a conflict.
	if len(fps) > 1 && len(emails) != 1 {
		conflicts = append(conflicts, fmt.Sprintf("multiple token fingerprints across stores (%d distinct)", len(fps)))
	}

	if len(conflicts) > 0 {
		return identities, email, fp, source, &sessionConflictError{
			Conflicts:         conflicts,
			Emails:            emails,
			Fingerprints:      fps,
			UnresolvedDesktop: unresolvedDesktop,
		}
	}
	return identities, email, fp, source, nil
}

// isTokenOwnerMatch reports whether a raw credential payload belongs to the
// target account identified by (targetEmail, targetFP) and knownOwners.
func isTokenOwnerMatch(raw, targetEmail, targetFP string, knownOwners map[string]string) bool {
	if !HasUsableToken(raw) {
		return false
	}
	normTarget := NormalizeEmail(targetEmail)
	tokEmail := ExtractEmail(raw)
	tokFP := TokenFingerprint(raw)

	if normTarget != "" {
		if tokEmail != "" {
			return tokEmail == normTarget
		}
		// Opaque token (no embedded email): check known ownership first.
		if knownOwners != nil && tokFP != "" {
			if owner, ok := knownOwners[tokFP]; ok {
				return owner == normTarget
			}
		}
		// If we know the target profile's primary fingerprint, accept matching opaque token.
		if targetFP != "" && tokFP == targetFP {
			return true
		}
		// Otherwise ownership of this opaque token cannot be established; be conservative.
		return false
	}

	// No target email available: match only if fingerprint agrees or no foreign owner is known.
	if knownOwners != nil && tokFP != "" {
		if owner, hasKnownOwner := knownOwners[tokFP]; hasKnownOwner {
			return owner != "" && targetFP != "" && tokFP == targetFP
		}
	}
	return targetFP == "" || tokFP == targetFP
}

// sanitizeStateForAccount returns a copy of st with stale legacy keyring entries
// and any tokens demonstrably belonging to another account removed.
func sanitizeStateForAccount(st LiveState, targetEmail, targetFP string, knownOwners map[string]string) (LiveState, bool) {
	return filterAccountState(st, targetEmail, targetFP, knownOwners, false)
}

// Installation requires positive ownership. Quota writeback may contain
// freshly rotated credentials whose fingerprints have not been saved yet.
func filterAccountState(st LiveState, targetEmail, targetFP string, knownOwners map[string]string, install bool) (LiveState, bool) {
	base := sanitizeUnifiedSnapshot(st)
	changed := base.Keyring != st.Keyring

	normTarget := NormalizeEmail(targetEmail)
	shouldKeep := func(raw string) bool {
		if strings.TrimSpace(raw) == "" {
			return false
		}
		if !HasUsableToken(raw) {
			em := ExtractEmail(raw)
			return em == "" || normTarget == "" || em == normTarget
		}
		if install {
			return isTokenOwnerMatch(raw, targetEmail, targetFP, knownOwners)
		}
		tokEmail := ExtractEmail(raw)
		tokFP := TokenFingerprint(raw)
		if normTarget != "" && tokEmail != "" && tokEmail != normTarget {
			return false
		}
		if knownOwners != nil && tokFP != "" {
			if owner, ok := knownOwners[tokFP]; ok && normTarget != "" && owner != normTarget {
				return false
			}
		}
		return true
	}

	out := LiveState{
		Keyring:        base.Keyring,
		UnifiedKeyring: base.UnifiedKeyring,
		UserScopes:     maps.Clone(base.UserScopes),
	}

	if out.UnifiedKeyring != "" && !shouldKeep(out.UnifiedKeyring) {
		out.UnifiedKeyring = ""
		changed = true
	}
	if out.Keyring != "" && !shouldKeep(out.Keyring) {
		out.Keyring = ""
		changed = true
	}

	if len(base.Files) > 0 {
		files := make(map[string]string, len(base.Files))
		for k, v := range base.Files {
			if shouldKeep(v) {
				files[k] = v
			} else {
				changed = true
			}
		}
		if len(files) > 0 {
			out.Files = files
		}
	}

	if len(base.DBs) > 0 {
		dbs := make(map[string]map[string]string, len(base.DBs))
		for dbPath, kvs := range base.DBs {
			next := make(map[string]string, len(kvs))
			for k, v := range kvs {
				if k == "antigravityUnifiedStateSync.oauthToken" || k == "google.google-antigravity" || k == "antigravityAuthStatus" {
					if shouldKeep(v) {
						next[k] = v
					} else {
						changed = true
					}
				} else {
					next[k] = v
				}
			}
			if len(next) > 0 {
				dbs[dbPath] = next
			}
		}
		if len(dbs) > 0 {
			out.DBs = dbs
		}
	}

	if len(base.AppStorage) > 0 {
		apps := make(map[string]map[string]any, len(base.AppStorage))
		for appPath, kvs := range base.AppStorage {
			next := maps.Clone(kvs)
			if v, ok := next["agy.onboarding.lastLoginUsername"].(string); ok && normTarget != "" && IsValidEmail(v) && NormalizeEmail(v) != normTarget {
				delete(next, "agy.onboarding.lastLoginUsername")
				changed = true
			}
			if len(next) > 0 {
				apps[appPath] = next
			}
		}
		if len(apps) > 0 {
			out.AppStorage = apps
		}
	}

	return out, changed
}

func extractAllTokenFPs(st LiveState) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		if !HasUsableToken(raw) {
			return
		}
		if fp := TokenFingerprint(raw); fp != "" && !seen[fp] {
			seen[fp] = true
			out = append(out, fp)
		}
	}
	add(st.UnifiedKeyring)
	add(st.Keyring)
	for _, v := range st.Files {
		add(v)
	}
	for _, kvs := range st.DBs {
		for _, k := range []string{"antigravityUnifiedStateSync.oauthToken", "google.google-antigravity"} {
			add(kvs[k])
		}
	}
	return out
}

func extractRefreshTokenFPs(st LiveState) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		decoded := DecodeTokenPayload(raw)
		if decoded == nil {
			return
		}
		inner := unwrapTokenObject(decoded)
		if inner == nil {
			return
		}
		if rt := strVal(inner, "refresh_token", "refreshToken"); rt != "" {
			fp := sha256Hex(rt)
			if !seen[fp] {
				seen[fp] = true
				out = append(out, fp)
			}
		}
	}
	add(st.UnifiedKeyring)
	add(st.Keyring)
	for _, v := range st.Files {
		add(v)
	}
	for _, kvs := range st.DBs {
		for _, k := range []string{"antigravityUnifiedStateSync.oauthToken", "google.google-antigravity"} {
			add(kvs[k])
		}
	}
	return out
}

func mergeSupersededFPs(existing, added []string) []string {
	out := make([]string, 0, len(existing)+len(added))
	seen := make(map[string]bool, len(existing)+len(added))
	for _, fp := range existing {
		if fp != "" && !seen[fp] {
			seen[fp] = true
			out = append(out, fp)
		}
	}
	for _, fp := range added {
		if fp != "" && !seen[fp] {
			seen[fp] = true
			out = append(out, fp)
		}
	}
	if len(out) > maxSupersededFPs {
		out = out[len(out)-maxSupersededFPs:]
	}
	return out
}

// A long-lived CLI access token says nothing about a desktop grant.
// Match the same refresh token in the same store before comparing expiries.
func staleCredential(p *Profile, saved, incoming string) bool {
	return staleCredentialMode(p, saved, incoming, false)
}

func staleCredentialMode(p *Profile, saved, incoming string, freshOAuth bool) bool {
	if !HasUsableToken(incoming) {
		return false
	}
	next := unwrapTokenObject(DecodeTokenPayload(incoming))
	old := unwrapTokenObject(DecodeTokenPayload(saved))
	grant := strVal(next, "refresh_token", "refreshToken")
	oldGrant := strVal(old, "refresh_token", "refreshToken")
	if grant == "" {
		return oldGrant != "" && (p == nil || !slices.Contains(p.SupersededRefreshFPs, sha256Hex(oldGrant)))
	}
	if p != nil && slices.Contains(p.SupersededRefreshFPs, sha256Hex(grant)) {
		return true
	}
	if freshOAuth || oldGrant != grant || strVal(old, "access_token", "accessToken") == "" {
		return false
	}
	prevExp, ok := parseTokenExpiry(old)
	if !ok {
		return false
	}
	nextExp, ok := parseTokenExpiry(next)
	return !ok || strVal(next, "access_token", "accessToken") == "" || prevExp.After(nextExp.Add(5*time.Second))
}

// A separate CLI rotation must survive an unchanged expired desktop login.
func sameDesktopCredentials(a, b LiveState) bool {
	if a.Keyring != b.Keyring || a.UnifiedKeyring != b.UnifiedKeyring || a.Files["standaloneToken"] != b.Files["standaloneToken"] {
		return false
	}
	for _, st := range []LiveState{a, b} {
		for path := range st.DBs {
			for _, k := range []string{"antigravityUnifiedStateSync.oauthToken", "google.google-antigravity"} {
				if a.DBs[path][k] != b.DBs[path][k] {
					return false
				}
			}
		}
	}
	return true
}

// Retain a newer secondary credential without letting it block a new login.
// A stale primary must be explicitly rejected so the wizard retains recovery.
func reconcileCredentials(p *Profile, incoming LiveState) (LiveState, bool) {
	return reconcileCredentialsMode(p, incoming, nil, false)
}

func reconcileCredentialsMode(p *Profile, incoming LiveState, knownOwners map[string]string, freshOAuth bool) (LiveState, bool) {
	if p == nil {
		return incoming, false
	}
	if switchLoginExpired(incoming, time.Now()) && hasDesktopLogin(p.State) && !sameDesktopCredentials(p.State, incoming) {
		return incoming, true
	}
	// A CLI file may sort before the standalone or SQLite desktop store.
	// Identify the primary by store as a grant can be copied to multiple slots.
	primary := primaryToken(inspectStateTokens(incoming))
	reject := false
	choose := func(store, path, saved, next string) string {
		if !staleCredentialMode(p, saved, next, freshOAuth) {
			return next
		}
		if store == primary.Store && path == primary.Path {
			reject = true
			return next
		}
		if HasUsableToken(saved) && !staleCredentialMode(p, saved, saved, false) && isTokenOwnerMatch(saved, p.Email, p.Fingerprint, knownOwners) {
			return saved
		}
		return ""
	}
	incoming.Keyring = choose("keyring", "", p.State.Keyring, incoming.Keyring)
	incoming.UnifiedKeyring = choose("keyring:unified", "", p.State.UnifiedKeyring, incoming.UnifiedKeyring)
	incoming.Files = maps.Clone(incoming.Files)
	for k, v := range incoming.Files {
		if raw := choose("file:"+k, "", p.State.Files[k], v); raw != "" {
			incoming.Files[k] = raw
		} else {
			delete(incoming.Files, k)
		}
	}
	incoming.DBs = maps.Clone(incoming.DBs)
	for path, db := range incoming.DBs {
		copyDB := maps.Clone(db)
		for _, key := range []string{"antigravityUnifiedStateSync.oauthToken", "google.google-antigravity"} {
			if raw := choose("sqlite:"+key, path, p.State.DBs[path][key], db[key]); raw != "" {
				copyDB[key] = raw
			} else {
				delete(copyDB, key)
			}
		}
		incoming.DBs[path] = copyDB
	}
	return incoming, reject
}

// Keep a process-local floor across missing files and failed writes.
func (m *Manager) observeRevision(v uint64) uint64 {
	for {
		prev := m.revision.Load()
		if prev >= v {
			return prev
		}
		if m.revision.CompareAndSwap(prev, v) {
			return v
		}
	}
}

// ReadStateRevision returns the current monotonic account state revision.
func (m *Manager) ReadStateRevision() uint64 {
	if m == nil || m.Paths == nil {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(m.Paths.AccountsDir(), stateRevisionFileName))
	if err != nil {
		return m.revision.Load()
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 53)
	if err != nil {
		return m.revision.Load()
	}
	return m.observeRevision(v)
}

func (m *Manager) nextStateRevisionLocked() uint64 {
	if m == nil || m.Paths == nil {
		return 0
	}
	// Use JS-safe microseconds as a floor if a previous revision was lost.
	return max(m.ReadStateRevision()+1, uint64(time.Now().UnixMicro()))
}

func (m *Manager) publishStateRevisionLocked(rev uint64) uint64 {
	if m == nil || m.Paths == nil {
		return 0
	}
	next := m.observeRevision(rev)
	p := filepath.Join(m.Paths.AccountsDir(), stateRevisionFileName)
	if err := config.EnsureDir(m.Paths.AccountsDir(), 0o700); err != nil {
		config.DefaultLogger().Log("WARN", "accounts", "create state revision directory: %v", err)
		return next
	}
	if err := config.AtomicWriteFile(p, []byte(strconv.FormatUint(next, 10)), 0o600); err != nil {
		config.DefaultLogger().Log("WARN", "accounts", "persist state revision: %v", err)
	}
	return next
}

func (m *Manager) bumpStateRevisionLocked() uint64 {
	if m == nil || m.Paths == nil {
		return 0
	}
	return m.publishStateRevisionLocked(m.nextStateRevisionLocked())
}

func (m *Manager) readPreferredActiveProfile() string {
	if m == nil || m.Paths == nil {
		return ""
	}
	p := filepath.Join(m.Paths.AccountsDir(), activeProfileFileName)
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(raw))
	if ValidateProfileName(name) != nil {
		return ""
	}
	return name
}

func (m *Manager) writePreferredActiveProfile(name string) error {
	if m == nil || m.Paths == nil {
		return nil
	}
	if err := ValidateProfileName(name); err != nil {
		return err
	}
	if err := config.EnsureDir(m.Paths.AccountsDir(), 0o700); err != nil {
		return err
	}
	p := filepath.Join(m.Paths.AccountsDir(), activeProfileFileName)
	return config.AtomicWriteFile(p, []byte(name), 0o600)
}

func (m *Manager) clearPreferredActiveProfile() error {
	if m == nil || m.Paths == nil {
		return nil
	}
	p := filepath.Join(m.Paths.AccountsDir(), activeProfileFileName)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// switchLoginExpired checks the already filtered credentials. An independent
// CLI grant cannot renew an expired desktop login.
func switchLoginExpired(st LiveState, now time.Time) bool {
	expired := func(raw string) bool {
		inner := unwrapTokenObject(DecodeTokenPayload(raw))
		if strVal(inner, "refresh_token", "refreshToken") != "" || strVal(inner, "access_token", "accessToken") == "" {
			return false
		}
		exp, ok := parseTokenExpiry(inner)
		return ok && !exp.After(now)
	}
	if HasUsableToken(st.UnifiedKeyring) {
		return expired(st.UnifiedKeyring)
	}
	desktop := hasDesktopLogin(st)
	found := false
	for _, candidate := range collectTokenCandidates(st) {
		if desktop && candidate.src.kind != "keyring" && candidate.src.kind != "db" && !(candidate.src.kind == "file" && candidate.src.key == "standaloneToken") {
			continue
		}
		if !expired(candidate.src.raw) {
			return false
		}
		found = true
	}
	return found
}

// collectSupersededFPs compares before and after states and records any refresh
// token fingerprints present in before that were replaced in after.
func collectSupersededFPs(before, after LiveState) []string {
	afterFPs := make(map[string]bool)
	for _, fp := range extractRefreshTokenFPs(after) {
		afterFPs[fp] = true
	}
	var superseded []string
	for _, fp := range extractRefreshTokenFPs(before) {
		if !afterFPs[fp] {
			superseded = append(superseded, fp)
		}
	}
	return superseded
}
