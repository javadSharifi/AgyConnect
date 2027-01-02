package accounts

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEdgeExpiredDesktopValidCLI(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("b@example.com", "fake")}
	m, _, _ := setupTestEnv(t, kr)
	st := LiveState{Keyring: `{"email":"a@example.com","access_token":"expired","expiry":"2020-01-01T00:00:00Z"}`, Files: map[string]string{"cliToken": makeCredJSON("a@example.com", "independent-cli")}}
	if e := m.saveProfile(&Profile{Name: "a", Email: "a@example.com", Fingerprint: stateFingerprint(st), State: st}); e != nil {
		t.Fatal(e)
	}
	before := kr.secret
	_, err := m.SwitchAccount(context.Background(), "a", true, false)
	if err == nil || kr.secret != before || m.App.(*mockApp).quits != 0 {
		t.Error("expired desktop with independent CLI grant reported verified")
	}
}

func TestEdgeUnknownSecondaryInstall(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("c@example.com", "rtc")}
	m, _, _ := setupTestEnv(t, kr)
	st := LiveState{Keyring: makeCredJSON("a@example.com", "rta"), Files: map[string]string{"cliToken": `{"refresh_token":"unattributed-b"}`}}
	if e := m.saveProfile(&Profile{Name: "a", Email: "a@example.com", Fingerprint: stateFingerprint(st), State: st}); e != nil {
		t.Fatal(e)
	}
	res, err := m.SwitchAccount(context.Background(), "a", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.PostLaunchVerified || m.CaptureLiveState().Files["cliToken"] != "" {
		t.Error("unattributed secondary grant installed with verified status")
	}
}

func TestEdgeSoleWrongToken(t *testing.T) {
	kr := &memKeyring{available: true, secret: makeCredJSON("c@example.com", "rtc")}
	m, _, _ := setupTestEnv(t, kr)
	st := LiveState{Files: map[string]string{"cliToken": `{"access_token":"tok-b","refresh_token":"rt-b","expiry":"2099-01-01T00:00:00Z"}`}, AppStorage: map[string]map[string]any{"Antigravity": {"agy.onboarding.lastLoginUsername": "b@example.com"}}}
	if e := m.saveProfile(&Profile{Name: "a", Email: "a@example.com", Fingerprint: sha256Hex("rt-a"), State: st}); e != nil {
		t.Fatal(e)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tok-b" {
			t.Errorf("used B token for A at %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"cloudaicompanionProject":"proj-b","groups":[{"buckets":[{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.95,"resetTime":"2099-01-01T00:00:00Z"}]}]}`)
	}))
	defer s.Close()
	q, err := m.RefreshAccountQuota(context.Background(), &QuotaClient{HTTP: s.Client(), CloudCodeURL: s.URL + "/v1internal:", GCPCloudURL: s.URL + "/v1internal:", OAuthURL: s.URL + "/oauth", DisableLocalOAuthDiscovery: true}, "a")
	if err == nil && (q == nil || q.Error == "" || len(q.Groups) > 0) {
		t.Errorf("expected error and no quota groups for profile A, got %+v", q)
	}
}

func TestEdgeAmbiguousOwnership(t *testing.T) {
	raw := `{"refresh_token":"shared"}`
	fp := TokenFingerprint(raw)
	owners := knownTokenOwnerMap([]*Profile{{Email: "a@example.com", Fingerprint: fp}, {Email: "b@example.com", Fingerprint: fp}})
	if isTokenOwnerMatch(raw, "a@example.com", fp, owners) {
		t.Fatal("ambiguous token accepted via primary fingerprint")
	}
}

func TestEdgeSoleMismatchedFingerprint(t *testing.T) {
	raw := `{"refresh_token":"foreign"}`
	p := &Profile{Email: "a@example.com", Fingerprint: sha256Hex("own"), State: LiveState{Keyring: raw}}
	if isTokenOwnerMatch(raw, p.Email, p.Fingerprint, knownTokenOwnerMap([]*Profile{p})) {
		t.Fatal("mismatched token attributed to profile")
	}
}

func TestEdgeLegacySecondaryOnly(t *testing.T) {
	raw := `{"refresh_token":"unattributed"}`
	p := &Profile{Email: "a@example.com", State: LiveState{Files: map[string]string{"cliToken": raw}}}
	if isTokenOwnerMatch(raw, p.Email, p.Fingerprint, knownTokenOwnerMap([]*Profile{p})) {
		t.Fatal("unverified CLI-only grant attributed to desktop profile")
	}
}

func TestEdgeLegacyConflictingEmail(t *testing.T) {
	raw := `{"refresh_token":"unattributed"}`
	p := &Profile{Email: "a@example.com", State: LiveState{Keyring: raw, AppStorage: map[string]map[string]any{"Antigravity": {"agy.onboarding.lastLoginUsername": "b@example.com"}}}}
	if isTokenOwnerMatch(raw, p.Email, p.Fingerprint, knownTokenOwnerMap([]*Profile{p})) {
		t.Fatal("conflicting legacy account accepted")
	}
}
