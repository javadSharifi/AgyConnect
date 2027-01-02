package accounts

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActiveQuotaUsesSavedAccessWithoutChangingDesktop(t *testing.T) {
	for _, mode := range []string{"named", "current", "all", "unauthorized", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			kr := &memKeyring{available: true}
			m, _, _ := setupTestEnv(t, kr)
			ctx := context.Background()
			const fresh = `{"email":"a@example.com","access_token":"saved-access","refresh_token":"a","expiry":"2099-01-01T00:00:00Z"}`
			if err := kr.Write(fresh); err != nil {
				t.Fatal(err)
			}
			p, err := m.SaveCurrentAccount(ctx, "a")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "foreign" {
				p.State.Keyring = `{"email":"b@example.com","access_token":"foreign","refresh_token":"b","expiry":"2099-01-01T00:00:00Z"}`
				if err := m.saveProfile(p); err != nil {
					t.Fatal(err)
				}
			}
			live := `{"email":"a@example.com","access_token":"desktop","refresh_token":"a","expiry":"2000-01-01T00:00:00Z"}`
			if mode == "unauthorized" {
				live = strings.Replace(live, "2000", "2098", 1)
			}
			if err := kr.Write(live); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "foreign" || r.URL.Path == "/oauth" {
					t.Error("unexpected foreign or OAuth request")
					w.WriteHeader(400)
					return
				}
				if mode == "unauthorized" && r.Header.Get("Authorization") == "Bearer desktop" {
					w.WriteHeader(401)
					return
				}
				if r.Header.Get("Authorization") != "Bearer saved-access" {
					t.Error("used an expired or unrelated token")
					w.WriteHeader(401)
					return
				}
				var writeErr error
				switch {
				case strings.HasSuffix(r.URL.Path, "loadCodeAssist"):
					_, writeErr = io.WriteString(w, `{"cloudaicompanionProject":"proj"}`)
				case strings.HasSuffix(r.URL.Path, "retrieveUserQuotaSummary"):
					_, writeErr = io.WriteString(w, `{"groups":[{"buckets":[{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.62}]}]}`)
				default:
					_, writeErr = io.WriteString(w, `{}`)
				}
				if writeErr != nil {
					t.Errorf("write response: %v", writeErr)
				}
			}))
			defer srv.Close()
			client := &QuotaClient{HTTP: srv.Client(), CloudCodeURL: srv.URL + "/cloud:", GCPCloudURL: srv.URL + "/cloud:", OAuthURL: srv.URL + "/oauth", DisableLocalOAuthDiscovery: true}
			var q *QuotaSnapshot
			switch mode {
			case "all":
				_, list, e := m.RefreshAllQuotas(ctx, client)
				if e != nil || len(list) != 1 {
					t.Fatalf("bulk result %d %v", len(list), e)
				}
				q = list[0].Quota
			case "current":
				q, err = m.RefreshAccountQuota(ctx, client, "")
			default:
				q, err = m.RefreshAccountQuota(ctx, client, "a")
			}
			if err != nil || q == nil {
				t.Fatalf("refresh failed: %v", err)
			}
			if mode == "foreign" {
				if !q.RefreshDeferred || len(q.Groups) > 0 {
					t.Errorf("foreign token should not be used: %+v", q)
				}
				return
			}
			if q.Error != "" || len(q.Groups) != 1 || len(q.Groups[0].Buckets) != 1 || q.Groups[0].Buckets[0].RemainingPercent != 62 {
				t.Fatalf("expected live 62%% from same-account saved access: %+v", q)
			}
			if got, _ := kr.Read(); got != live || m.App.(*mockApp).quits != 0 {
				t.Fatal("read-only quota interrupted desktop")
			}
			saved, e := m.loadProfile("a")
			if e != nil || saved.State.Keyring != fresh || saved.Quota == nil || saved.Quota.Cached {
				t.Fatal("did not preserve the saved grant and fresh quota")
			}
		})
	}
}
