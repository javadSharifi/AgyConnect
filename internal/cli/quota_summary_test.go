package cli

import (
	"strings"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
)

func TestCompactQuotaWarnsOnCachedResult(t *testing.T) {
	q := &accounts.QuotaSnapshot{RefreshError: "timeout", Groups: []accounts.QuotaGroup{{ID: "gemini", Buckets: []accounts.QuotaBucket{{RemainingPercent: 66}}}}}
	got := formatCompactQuota(q)
	if !strings.Contains(got, "66%") || !strings.Contains(got, "cached") {
		t.Fatalf("missing cached quota warning: %q", got)
	}
}

func TestCompactQuotaAndScoreIgnoreSyntheticBuckets(t *testing.T) {
	q := &accounts.QuotaSnapshot{
		Groups: []accounts.QuotaGroup{{
			ID: "third_party",
			Buckets: []accounts.QuotaBucket{{
				ID:               "3p-weekly",
				Window:           "weekly",
				RemainingPercent: 100,
				Synthetic:        true,
			}},
		}},
		UnavailablePools: []string{"third_party"},
	}
	got := formatCompactQuota(q)
	if strings.Contains(got, "100%") {
		t.Fatalf("synthetic 100%% must not be shown in CLI quota: %q", got)
	}
	if !strings.Contains(got, "C/G ?") {
		t.Fatalf("expected unavailable pool marker 'C/G ?', got %q", got)
	}
	if ok, _, _ := accountCreditScore(q); ok {
		t.Fatal("account with only synthetic weekly bucket must not be eligible for auto-switch")
	}
}

func TestCompactQuotaSpecificErrorWithoutCache(t *testing.T) {
	for label, q := range map[string]*accounts.QuotaSnapshot{
		"identity conflict": {Error: "conflict", IdentityConflict: true},
		"deferred":          {Error: "deferred", RefreshDeferred: true},
	} {
		if got := formatCompactQuota(q); !strings.Contains(got, label) {
			t.Errorf("want %q, got %q", label, got)
		}
	}
}

func TestAccountCreditScoreSkipsIdentityConflict(t *testing.T) {
	q := &accounts.QuotaSnapshot{IdentityConflict: true, Cached: true, RefreshError: "conflict", Groups: []accounts.QuotaGroup{{Buckets: []accounts.QuotaBucket{{Window: "weekly", RemainingPercent: 90}}}}}
	if ok, _, _ := accountCreditScore(q); ok {
		t.Error("conflicted cache eligible for best account")
	}
}
