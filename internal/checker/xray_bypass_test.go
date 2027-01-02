package checker

import (
	"slices"
	"testing"
)

func TestBuildManagedXrayConfigWithBypass(t *testing.T) {
	outbounds := []map[string]any{
		{"tag": "proxy", "protocol": "vless", "settings": map[string]any{}},
	}

	// Default config stays AsIs with no bypass rules.
	plain := BuildManagedXrayConfig(outbounds, 10808, "")
	plainRouting := plain["routing"].(map[string]any)
	if plainRouting["domainStrategy"] != "AsIs" {
		t.Fatalf("expected default domainStrategy AsIs, got %v", plainRouting["domainStrategy"])
	}
	if got := len(plainRouting["rules"].([]any)); got != 3 {
		t.Fatalf("expected 3 default routing rules, got %d", got)
	}

	// Bypass config switches to IPIfNonMatch, pins critical hosts to proxy, keeps .local direct,
	// and appends direct domain/IP rules strictly after the pinned proxy rule.
	cfg := BuildManagedXrayConfigWithBypass(
		outbounds,
		10808,
		"",
		[]string{"ext:ir-geosite.dat:ir"},
		[]string{"ext:ir-geoip.dat:ir"},
	)
	routing := cfg["routing"].(map[string]any)
	if routing["domainStrategy"] != "IPIfNonMatch" {
		t.Fatalf("expected IPIfNonMatch with bypass rules, got %v", routing["domainStrategy"])
	}
	rules := routing["rules"].([]any)
	if len(rules) != 7 {
		t.Fatalf("expected 7 routing rules, got %d", len(rules))
	}
	pinnedRule := rules[3].(map[string]any)
	if pinnedRule["outboundTag"] != "proxy" {
		t.Fatalf("expected pinned rule at index 3 to target proxy, got %v", pinnedRule)
	}
	pinnedDomains := pinnedRule["domain"].([]string)
	for _, want := range []string{
		"domain:cloudcode-pa.googleapis.com",
		"domain:daily-cloudcode-pa.googleapis.com",
		"domain:daily-cloudcode-pa.sandbox.googleapis.com",
		"domain:" + AntigravitySupportHosts[0],
		"domain:" + GeminiAndAIStudioHosts[0],
	} {
		if !slices.Contains(pinnedDomains, want) {
			t.Fatalf("expected pinned proxy rule to contain %q", want)
		}
	}
	localRule := rules[4].(map[string]any)
	if localRule["outboundTag"] != "direct" || !slices.Equal(localRule["domain"].([]string), []string{"domain:local"}) {
		t.Fatalf("expected domain:local direct rule at index 4, got %v", localRule)
	}
	domRule := rules[5].(map[string]any)
	ipRule := rules[6].(map[string]any)
	if domRule["outboundTag"] != "direct" || ipRule["outboundTag"] != "direct" {
		t.Fatalf("expected bypass rules to target direct, got %v and %v", domRule, ipRule)
	}
}
