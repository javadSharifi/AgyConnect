package cli

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var ansiCSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)

func stripANSI(s string) string {
	return ansiCSIRe.ReplaceAllString(s, "")
}

func TestRenderDashboardAlignment(t *testing.T) {
	cases := []struct {
		name string
		st   dashboardState
	}{
		{
			name: "connected_and_signed_in",
			st: dashboardState{
				Version:      "2.1.0",
				WebURL:       "http://127.0.0.1:8990/?token=0123456789abcdef0123456789abcdef",
				WebPort:      "8990",
				ProxyPort:    8899,
				ProxyHealthy: true,
				SysProxyOn:   true,
				VPNStatus:    "connected",
				VPNServer:    "Germany-CDN-01",
				VPNProtocol:  "vless",
				SignedIn:     true,
				AccountEmail: "user@example.com",
				AccountName:  "Work",
				Uptime:       3*time.Hour + 14*time.Minute + 5*time.Second,
				Notice:       "Browser opened · Press [O] anytime if you closed the tab",
				NoticeKind:   "ok",
			},
		},
		{
			name: "stopped_and_long_fields",
			st: dashboardState{
				Version:      "2.0.0-dev",
				WebURL:       "http://127.0.0.1:54321/?token=very_long_token_value_that_must_truncate_cleanly_without_breaking_box",
				WebPort:      "54321",
				ProxyPort:    0,
				ProxyHealthy: false,
				SysProxyOn:   false,
				VPNStatus:    "disconnected",
				SignedIn:     false,
				Uptime:       42 * time.Second,
				Notice:       "A very long notice message that should also truncate cleanly inside the footer bar",
				NoticeKind:   "warn",
			},
		},
	}

	wantWidth := dashInnerWidth + 4 // "  " + "│" + inner + "│"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderDashboard(tc.st)
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			for i, raw := range lines {
				plain := stripANSI(raw)
				if plain == "" {
					continue
				}
				if got := displayWidth(plain); got != wantWidth {
					t.Errorf("line %d width = %d, want %d: %q", i, got, wantWidth, plain)
				}
			}
		})
	}
}

func TestDashboardHelpers(t *testing.T) {
	if got := extractPort("http://127.0.0.1:8990/?token=abc"); got != "8990" {
		t.Fatalf("extractPort = %q, want 8990", got)
	}
	if got := formatDuration(2*time.Hour + 5*time.Minute + 9*time.Second); got != "02:05:09" {
		t.Fatalf("formatDuration = %q, want 02:05:09", got)
	}
	if got := truncatePlain("hello world", 5); got != "hell…" {
		t.Fatalf("truncatePlain = %q, want hell…", got)
	}
	if got := truncatePlain("ok", 5); got != "ok" {
		t.Fatalf("truncatePlain = %q, want ok", got)
	}
}

func TestEscKeyFilter_IgnoresFunctionAndArrowKeys(t *testing.T) {
	var f escKeyFilter
	inputs := []byte("\x1bOQ\x1bOP\x1bOR\x1bOC\x1b[15~r")
	var emitted []byte
	for _, b := range inputs {
		if k, ok := f.feed(b); ok {
			emitted = append(emitted, k)
		}
	}
	if string(emitted) != "r" {
		t.Fatalf("escKeyFilter emitted %q, want \"r\"", string(emitted))
	}
}
