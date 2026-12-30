package netutil

import "strings"

var googleAndAIDomainSuffixes = []string{
	"googleapis.com",
	"google.com",
	"gstatic.com",
	"gemini.google",
	"ai.studio",
	"ai.google.dev",
	"generativeai.google",
	"notebooklm.google",
	"jules.google",
	"deepmind.com",
	"deepmind.google",
	"labs.google",
	"flowmusic.google",
}

// googleAndAIExactHosts lists exact supporting hostnames (avoiding overly broad wildcard matches).
var googleAndAIExactHosts = map[string]bool{
	"flowmusic.app":       true,
	"www.flowmusic.app":   true,
	"sb.flowmusic.app":    true,
	"media.flowmusic.app": true,
	"producer.ai":         true,
	"www.producer.ai":     true,
}

// IsGoogleOrCloudCodeHost reports whether host belongs to Google, CloudCode,
// or supporting Gemini/AI domains routed through AgyConnect.
func IsGoogleOrCloudCodeHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if googleAndAIExactHosts[h] {
		return true
	}
	for _, domain := range googleAndAIDomainSuffixes {
		if h == domain || strings.HasSuffix(h, "."+domain) {
			return true
		}
	}
	return false
}
