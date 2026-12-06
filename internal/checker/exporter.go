package checker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// ExportXrayJSON exports a single link as a formatted Xray JSON config.
func ExportXrayJSON(link, baseText string, profile *AntiDpiProfile, flavor string) (string, error) {
	_, _, direct, outs, stopFrag, err := BuildTunnelOutbounds(context.Background(), link, baseText, profile)
	if stopFrag != nil {
		defer stopFrag()
	}
	if err != nil {
		return "", err
	}
	if direct != "" {
		return "", fmt.Errorf("cannot export direct proxy %q as xray JSON", flavor)
	}
	cfg := BuildManagedXrayConfig(outs, 10808, "")
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

// ExportResults exports scan results in links, base64, json, or xray format.
func ExportResults(results []ConfigResult, fmtName, baseText string, profile *AntiDpiProfile, flavor string, onlyOK bool) (string, error) {
	var filtered []ConfigResult
	for _, r := range results {
		if onlyOK && r.Status != "ok" {
			continue
		}
		filtered = append(filtered, r)
	}
	switch strings.ToLower(strings.TrimSpace(fmtName)) {
	case "links", "":
		var lines []string
		for _, r := range filtered {
			lines = append(lines, r.Link)
		}
		return strings.Join(lines, "\n"), nil
	case "base64":
		var lines []string
		for _, r := range filtered {
			lines = append(lines, r.Link)
		}
		return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n"))), nil
	case "json":
		b, err := json.MarshalIndent(filtered, "", "  ")
		return string(b), err
	case "xray":
		if len(filtered) == 0 {
			return "", fmt.Errorf("no results to export")
		}
		return ExportXrayJSON(filtered[0].Link, baseText, profile, flavor)
	default:
		return "", fmt.Errorf("unsupported export format %q", fmtName)
	}
}
