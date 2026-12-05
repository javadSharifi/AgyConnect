package checker

import (
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
)

// ParseCleanIPToken parses an IP or IP:port token.
func ParseCleanIPToken(tok string) (string, int, bool) {
	s := strings.TrimSpace(tok)
	if s == "" {
		return "", 0, false
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), 443, true
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return ip.String(), port, true
}

// ExtractLinks extracts, optionally base64-decodes, deduplicates, and optionally shuffles links.
func ExtractLinks(raw string, shuffle bool, allowBareIPs bool) []string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil
	}
	if !strings.Contains(text, "://") && !strings.ContainsAny(text, "\r\n") {
		if dec, err := DecodeBase64(text); err == nil {
			text = string(dec)
		}
	}

	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, ";") {
			continue
		}
		if allowBareIPs {
			if _, _, ok := ParseCleanIPToken(l); ok {
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
				continue
			}
		}
		if !strings.Contains(l, "://") {
			continue
		}
		key := l
		if idx := strings.IndexByte(l, '#'); idx >= 0 {
			key = l[:idx]
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, l)
		}
	}
	if shuffle && len(out) > 1 {
		rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	}
	return out
}
