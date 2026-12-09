package checker

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// DecodeBase64 decodes standard or URL-safe base64 with lenient padding.
func DecodeBase64(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	clean = strings.TrimRight(clean, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(clean); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 payload")
}

// ParseLink parses a direct proxy URL or V2Ray share link (vless, vmess, trojan, ss).
func ParseLink(link string) (name string, outbound map[string]any, directProxy string, err error) {
	raw := strings.TrimSpace(link)
	if raw == "" {
		return "", nil, "", fmt.Errorf("empty link")
	}
	lower := strings.ToLower(raw)
	for _, pfx := range []string{"http://", "https://", "socks5://", "socks5h://", "socks4://", "socks4a://"} {
		if strings.HasPrefix(lower, pfx) {
			cfg, pErr := netutil.ParseProxyURL(raw)
			if pErr != nil {
				return "", nil, "", pErr
			}
			label := cfg.RedactedString()
			if u, uErr := url.Parse(raw); uErr == nil && u.Fragment != "" {
				label = u.Fragment
			}
			return label, nil, raw, nil
		}
	}

	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(raw)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(raw)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(raw)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(raw)
	default:
		return "", nil, "", fmt.Errorf("unsupported link scheme")
	}
}

func parseVLESS(raw string) (string, map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, "", err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil || u.Hostname() == "" {
		return "", nil, "", fmt.Errorf("invalid vless host/port")
	}
	id := u.User.Username()
	if id == "" {
		return "", nil, "", fmt.Errorf("vless missing uuid")
	}
	q := u.Query()
	enc := q.Get("encryption")
	if enc == "" {
		enc = "none"
	}
	out := map[string]any{
		"protocol": "vless",
		"settings": map[string]any{
			"address":    u.Hostname(),
			"port":       port,
			"id":         id,
			"encryption": enc,
			"flow":       q.Get("flow"),
		},
		"streamSettings": buildStreamSettings(q, u.Hostname()),
	}
	return pickLabel(u.Fragment, u.Hostname(), port), out, "", nil
}

func parseTrojan(raw string) (string, map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, "", err
	}
	port, err := parsePortOrDefault(u.Port(), 443)
	if err != nil || u.Hostname() == "" {
		return "", nil, "", fmt.Errorf("invalid trojan host/port")
	}
	pw := u.User.Username()
	if pass, hasPass := u.User.Password(); hasPass {
		pw = pw + ":" + pass
	}
	if pw == "" {
		return "", nil, "", fmt.Errorf("trojan missing password")
	}
	q := u.Query()
	if q.Get("security") == "" {
		q.Set("security", "tls")
	}
	out := map[string]any{
		"protocol": "trojan",
		"settings": map[string]any{
			"address":  u.Hostname(),
			"port":     port,
			"password": pw,
		},
		"streamSettings": buildStreamSettings(q, u.Hostname()),
	}
	return pickLabel(u.Fragment, u.Hostname(), port), out, "", nil
}

func parseVMess(raw string) (string, map[string]any, string, error) {
	b64 := strings.TrimPrefix(raw, "vmess://")
	if idx := strings.IndexByte(b64, '#'); idx >= 0 {
		b64 = b64[:idx]
	}
	dec, err := DecodeBase64(b64)
	if err != nil {
		return "", nil, "", fmt.Errorf("vmess decode: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(dec, &m); err != nil {
		return "", nil, "", fmt.Errorf("vmess json: %w", err)
	}
	host, _ := m["add"].(string)
	id, _ := m["id"].(string)
	port := anyToInt(m["port"])
	if host == "" || id == "" || port <= 0 {
		return "", nil, "", fmt.Errorf("vmess missing required fields")
	}
	q := url.Values{}
	if netType, _ := m["net"].(string); netType != "" {
		q.Set("type", netType)
	}
	if tlsVal, _ := m["tls"].(string); tlsVal == "tls" {
		q.Set("security", "tls")
	}
	for _, k := range []string{"sni", "host", "path", "fp", "alpn"} {
		if v, _ := m[k].(string); v != "" {
			q.Set(k, v)
		}
	}
	settings := map[string]any{
		"address": host,
		"port":    port,
		"id":      id,
		"alterId": anyToInt(m["aid"]),
	}
	if scy, _ := m["scy"].(string); scy != "" {
		settings["security"] = scy
	}
	out := map[string]any{
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": buildStreamSettings(q, host),
	}
	ps, _ := m["ps"].(string)
	return pickLabel(ps, host, port), out, "", nil
}

func parseShadowsocks(raw string) (string, map[string]any, string, error) {
	rest := strings.TrimPrefix(raw, "ss://")
	var frag string
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		frag, _ = url.QueryUnescape(rest[idx+1:])
		rest = rest[:idx]
	}
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery := rest[idx+1:]
		if q, qErr := url.ParseQuery(rawQuery); qErr == nil {
			if plugin := strings.TrimSpace(q.Get("plugin")); plugin != "" {
				return "", nil, "", fmt.Errorf("shadowsocks SIP003 plugin %q is not supported", plugin)
			}
		}
		rest = rest[:idx]
	}

	var method, password, host string
	var port int
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		userPart := rest[:at]
		hostPart := rest[at+1:]
		if dec, err := DecodeBase64(userPart); err == nil && strings.Contains(string(dec), ":") {
			userPart = string(dec)
		}
		colon := strings.IndexByte(userPart, ':')
		if colon < 0 {
			return "", nil, "", fmt.Errorf("invalid ss userinfo")
		}
		method, password = userPart[:colon], userPart[colon+1:]
		h, pStr, err := net.SplitHostPort(hostPart)
		if err != nil {
			return "", nil, "", fmt.Errorf("invalid ss host:port")
		}
		port, err = parsePortOrDefault(pStr, 0)
		if err != nil || port <= 0 {
			return "", nil, "", fmt.Errorf("invalid ss port")
		}
		host = h
	} else {
		dec, err := DecodeBase64(rest)
		if err != nil {
			return "", nil, "", fmt.Errorf("ss base64 decode: %w", err)
		}
		u, err := url.Parse("ss://" + string(dec))
		if err != nil || u.User == nil {
			return "", nil, "", fmt.Errorf("invalid ss payload")
		}
		method = u.User.Username()
		password, _ = u.User.Password()
		host = u.Hostname()
		port, err = parsePortOrDefault(u.Port(), 0)
		if err != nil || port <= 0 || host == "" {
			return "", nil, "", fmt.Errorf("invalid ss host/port")
		}
	}

	out := map[string]any{
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"address":  host,
			"port":     port,
			"method":   method,
			"password": password,
		},
	}
	return pickLabel(frag, host, port), out, "", nil
}

func buildStreamSettings(q url.Values, defaultHost string) map[string]any {
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = "tcp"
	}
	ss := map[string]any{"network": netType}
	host := q.Get("host")
	path := q.Get("path")

	switch netType {
	case "ws":
		ws := map[string]any{"path": path}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		ss["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{"path": path}
		if host != "" {
			hu["host"] = host
		}
		ss["httpupgradeSettings"] = hu
	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		xh := map[string]any{"path": path}
		if host != "" {
			xh["host"] = host
		}
		ss["xhttpSettings"] = xh
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName")}
	}

	sec := strings.ToLower(q.Get("security"))
	if sec == "" {
		sec = "none"
	}
	ss["security"] = sec
	sni := q.Get("sni")
	if sni == "" {
		if host != "" {
			sni = host
		} else {
			sni = defaultHost
		}
	}
	switch sec {
	case "tls":
		tlsCfg := map[string]any{"serverName": sni}
		if fp := q.Get("fp"); fp != "" {
			tlsCfg["fingerprint"] = fp
		}
		if alpn := q.Get("alpn"); alpn != "" {
			tlsCfg["alpn"] = strings.Split(alpn, ",")
		}
		ss["tlsSettings"] = tlsCfg
	case "reality":
		fp := q.Get("fp")
		if fp == "" {
			fp = "chrome"
		}
		ss["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
			"spiderX":     q.Get("spx"),
		}
	}

	if fm := strings.TrimSpace(q.Get("finalmask")); fm != "" {
		var parsed map[string]any
		if json.Unmarshal([]byte(fm), &parsed) == nil && parsed != nil {
			ss["finalmask"] = parsed
		}
	}
	return ss
}

func parsePortOrDefault(portStr string, def int) (int, error) {
	if portStr == "" {
		return def, nil
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return p, nil
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func pickLabel(frag, host string, port int) string {
	if frag != "" {
		if unesc, err := url.QueryUnescape(frag); err == nil && unesc != "" {
			return unesc
		}
		return frag
	}
	return fmt.Sprintf("%s:%d", host, port)
}
