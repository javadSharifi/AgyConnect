package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
)

// ParseBase parses a share link, full Xray JSON, single outbound, or outbounds array.
func ParseBase(text string) (*BaseConfig, error) {
	s := strings.TrimSpace(text)
	if s == "" {
		return nil, fmt.Errorf("empty base config")
	}
	if strings.Contains(s, "://") && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		name, out, _, err := ParseLink(s)
		if err != nil {
			return nil, err
		}
		if out == nil {
			return nil, fmt.Errorf("base config must be a V2Ray link or JSON")
		}
		return &BaseConfig{Label: name, Outbounds: []map[string]any{out}}, nil
	}

	var obj map[string]any
	if json.Unmarshal([]byte(s), &obj) == nil && obj != nil {
		if rawOuts, ok := obj["outbounds"].([]any); ok {
			outs := sliceToMaps(rawOuts)
			if len(outs) == 0 {
				return nil, fmt.Errorf("base JSON has empty outbounds")
			}
			return &BaseConfig{Label: "xray-json", Outbounds: outs}, nil
		}
		if _, ok := obj["protocol"]; ok {
			return &BaseConfig{Label: "outbound", Outbounds: []map[string]any{obj}}, nil
		}
	}

	var arr []map[string]any
	if json.Unmarshal([]byte(s), &arr) == nil && len(arr) > 0 {
		return &BaseConfig{Label: "outbounds", Outbounds: arr}, nil
	}
	return nil, fmt.Errorf("unrecognized base config format")
}

// ChainOutbounds chains freeOutbound through base's entry outbound using dialerProxy.
func ChainOutbounds(base *BaseConfig, freeOutbound map[string]any) []map[string]any {
	freeClone := cloneMap(freeOutbound)
	if base == nil || len(base.Outbounds) == 0 {
		return []map[string]any{freeClone}
	}
	baseOuts := make([]map[string]any, len(base.Outbounds))
	for i, o := range base.Outbounds {
		baseOuts[i] = cloneMap(o)
	}
	entryTag, _ := baseOuts[0]["tag"].(string)
	if entryTag == "" {
		entryTag = "base-entry"
		baseOuts[0]["tag"] = entryTag
	}

	ss, _ := freeClone["streamSettings"].(map[string]any)
	if ss == nil {
		ss = make(map[string]any)
		freeClone["streamSettings"] = ss
	}
	sockopt, _ := ss["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = make(map[string]any)
		ss["sockopt"] = sockopt
	}
	sockopt["dialerProxy"] = entryTag
	if _, hasTag := freeClone["tag"]; !hasTag {
		freeClone["tag"] = "proxy"
	}
	return append([]map[string]any{freeClone}, baseOuts...)
}

// ToClassic converts flat outbound settings into classic vnext/servers layout.
func ToClassic(outbound map[string]any) map[string]any {
	out := cloneMap(outbound)
	proto, _ := out["protocol"].(string)
	settings, _ := out["settings"].(map[string]any)
	if settings == nil {
		return out
	}

	addr, _ := settings["address"].(string)
	port := anyToInt(settings["port"])
	if addr == "" || port <= 0 {
		return out
	}

	switch proto {
	case "vless", "vmess":
		if _, has := settings["vnext"]; has {
			return out
		}
		user := map[string]any{"id": settings["id"]}
		if proto == "vless" {
			enc, _ := settings["encryption"].(string)
			if enc == "" {
				enc = "none"
			}
			user["encryption"] = enc
			if flow, _ := settings["flow"].(string); flow != "" {
				user["flow"] = flow
			}
		} else {
			user["alterId"] = anyToInt(settings["alterId"])
		}
		out["settings"] = map[string]any{
			"vnext": []any{map[string]any{
				"address": addr,
				"port":    port,
				"users":   []any{user},
			}},
		}
	case "trojan", "shadowsocks":
		if _, has := settings["servers"]; has {
			return out
		}
		srv := map[string]any{
			"address":  addr,
			"port":     port,
			"password": settings["password"],
		}
		if proto == "shadowsocks" {
			srv["method"] = settings["method"]
		}
		out["settings"] = map[string]any{
			"servers": []any{srv},
		}
	}
	return out
}

// SetAddr updates outbound address/port while preserving original domain in TLS SNI / transport host.
func SetAddr(outbound map[string]any, addr string, port int) {
	settings, _ := outbound["settings"].(map[string]any)
	if settings == nil {
		return
	}
	origAddr, _ := settings["address"].(string)
	if origAddr != "" && net.ParseIP(origAddr) == nil {
		ss, _ := outbound["streamSettings"].(map[string]any)
		if ss != nil {
			if tlsCfg, _ := ss["tlsSettings"].(map[string]any); tlsCfg != nil {
				if sni, _ := tlsCfg["serverName"].(string); sni == "" {
					tlsCfg["serverName"] = origAddr
				}
			}
		}
	}
	settings["address"] = addr
	if port > 0 {
		settings["port"] = port
	}
}

// ExtractProfile parses an AntiDpiProfile from JSON or a base64/link finalmask.
func ExtractProfile(text string) (*AntiDpiProfile, error) {
	s := strings.TrimSpace(text)
	if s == "" {
		return nil, fmt.Errorf("empty anti-dpi profile")
	}
	var p AntiDpiProfile
	if err := json.Unmarshal([]byte(s), &p); err == nil {
		return &p, nil
	}
	return nil, fmt.Errorf("invalid anti-dpi profile JSON")
}

// ApplyProfile applies AntiDpiProfile overrides to outbounds.
func ApplyProfile(entries []map[string]any, profile *AntiDpiProfile) error {
	if profile == nil {
		return nil
	}
	for _, out := range entries {
		ss, _ := out["streamSettings"].(map[string]any)
		if ss == nil {
			continue
		}
		if profile.Finalmask != nil {
			ss["finalmask"] = cloneMap(profile.Finalmask)
		}
		if tlsCfg, _ := ss["tlsSettings"].(map[string]any); tlsCfg != nil {
			if profile.Fingerprint != "" {
				tlsCfg["fingerprint"] = profile.Fingerprint
			}
			if len(profile.ALPN) > 0 {
				tlsCfg["alpn"] = append([]string(nil), profile.ALPN...)
			}
			if profile.CipherSuites != "" {
				tlsCfg["cipherSuites"] = profile.CipherSuites
			}
		}
	}
	return nil
}

// PrepareBase clones base, applies profile, and starts FragProxy if entry has finalmask.
func PrepareBase(ctx context.Context, base *BaseConfig, profile *AntiDpiProfile) (*BaseConfig, func(), error) {
	if base == nil {
		return nil, func() {}, nil
	}
	cloned := &BaseConfig{
		Label:     base.Label,
		Outbounds: make([]map[string]any, len(base.Outbounds)),
	}
	for i, o := range base.Outbounds {
		cloned.Outbounds[i] = cloneMap(o)
	}
	if err := ApplyProfile(cloned.Outbounds, profile); err != nil {
		return nil, func() {}, err
	}

	var stoppers []func()
	cleanup := func() {
		for _, fn := range stoppers {
			fn()
		}
	}

	for _, out := range cloned.Outbounds {
		ss, _ := out["streamSettings"].(map[string]any)
		if ss == nil {
			continue
		}
		fm, _ := ss["finalmask"].(map[string]any)
		if fm == nil {
			continue
		}
		cfgs, err := ParseFinalmask(fm)
		if err != nil || len(cfgs) == 0 {
			continue
		}
		settings, _ := out["settings"].(map[string]any)
		if settings == nil {
			continue
		}
		addr, _ := settings["address"].(string)
		port := anyToInt(settings["port"])
		if addr == "" || port <= 0 {
			continue
		}
		fp := NewFragProxy(net.JoinHostPort(addr, strconv.Itoa(port)), cfgs)
		if err := fp.Start(ctx); err != nil {
			cleanup()
			return nil, func() {}, err
		}
		stoppers = append(stoppers, func() { _ = fp.Close() })
		SetAddr(out, "127.0.0.1", fp.Port())
		delete(ss, "finalmask")
	}

	return cloned, cleanup, nil
}

// BuildTunnelOutbounds builds outbounds for a link (with optional baseText chaining and profile).
func BuildTunnelOutbounds(ctx context.Context, link, baseText string, profile *AntiDpiProfile) (label, proto, directProxy string, outs []map[string]any, stopFrag func(), err error) {
	stopFrag = func() {}
	label, out, directProxy, err := ParseLink(link)
	if err != nil {
		return "", "", "", nil, stopFrag, err
	}
	if directProxy != "" {
		return label, "proxy", directProxy, nil, stopFrag, nil
	}
	proto, _ = out["protocol"].(string)

	if strings.TrimSpace(baseText) != "" {
		base, bErr := ParseBase(baseText)
		if bErr != nil {
			return "", "", "", nil, stopFrag, bErr
		}
		prepared, stopFn, pErr := PrepareBase(ctx, base, profile)
		if pErr != nil {
			return "", "", "", nil, stopFrag, pErr
		}
		stopFrag = stopFn
		outs = ChainOutbounds(prepared, out)
		return label, proto, "", outs, stopFrag, nil
	}

	outs = []map[string]any{out}
	if err := ApplyProfile(outs, profile); err != nil {
		return "", "", "", nil, stopFrag, err
	}
	return label, proto, "", outs, stopFrag, nil
}

// BuildManagedXrayConfig builds a full Xray JSON config with classic outbounds and routing rules.
func BuildManagedXrayConfig(outbounds []map[string]any, port int, logFile string) map[string]any {
	return BuildManagedXrayConfigWithBypass(outbounds, port, logFile, nil, nil)
}

// BuildManagedXrayConfigWithBypass builds a full Xray JSON config with optional
// direct regional bypass domain/IP rules.
func BuildManagedXrayConfigWithBypass(outbounds []map[string]any, port int, logFile string, bypassDomains, bypassIPs []string) map[string]any {
	capHint := len(outbounds)
	if capHint <= math.MaxInt-2 {
		capHint += 2
	}
	classic := make([]map[string]any, 0, capHint)
	for i, o := range outbounds {
		c := ToClassic(o)
		if i == 0 {
			if tag, _ := c["tag"].(string); tag == "" {
				c["tag"] = "proxy"
			}
		}
		if _, hasMux := c["mux"]; !hasMux {
			c["mux"] = map[string]any{"enabled": false, "concurrency": -1}
		}
		classic = append(classic, c)
	}
	classic = append(classic,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	logCfg := map[string]any{"loglevel": "warning"}
	if logFile != "" {
		logCfg["error"] = logFile
	}

	rules := []any{
		map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
		map[string]any{"type": "field", "ip": PrivateCIDRs, "outboundTag": "direct"},
		map[string]any{"type": "field", "inboundTag": []string{"dns-module"}, "outboundTag": "proxy"},
	}
	domainStrategy := "AsIs"
	if len(bypassDomains) > 0 || len(bypassIPs) > 0 {
		domainStrategy = "IPIfNonMatch"
		rules = append(rules,
			map[string]any{
				"type":        "field",
				"domain":      pinnedProxyDomainRules(),
				"outboundTag": "proxy",
			},
			map[string]any{
				"type":        "field",
				"domain":      []string{"domain:local"},
				"outboundTag": "direct",
			},
		)
		if len(bypassDomains) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"domain":      append([]string(nil), bypassDomains...),
				"outboundTag": "direct",
			})
		}
		if len(bypassIPs) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"ip":          append([]string(nil), bypassIPs...),
				"outboundTag": "direct",
			})
		}
	}

	return map[string]any{
		"log": logCfg,
		"dns": map[string]any{
			"hosts": map[string]any{
				"dns.google":          []string{"8.8.8.8", "8.8.4.4"},
				"cloudflare-dns.com": []string{"104.16.249.249", "104.16.248.249"},
			},
			"servers": []string{"https://cloudflare-dns.com/dns-query"},
			"tag":     "dns-module",
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "mixed-in",
				"listen":   "127.0.0.1",
				"port":     port,
				"protocol": "mixed",
				"sniffing": map[string]any{
					"enabled":      true,
					"destOverride": []string{"http", "tls"},
					"routeOnly":    false,
				},
				"settings": map[string]any{
					"auth":             "noauth",
					"udp":              true,
					"allowTransparent": false,
				},
			},
		},
		"outbounds": classic,
		"routing": map[string]any{
			"domainStrategy": domainStrategy,
			"rules":          rules,
		},
	}
}

func pinnedProxyDomainRules() []string {
	base := []string{
		"cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
	}
	seen := make(map[string]bool, len(base)+len(AntigravitySupportHosts)+len(GeminiAndAIStudioHosts))
	out := make([]string, 0, len(base)+len(AntigravitySupportHosts)+len(GeminiAndAIStudioHosts))
	addList := func(hosts []string) {
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, "domain:"+h)
		}
	}
	addList(base)
	addList(AntigravitySupportHosts)
	addList(GeminiAndAIStudioHosts)
	return out
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func sliceToMaps(s []any) []map[string]any {
	var out []map[string]any
	for _, v := range s {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
