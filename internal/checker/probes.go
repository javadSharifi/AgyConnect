package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// ProbeConfig allows overriding probe URLs (primarily for local unit tests).
type ProbeConfig struct {
	ReachURL          string
	AntigravityProbes []ProbeEndpoint
	GeoURLs           []string
	SpeedURL          string
}

// DefaultProbeConfig returns production probe endpoints.
func DefaultProbeConfig() *ProbeConfig {
	return &ProbeConfig{
		ReachURL:          ReachURL,
		AntigravityProbes: AntigravityProbes,
		GeoURLs: []string{
			"https://ipwho.is/",
			"https://ipinfo.io/json",
			"https://1.1.1.1/cdn-cgi/trace",
			"https://api4.ipify.org?format=json",
		},
		SpeedURL: "https://speed.cloudflare.com/__down?bytes=1048576",
	}
}

func resolveProbeConfig(cfgs []*ProbeConfig) *ProbeConfig {
	if len(cfgs) > 0 && cfgs[0] != nil {
		return cfgs[0]
	}
	return DefaultProbeConfig()
}

// ProbeReach checks Google Gemini API reachability (400 = reachable, 403 = blocked).
func ProbeReach(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (int, int64, string) {
	pc := resolveProbeConfig(cfgs)
	client := netutil.NewHTTPClient(proxy, timeout, nil)
	defer client.CloseIdleConnections()
	return probeReachWithClient(ctx, client, pc)
}

func probeReachWithClient(ctx context.Context, client *http.Client, pc *ProbeConfig) (int, int64, string) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pc.ReachURL, nil)
	if err != nil {
		return 0, 0, err.Error()
	}
	resp, err := client.Do(req)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		return 0, ms, err.Error()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusMethodNotAllowed:
		return resp.StatusCode, ms, ""
	case http.StatusForbidden:
		return resp.StatusCode, ms, "blocked (403)"
	case http.StatusTooManyRequests:
		return resp.StatusCode, ms, "rate limited (429)"
	}
	if resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return resp.StatusCode, ms, fmt.Sprintf("google upstream error (%d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return resp.StatusCode, ms, fmt.Sprintf("captive portal or redirect (%d)", resp.StatusCode)
	}
	return resp.StatusCode, ms, fmt.Sprintf("unexpected status %d", resp.StatusCode)
}

// ProbeAntigravity concurrently probes all 4 Antigravity endpoints.
func ProbeAntigravity(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (string, map[string]int, string) {
	pc := resolveProbeConfig(cfgs)
	client := netutil.NewHTTPClient(proxy, timeout, nil)
	defer client.CloseIdleConnections()
	return probeAntigravityWithClient(ctx, client, pc)
}

func probeAntigravityWithClient(ctx context.Context, client *http.Client, pc *ProbeConfig) (string, map[string]int, string) {
	results := make(map[string]int, len(pc.AntigravityProbes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr string

	for _, ep := range pc.AntigravityProbes {
		wg.Add(1)
		go func(probe ProbeEndpoint) {
			defer wg.Done()
			method := probe.Method
			if method == "" {
				method = http.MethodGet
			}
			var bodyReader io.Reader
			if probe.Body != "" {
				bodyReader = strings.NewReader(probe.Body)
			}
			req, err := http.NewRequestWithContext(ctx, method, probe.URL, bodyReader)
			if err != nil {
				mu.Lock()
				if firstErr == "" {
					firstErr = err.Error()
				}
				mu.Unlock()
				return
			}
			if probe.Body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				mu.Lock()
				if firstErr == "" {
					firstErr = err.Error()
				}
				mu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			mu.Lock()
			results[probe.Name] = resp.StatusCode
			mu.Unlock()
		}(ep)
	}
	wg.Wait()

	has403 := false
	allMatch := len(results) == len(pc.AntigravityProbes)
	for _, ep := range pc.AntigravityProbes {
		code, ok := results[ep.Name]
		if !ok {
			allMatch = false
			continue
		}
		if code == http.StatusForbidden {
			has403 = true
		}
		if code != ep.ExpectedStatus {
			allMatch = false
		}
	}
	if has403 {
		return "blocked", results, "blocked (403)"
	}
	if allMatch {
		return "ok", results, ""
	}
	if firstErr != "" {
		return "error", results, firstErr
	}
	if len(results) > 0 {
		return "reachable", results, "antigravity probe status mismatch"
	}
	return "error", results, "antigravity probe status mismatch"
}

// ProbeGeo queries IP geolocation and classifies datacenter / IPv6 / restricted countries.
func ProbeGeo(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (*GeoInfo, error) {
	pc := resolveProbeConfig(cfgs)
	perURLTimeout := 4 * time.Second
	if timeout > 0 && timeout < perURLTimeout {
		perURLTimeout = timeout
	}
	client := netutil.NewHTTPClient(proxy, perURLTimeout, nil)
	defer client.CloseIdleConnections()
	return probeGeoWithClient(ctx, client, perURLTimeout, pc)
}

func probeGeoWithClient(ctx context.Context, client *http.Client, perURLTimeout time.Duration, pc *ProbeConfig) (*GeoInfo, error) {

	var lastErr error
	for _, rawURL := range pc.GeoURLs {
		reqCtx, cancel := context.WithTimeout(ctx, perURLTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		cancel()
		if rErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("geo status %d", resp.StatusCode)
			continue
		}
		if info := parseGeoBody(body); info != nil {
			return info, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("geo lookup failed")
	}
	return nil, lastErr
}

func parseGeoBody(body []byte) *GeoInfo {
	var m map[string]any
	if json.Unmarshal(body, &m) == nil && m != nil {
		if okVal, exists := m["success"].(bool); exists && !okVal {
			return nil
		}
		ip, _ := m["ip"].(string)
		country, _ := m["country"].(string)
		cc, _ := m["country_code"].(string)
		if cc == "" {
			cc, _ = m["countryCode"].(string)
		}
		if cc == "" && len(strings.TrimSpace(country)) == 2 {
			cc = strings.TrimSpace(country)
		}
		org, _ := m["org"].(string)
		if org == "" {
			if conn, ok := m["connection"].(map[string]any); ok {
				org, _ = conn["isp"].(string)
				if org == "" {
					org, _ = conn["org"].(string)
				}
			}
		}
		if ip == "" && cc == "" {
			return nil
		}
		return finalizeGeo(ip, country, cc, org)
	}

	// Cloudflare trace key=value fallback
	var ip, cc string
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "loc":
			cc = v
		}
	}
	if ip != "" || cc != "" {
		return finalizeGeo(ip, "", cc, "")
	}
	return nil
}

func finalizeGeo(ip, country, cc, org string) *GeoInfo {
	ccUpper := strings.ToUpper(strings.TrimSpace(cc))
	orgLower := strings.ToLower(org)
	isDC := false
	for _, hint := range DatacenterHints {
		if strings.Contains(orgLower, hint) {
			isDC = true
			break
		}
	}
	parsedIP := net.ParseIP(strings.TrimSpace(ip))
	isV6 := parsedIP != nil && parsedIP.To4() == nil
	return &GeoInfo{
		IP:           ip,
		Country:      country,
		CountryCode:  ccUpper,
		Org:          org,
		IsDatacenter: isDC,
		IsIPv6:       isV6,
		IsRestricted: UnsupportedCountries[ccUpper],
	}
}

// MeasureDownloadSpeed measures TTFB and throughput against SpeedURL.
func MeasureDownloadSpeed(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) SpeedResult {
	pc := resolveProbeConfig(cfgs)
	client := netutil.NewHTTPClient(proxy, timeout, nil)
	defer client.CloseIdleConnections()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pc.SpeedURL, nil)
	if err != nil {
		return SpeedResult{Err: err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return SpeedResult{Err: err.Error()}
	}
	defer resp.Body.Close()
	ttfb := time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return SpeedResult{
			TTFBMs:    ttfb,
			ElapsedMs: time.Since(start).Milliseconds(),
			Err:       fmt.Sprintf("speed test HTTP %d", resp.StatusCode),
		}
	}

	afterHeader := time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 2*1024*1024))
	dlElapsed := time.Since(afterHeader)
	totalElapsed := time.Since(start)
	if err != nil {
		return SpeedResult{OK: false, TTFBMs: ttfb, ElapsedMs: totalElapsed.Milliseconds(), Bytes: n, Err: err.Error()}
	}
	secs := dlElapsed.Seconds()
	if secs <= 0 {
		secs = totalElapsed.Seconds()
	}
	var kbps float64
	if secs > 0 {
		kbps = (float64(n) * 8.0 / 1000.0) / secs
	}
	return SpeedResult{
		OK:        n > 0,
		SpeedKbps: kbps,
		TTFBMs:    ttfb,
		ElapsedMs: totalElapsed.Milliseconds(),
		Bytes:     n,
	}
}

// CheckConnection runs reachability, Antigravity probes, optional geo, and optional speed checks.
func CheckConnection(ctx context.Context, proxy *netutil.ProxyConfig, opts ScanOptions) ConfigResult {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	pc := resolveProbeConfig([]*ProbeConfig{opts.Probes})
	client := netutil.NewHTTPClient(proxy, timeout, nil)
	defer client.CloseIdleConnections()

	geoTimeout := 4 * time.Second
	if timeout < geoTimeout {
		geoTimeout = timeout
	}

	res := ConfigResult{Status: "error"}
	reachCode, ms, rErr := probeReachWithClient(ctx, client, pc)
	res.ReachStatus = reachCode
	res.LatencyMs = ms
	if reachCode == http.StatusForbidden {
		res.Status = "blocked"
		res.Err = rErr
		if geo, err := probeGeoWithClient(ctx, client, geoTimeout, pc); err == nil {
			res.Geo = geo
		}
		return res
	}
	if rErr != "" {
		res.Err = rErr
		return res
	}

	var (
		verdict  string
		probeRes map[string]int
		agErr    string
		geo      *GeoInfo
		geoErr   error
		wg       sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		verdict, probeRes, agErr = probeAntigravityWithClient(ctx, client, pc)
	}()
	go func() {
		defer wg.Done()
		geo, geoErr = probeGeoWithClient(ctx, client, geoTimeout, pc)
	}()
	wg.Wait()

	res.ProbeResults = probeRes
	switch verdict {
	case "ok":
		res.Status = "ok"
	case "reachable":
		res.Status = "reachable"
		res.Err = agErr
	case "blocked":
		res.Status = "blocked"
		res.Err = agErr
	default:
		res.Status = "error"
		res.Err = agErr
	}

	if geoErr == nil && geo != nil {
		res.Geo = geo
		if geo.IsRestricted && res.Status == "ok" {
			res.Status = "blocked"
			res.Err = "restricted country: " + geo.CountryCode
		}
	}

	if opts.CheckSpeed && res.Status == "ok" {
		sp := MeasureDownloadSpeed(ctx, proxy, timeout, opts.Probes)
		res.Speed = &sp
	}
	return res
}
