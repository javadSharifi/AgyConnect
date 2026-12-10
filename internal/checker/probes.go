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

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// ProbeConfig allows overriding probe URLs (primarily for local unit tests).
type ProbeConfig struct {
	ReachURL          string
	AntigravityProbes []ProbeEndpoint
	GeoURLs           []string
	SpeedURL          string
}

var defaultProbeDoH = netutil.NewDoHResolver()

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
	status, latency, err := ProbeReachDetailed(ctx, proxy, timeout, cfgs...)
	if err != nil {
		return status, latency, err.Error()
	}
	return status, latency, ""
}

// ProbeReachDetailed preserves typed transport errors for diagnostics.
func ProbeReachDetailed(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (int, int64, error) {
	pc := resolveProbeConfig(cfgs)
	client := netutil.NewHTTPClient(proxy, timeout, defaultProbeDoH)
	defer client.CloseIdleConnections()
	return probeReachWithClient(ctx, client, pc)
}

func probeReachWithClient(ctx context.Context, client *http.Client, pc *ProbeConfig) (int, int64, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pc.ReachURL, nil)
	if err != nil {
		return 0, 0, err
	}
	resp, err := client.Do(req)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		return 0, ms, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusMethodNotAllowed:
		return resp.StatusCode, ms, nil
	case http.StatusForbidden:
		return resp.StatusCode, ms, fmt.Errorf("blocked (403)")
	case http.StatusTooManyRequests:
		return resp.StatusCode, ms, fmt.Errorf("rate limited (429)")
	}
	if resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return resp.StatusCode, ms, fmt.Errorf("google upstream error (%d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return resp.StatusCode, ms, fmt.Errorf("captive portal or redirect (%d)", resp.StatusCode)
	}
	return resp.StatusCode, ms, fmt.Errorf("unexpected status %d", resp.StatusCode)
}

// ProbeAntigravity concurrently probes all 4 Antigravity endpoints.
func ProbeAntigravity(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (string, map[string]int, string) {
	pc := resolveProbeConfig(cfgs)
	client := netutil.NewHTTPClient(proxy, timeout, defaultProbeDoH)
	defer client.CloseIdleConnections()
	return probeAntigravityWithClient(ctx, client, pc)
}

func probeAntigravityWithClient(ctx context.Context, client *http.Client, pc *ProbeConfig) (string, map[string]int, string) {
	verdict, results, _, errMsg := probeAntigravityDetailedWithClient(ctx, client, pc, false)
	return verdict, results, errMsg
}

func probeAntigravityDetailedWithClient(ctx context.Context, client *http.Client, pc *ProbeConfig, logFailures bool) (string, map[string]int, map[string]ProbeDetail, string) {
	results := make(map[string]int, len(pc.AntigravityProbes))
	details := make(map[string]ProbeDetail, len(pc.AntigravityProbes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr string

	for _, ep := range pc.AntigravityProbes {
		wg.Add(1)
		go func(probe ProbeEndpoint) {
			defer wg.Done()
			started := time.Now()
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
				details[probe.Name] = ProbeDetail{
					Expected:  probe.ExpectedStatus,
					LatencyMs: time.Since(started).Milliseconds(),
					Reason:    "invalid probe request: " + err.Error(),
					Err:       err.Error(),
				}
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
			latMs := time.Since(started).Milliseconds()
			if err != nil {
				reason := classifyProbeTransportError(err)
				mu.Lock()
				details[probe.Name] = ProbeDetail{
					Expected:  probe.ExpectedStatus,
					LatencyMs: latMs,
					Reason:    reason,
					Err:       err.Error(),
				}
				if firstErr == "" {
					firstErr = err.Error()
				}
				mu.Unlock()
				if logFailures {
					config.DefaultLogger().Log("WARN", "probe", "endpoint=%s url=%s err=%q reason=%q latency_ms=%d", probe.Name, probe.URL, err.Error(), reason, latMs)
				}
				return
			}
			rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
			snippet := sanitizeProbeSnippet(rawBody)
			ok := isProbeResponseOK(probe, resp, snippet)
			reason := ""
			if !ok {
				reason = classifyProbeStatusMismatch(resp.StatusCode, probe.ExpectedStatus, ct, snippet)
				if logFailures {
					config.DefaultLogger().Log("WARN", "probe", "endpoint=%s url=%s status=%d expected=%d content_type=%q latency_ms=%d reason=%q body=%q", probe.Name, probe.URL, resp.StatusCode, probe.ExpectedStatus, ct, latMs, reason, snippet)
				}
			}

			mu.Lock()
			results[probe.Name] = resp.StatusCode
			details[probe.Name] = ProbeDetail{
				Status:      resp.StatusCode,
				Expected:    probe.ExpectedStatus,
				OK:          ok,
				LatencyMs:   latMs,
				ContentType: ct,
				Reason:      reason,
				BodySnippet: snippet,
			}
			mu.Unlock()
		}(ep)
	}
	wg.Wait()

	has403 := false
	allMatch := len(results) == len(pc.AntigravityProbes)
	var mismatchNotes []string
	for _, ep := range pc.AntigravityProbes {
		code, ok := results[ep.Name]
		if !ok {
			allMatch = false
			continue
		}
		if code == http.StatusForbidden {
			has403 = true
		}
		if d, hasD := details[ep.Name]; !hasD || !d.OK {
			allMatch = false
			if hasD && d.Reason != "" {
				mismatchNotes = append(mismatchNotes, fmt.Sprintf("%s: %s", ep.Name, d.Reason))
			} else {
				mismatchNotes = append(mismatchNotes, fmt.Sprintf("%s: HTTP %d (expected %d)", ep.Name, code, ep.ExpectedStatus))
			}
		}
	}
	if has403 {
		return "blocked", results, details, "blocked (403)"
	}
	if allMatch {
		return "ok", results, details, ""
	}
	if firstErr != "" {
		return "error", results, details, firstErr
	}
	if len(mismatchNotes) > 0 {
		return "reachable", results, details, strings.Join(mismatchNotes, "; ")
	}
	if len(results) > 0 {
		return "reachable", results, details, "antigravity probe status mismatch"
	}
	return "error", results, details, "antigravity probe status mismatch"
}

func isProbeResponseOK(probe ProbeEndpoint, resp *http.Response, snippet string) bool {
	if resp.StatusCode == probe.ExpectedStatus {
		return true
	}
	if probe.Name == "daily-sandbox" && resp.StatusCode == http.StatusOK {
		finalHost := ""
		if resp.Request != nil && resp.Request.URL != nil {
			finalHost = strings.ToLower(resp.Request.URL.Hostname())
		}
		snipLower := strings.ToLower(snippet)
		if finalHost == "accounts.google.com" || strings.Contains(snipLower, "accounts.google.com/v3/signin") {
			return true
		}
	}
	return false
}

func sanitizeProbeSnippet(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

func classifyProbeStatusMismatch(status, expected int, contentType, snippet string) string {
	ctLower := strings.ToLower(contentType)
	snipLower := strings.ToLower(snippet)
	if strings.Contains(ctLower, "text/html") || strings.HasPrefix(snipLower, "<!doctype") || strings.HasPrefix(snipLower, "<html") {
		return fmt.Sprintf("HTTP %d (expected %d): HTML/captive portal or transparent proxy page instead of API JSON", status, expected)
	}
	if status == http.StatusOK && expected == http.StatusUnauthorized {
		return fmt.Sprintf("HTTP 200 (expected 401): endpoint returned 200 without auth (upstream sandbox/relay behavior or intercepted response)")
	}
	if status == http.StatusForbidden {
		return fmt.Sprintf("HTTP 403 (expected %d): region/IP blocked by Google", expected)
	}
	if status == http.StatusTooManyRequests {
		return fmt.Sprintf("HTTP 429 (expected %d): rate-limited by Google", expected)
	}
	return fmt.Sprintf("HTTP %d (expected %d)", status, expected)
}

func classifyProbeTransportError(err error) string {
	lower := strings.ToLower(err.Error())
	switch {
	case !strings.Contains(lower, "proxyconnect") &&
		(strings.Contains(lower, "forbidden by its access permissions") ||
			strings.Contains(lower, "wsaeacces") ||
			(strings.Contains(lower, "connectex:") && strings.Contains(lower, "10013"))):
		return "Windows WFP / firewall blocked direct socket (WSAEACCES 10013)"
	case strings.Contains(lower, "proxyconnect") || strings.Contains(lower, "socks"):
		return "upstream proxy/VPN connection failed"
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "connection timed out"
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "lookup "):
		return "DNS resolution failed"
	case strings.Contains(lower, "tls") || strings.Contains(lower, "handshake") || strings.Contains(lower, "x509"):
		return "TLS handshake or certificate validation failed"
	default:
		return "transport error"
	}
}

// ProbeGeo queries IP geolocation and classifies datacenter / IPv6 / restricted countries.
func ProbeGeo(ctx context.Context, proxy *netutil.ProxyConfig, timeout time.Duration, cfgs ...*ProbeConfig) (*GeoInfo, error) {
	pc := resolveProbeConfig(cfgs)
	perURLTimeout := 4 * time.Second
	if timeout > 0 && timeout < perURLTimeout {
		perURLTimeout = timeout
	}
	client := netutil.NewHTTPClient(proxy, perURLTimeout, defaultProbeDoH)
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
	client := netutil.NewHTTPClient(proxy, timeout, defaultProbeDoH)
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
	client := netutil.NewHTTPClient(proxy, timeout, defaultProbeDoH)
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
		res.Err = rErr.Error()
		config.DefaultLogger().Log("WARN", "probe", "reachability blocked status=403 latency_ms=%d err=%q", ms, rErr)
		if geo, err := probeGeoWithClient(ctx, client, geoTimeout, pc); err == nil {
			res.Geo = geo
		}
		return res
	}
	if rErr != nil {
		res.Err = rErr.Error()
		config.DefaultLogger().Log("WARN", "probe", "reachability failed status=%d latency_ms=%d err=%q", reachCode, ms, rErr)
		return res
	}

	var (
		verdict      string
		probeRes     map[string]int
		probeDetails map[string]ProbeDetail
		agErr        string
		geo          *GeoInfo
		geoErr       error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		verdict, probeRes, probeDetails, agErr = probeAntigravityDetailedWithClient(ctx, client, pc, true)
	}()
	go func() {
		defer wg.Done()
		geo, geoErr = probeGeoWithClient(ctx, client, geoTimeout, pc)
	}()
	wg.Wait()

	res.ProbeResults = probeRes
	res.ProbeDetails = probeDetails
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
