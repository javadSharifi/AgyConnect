package checker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// SourceURLs returns subscription URLs for a named preset or custom URL list.
func SourceURLs(source, custom string) ([]string, error) {
	if strings.TrimSpace(custom) != "" {
		var out []string
		for _, part := range strings.Split(custom, ",") {
			if u := strings.TrimSpace(part); u != "" {
				out = append(out, u)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	key := strings.ToLower(strings.TrimSpace(source))
	if key == "" {
		key = "default"
	}
	urls, ok := FreeSources[key]
	if !ok {
		return nil, fmt.Errorf("unknown subscription source %q", source)
	}
	return urls, nil
}

// FetchSubscription downloads and concatenates subscription text from urls.
func FetchSubscription(ctx context.Context, urls []string, proxy *netutil.ProxyConfig, _ string, _ *config.Paths) (string, error) {
	client := netutil.NewHTTPClient(proxy, 20*time.Second, nil)
	var parts []string
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "v2rayN/6.0")
		req.Header.Set("Accept", "*/*")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("fetch %s: status %d", u, resp.StatusCode)
			continue
		}
		parts = append(parts, string(body))
	}
	if len(parts) == 0 {
		if lastErr != nil {
			return "", lastErr
		}
		return "", fmt.Errorf("no subscription content fetched")
	}
	return strings.Join(parts, "\n"), nil
}

func isSubscriptionURL(raw string) bool {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	// A bare http(s)://host:port with no path/query is likely a direct HTTP proxy.
	// Any URL without an explicit port, or with a non-root path/query, is a subscription URL.
	if u.Port() == "" {
		return true
	}
	return (u.Path != "" && u.Path != "/") || u.RawQuery != ""
}

// LoadInputText loads links from an inline spec, file path, subscription URL(s), or preset source.
func LoadInputText(ctx context.Context, inputSpec, source, custom string, proxy *netutil.ProxyConfig, baseText string, paths *config.Paths) (string, error) {
	spec := strings.TrimSpace(inputSpec)
	if spec != "" {
		if !strings.ContainsAny(spec, "\r\n") {
			if info, err := os.Stat(spec); err == nil && !info.IsDir() {
				data, err := os.ReadFile(spec)
				if err != nil {
					return "", err
				}
				return string(data), nil
			}
			if isSubscriptionURL(spec) {
				return FetchSubscription(ctx, []string{spec}, proxy, baseText, paths)
			}
		}

		// Support multi-line input containing subscription URLs alongside or instead of direct links.
		var subURLs []string
		var otherLines []string
		for _, line := range strings.Split(spec, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if isSubscriptionURL(trimmed) {
				subURLs = append(subURLs, trimmed)
			} else {
				otherLines = append(otherLines, trimmed)
			}
		}
		if len(subURLs) > 0 {
			fetched, err := FetchSubscription(ctx, subURLs, proxy, baseText, paths)
			if err != nil && len(otherLines) == 0 {
				return "", err
			}
			if fetched != "" {
				otherLines = append(otherLines, fetched)
			}
			return strings.Join(otherLines, "\n"), nil
		}
		return spec, nil
	}
	urls, err := SourceURLs(source, custom)
	if err != nil {
		return "", err
	}
	return FetchSubscription(ctx, urls, proxy, baseText, paths)
}

// ScanConfigs concurrently checks all extracted configs/IPs and returns sorted results.
func ScanConfigs(ctx context.Context, rawText string, opts ScanOptions) ([]ConfigResult, error) {
	links := ExtractLinks(rawText, opts.Shuffle, opts.AllowBareIPs)
	if len(links) == 0 {
		return nil, fmt.Errorf("no valid links or IPs found")
	}

	conc := opts.Concurrency
	if conc <= 0 {
		conc = 12
	}
	if conc > len(links) {
		conc = len(links)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make([]ConfigResult, len(links))
	jobs := make(chan int, len(links))
	for i := range links {
		jobs <- i
	}
	close(jobs)

	var doneCount atomic.Int32
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				res := checkSingleEntry(scanCtx, idx, links[idx], opts)
				results[idx] = res
				if opts.OnProgress != nil {
					opts.OnProgress(int(doneCount.Add(1)), len(links), res)
				}
				if opts.MaxOK > 0 && res.Status == "ok" {
					if int(okCount.Add(1)) >= opts.MaxOK {
						cancel()
					}
				}
			}
		}()
	}
	wg.Wait()

	checked := make([]ConfigResult, 0, len(results))
	for _, r := range results {
		if r.Status != "" {
			checked = append(checked, r)
		}
	}
	sortResults(checked)
	return checked, nil
}

func checkSingleEntry(ctx context.Context, idx int, link string, opts ScanOptions) ConfigResult {
	baseRes := ConfigResult{Index: idx, Link: link, Name: link, Status: "error"}

	// Clean IP mode when bare IP token is paired with BaseText
	if ip, port, ok := ParseCleanIPToken(link); ok {
		if strings.TrimSpace(opts.BaseText) == "" {
			baseRes.Err = "clean IP requires base config"
			return baseRes
		}
		base, err := ParseBase(opts.BaseText)
		if err != nil {
			baseRes.Err = err.Error()
			return baseRes
		}
		if err := ApplyProfile(base.Outbounds, opts.Profile); err != nil {
			baseRes.Err = err.Error()
			return baseRes
		}
		SetAddr(base.Outbounds[0], ip, port)
		return runXrayCheck(ctx, idx, link, fmt.Sprintf("%s:%d", ip, port), "clean-ip", base.Outbounds, opts)
	}

	label, proto, directProxy, outs, stopFrag, err := BuildTunnelOutbounds(ctx, link, opts.BaseText, opts.Profile)
	defer stopFrag()
	if err != nil {
		baseRes.Err = err.Error()
		return baseRes
	}
	baseRes.Name = label
	baseRes.Protocol = proto

	if directProxy != "" {
		cfg, err := netutil.ParseProxyURL(directProxy)
		if err != nil {
			baseRes.Err = err.Error()
			return baseRes
		}
		res := CheckConnection(ctx, cfg, opts)
		res.Index = idx
		res.Name = label
		res.Protocol = proto
		res.Link = link
		return res
	}

	return runXrayCheck(ctx, idx, link, label, proto, outs, opts)
}

func runXrayCheck(ctx context.Context, idx int, link, label, proto string, outs []map[string]any, opts ScanOptions) ConfigResult {
	res := ConfigResult{Index: idx, Name: label, Protocol: proto, Link: link, Status: "error"}
	if opts.XrayBin == "" {
		res.Err = "xray binary not found"
		return res
	}
	inst, err := StartXrayInstance(ctx, opts.XrayBin, outs, 5*time.Second)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer inst.Close()

	socksCfg, err := netutil.ParseProxyURL(inst.SocksURL())
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res = CheckConnection(ctx, socksCfg, opts)
	res.Index = idx
	res.Name = label
	res.Protocol = proto
	res.Link = link
	return res
}

func statusRank(s string) int {
	switch s {
	case "ok":
		return 0
	case "reachable":
		return 1
	case "blocked":
		return 2
	default:
		return 3
	}
}

func sortResults(results []ConfigResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		ra, rb := statusRank(a.Status), statusRank(b.Status)
		if ra != rb {
			return ra < rb
		}
		dcA := a.Geo != nil && a.Geo.IsDatacenter
		dcB := b.Geo != nil && b.Geo.IsDatacenter
		if dcA != dcB {
			return !dcA
		}
		v6A := a.Geo != nil && a.Geo.IsIPv6
		v6B := b.Geo != nil && b.Geo.IsIPv6
		if v6A != v6B {
			return !v6A
		}
		if a.LatencyMs != b.LatencyMs {
			return a.LatencyMs < b.LatencyMs
		}
		return a.Index < b.Index
	})
}
