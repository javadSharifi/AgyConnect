package vpn

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// BenchmarkOptions configures BenchmarkTopServers and ApplySpeedTestToResults.
type BenchmarkOptions struct {
	Paths            *config.Paths
	BaseText         string
	AntiDPI          bool
	CheckAntigravity bool
	CheckGeo         bool
	TopN             int
	MaxPool          int
	Timeout          time.Duration
	Probes           *checker.ProbeConfig
}

const (
	maxBenchmarkTopN = 100
	maxBenchmarkPool = 500
)

// BenchmarkTopServers deduplicates candidates, benchmarks TopN sequentially for
// uncontended bandwidth, ranks healthy fastest-first, and keeps the untested tail as backups.
func BenchmarkTopServers(ctx context.Context, candidates []ServerEntry, opts BenchmarkOptions) []ServerEntry {
	if opts.TopN <= 0 {
		opts.TopN = DefaultTopSpeedCount
	}
	if opts.TopN > maxBenchmarkTopN {
		opts.TopN = maxBenchmarkTopN
	}
	if opts.TopN > maxBenchmarkTopN {
		opts.TopN = maxBenchmarkTopN
	}
	if opts.MaxPool <= 0 {
		opts.MaxPool = DefaultMaxPool
	}
	if opts.MaxPool > maxBenchmarkPool {
		opts.MaxPool = maxBenchmarkPool
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}

	seen := make(map[string]bool)
	var unique []ServerEntry
	for _, c := range candidates {
		if c.Link == "" || seen[c.Link] {
			continue
		}
		seen[c.Link] = true
		unique = append(unique, c)
		if len(unique) >= opts.MaxPool {
			break
		}
	}
	if len(unique) == 0 {
		return nil
	}

	limit := opts.TopN
	if limit > len(unique) {
		limit = len(unique)
	}
	if limit < 0 {
		limit = 0
	}
	if limit > maxBenchmarkTopN {
		limit = maxBenchmarkTopN
	}

	tested := make([]ServerEntry, 0, limit)
	for i := 0; i < limit; i++ {
		if ctx.Err() != nil {
			break
		}
		entry := unique[i]
		tun := &ManagedTunnel{
			Link:           entry.Link,
			BaseText:       opts.BaseText,
			AntiDPI:        opts.AntiDPI,
			Paths:          opts.Paths,
			StartupTimeout: 6 * time.Second,
		}
		if err := tun.Start(ctx); err != nil {
			entry.Status = "error"
			tested = append(tested, entry)
			continue
		}
		proxyCfg, pErr := netutil.ParseProxyURL(tun.ProxyURL())
		if pErr != nil {
			_ = tun.Stop()
			entry.Status = "error"
			tested = append(tested, entry)
			continue
		}

		res := checker.CheckConnection(ctx, proxyCfg, checker.ScanOptions{
			Timeout:    opts.Timeout,
			CheckSpeed: true,
			Probes:     opts.Probes,
		})
		_ = tun.Stop()

		entry.Status = res.Status
		entry.LatencyMs = res.LatencyMs
		if res.Speed != nil {
			entry.SpeedKbps = res.Speed.SpeedKbps
		}
		if res.Geo != nil {
			entry.CountryCode = res.Geo.CountryCode
		}
		tested = append(tested, entry)
	}

	statusRank := func(s string) int {
		switch s {
		case "ok":
			return 2
		case "reachable":
			return 1
		default:
			return 0
		}
	}
	sort.SliceStable(tested, func(i, j int) bool {
		a, b := tested[i], tested[j]
		ra, rb := statusRank(a.Status), statusRank(b.Status)
		if ra != rb {
			return ra > rb
		}
		if a.SpeedKbps != b.SpeedKbps {
			return a.SpeedKbps > b.SpeedKbps
		}
		return a.LatencyMs < b.LatencyMs
	})

	var out []ServerEntry
	for _, e := range tested {
		if e.Status == "ok" || e.Status == "reachable" {
			out = append(out, e)
		}
	}
	if len(tested) < len(unique) {
		out = append(out, unique[len(tested):]...)
	}
	return out
}

// ApplySpeedTestToResults runs speed benchmarks on top N healthy results.
func ApplySpeedTestToResults(ctx context.Context, results []checker.ConfigResult, opts BenchmarkOptions) []checker.ConfigResult {
	if opts.TopN <= 0 {
		opts.TopN = DefaultTopSpeedCount
	}
	if opts.TopN > maxBenchmarkTopN {
		opts.TopN = maxBenchmarkTopN
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}

	tested := 0
	for i := range results {
		if ctx.Err() != nil || tested >= opts.TopN {
			break
		}
		if results[i].Status != "ok" && results[i].Status != "reachable" {
			continue
		}
		tun := &ManagedTunnel{
			Link:           results[i].Link,
			BaseText:       opts.BaseText,
			AntiDPI:        opts.AntiDPI,
			Paths:          opts.Paths,
			StartupTimeout: 6 * time.Second,
		}
		if err := tun.Start(ctx); err != nil {
			continue
		}
		if cfg, err := netutil.ParseProxyURL(tun.ProxyURL()); err == nil {
			sp := checker.MeasureDownloadSpeed(ctx, cfg, opts.Timeout, opts.Probes)
			results[i].Speed = &sp
		}
		_ = tun.Stop()
		tested++
	}
	statusRank := func(s string) int {
		switch s {
		case "ok":
			return 2
		case "reachable":
			return 1
		default:
			return 0
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		ra, rb := statusRank(results[i].Status), statusRank(results[j].Status)
		if ra != rb {
			return ra > rb
		}
		sa, sb := 0.0, 0.0
		if results[i].Speed != nil {
			sa = results[i].Speed.SpeedKbps
		}
		if results[j].Speed != nil {
			sb = results[j].Speed.SpeedKbps
		}
		if sa != sb {
			return sa > sb
		}
		return results[i].LatencyMs < results[j].LatencyMs
	})
	return results
}

// QuickVerifyOptions configures QuickVerifySavedPool.
type QuickVerifyOptions struct {
	Workers          int
	Timeout          time.Duration
	CheckAntigravity bool
	Probes           *checker.ProbeConfig
}

var poolVerifyMu sync.Mutex

// QuickVerifySavedPool verifies saved servers in parallel (no speed test) and prunes dead ones
// only if the saved link list has not changed during verification.
func QuickVerifySavedPool(ctx context.Context, paths *config.Paths, opts QuickVerifyOptions) QuickVerifySummary {
	st, err := LoadVPNState(paths)
	if err != nil || len(st.Servers) == 0 {
		return QuickVerifySummary{}
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = 6
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	origLinks := make([]string, len(st.Servers))
	for i, s := range st.Servers {
		origLinks[i] = s.Link
	}

	aliveFlags := make([]bool, len(st.Servers))
	jobs := make(chan int, len(st.Servers))
	for i := range st.Servers {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers && w < len(st.Servers); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				entry := st.Servers[idx]
				tun := &ManagedTunnel{
					Link:           entry.Link,
					BaseText:       st.BaseText,
					AntiDPI:        st.AntiDPI,
					Paths:          paths,
					StartupTimeout: 5 * time.Second,
				}
				if err := tun.Start(ctx); err != nil {
					continue
				}
				cfg, err := netutil.ParseProxyURL(tun.ProxyURL())
				if err == nil {
					code, _, rErr := checker.ProbeReach(ctx, cfg, timeout, opts.Probes)
					if rErr == "" && code == 400 {
						if opts.CheckAntigravity {
							v, _, _ := checker.ProbeAntigravity(ctx, cfg, timeout, opts.Probes)
							aliveFlags[idx] = (v == "ok")
						} else {
							aliveFlags[idx] = true
						}
					}
				}
				_ = tun.Stop()
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return QuickVerifySummary{Total: len(st.Servers), Skipped: true}
	}

	poolVerifyMu.Lock()
	defer poolVerifyMu.Unlock()

	cur, err := LoadVPNState(paths)
	if err != nil || len(cur.Servers) != len(origLinks) {
		return QuickVerifySummary{Total: len(origLinks), Skipped: true}
	}
	for i, s := range cur.Servers {
		if s.Link != origLinks[i] {
			return QuickVerifySummary{Total: len(origLinks), Skipped: true}
		}
	}

	var kept []ServerEntry
	for i, s := range cur.Servers {
		if aliveFlags[i] {
			kept = append(kept, s)
		}
	}
	if len(kept) == 0 {
		return QuickVerifySummary{
			Total:   len(origLinks),
			Skipped: true,
		}
	}
	cur.Servers = kept
	if cur.ActiveIndex >= len(kept) {
		cur.ActiveIndex = 0
	}
	_ = SaveVPNState(paths, cur)

	return QuickVerifySummary{
		Total:   len(origLinks),
		Alive:   len(kept),
		Removed: len(origLinks) - len(kept),
	}
}
