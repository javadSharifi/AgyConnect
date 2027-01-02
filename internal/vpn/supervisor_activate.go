package vpn

import (
	"context"
	"fmt"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/bypass"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

func (s *Supervisor) activateBest(ctx context.Context, startIdx int) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.gen++
	s.consecFailures = 0
	myGen := s.gen
	st := s.state
	oldTun := s.tunnel
	oldAlive := oldTun != nil && oldTun.IsAlive()
	oldLink := s.activeLink
	oldAntiDPI := s.activeAntiDPI
	oldBaseText := s.activeBaseText
	oldBypass := s.activeBypass
	if !oldAlive {
		s.tunnel = nil
		s.activeLink = ""
		s.runtime.Status = "connecting"
		s.runtime.Running = false
		s.runtime.ActiveIndex = -1
	}
	s.mu.Unlock()

	if oldTun != nil && !oldAlive {
		_ = oldTun.Stop()
		oldTun = nil
	}

	n := len(st.Servers)
	if n == 0 {
		return
	}
	if startIdx < 0 || startIdx >= n {
		startIdx = 0
	}

	order := s.buildCandidateOrder(st.Servers, startIdx, time.Now())
	bypassSnap := bypass.ActiveSnapshot(s.paths)
	var lastErr string
	for _, idx := range order {
		if ctx.Err() != nil {
			return
		}
		entry := st.Servers[idx]

		s.mu.Lock()
		if s.gen != myGen || s.stopped {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		tun := s.factory(entry.Link, st.BaseText, st.AntiDPI)
		if mt, ok := tun.(*ManagedTunnel); ok {
			snapCopy := bypassSnap
			mt.bypassSnapshot = &snapCopy
		}
		if err := tun.Start(ctx); err != nil {
			lastErr = err.Error()
			config.DefaultLogger().Log("WARN", "route", "vpn tunnel start failed idx=%d err=%q", idx, lastErr)
			_ = tun.Stop()
			continue
		}

		status, _, pErr := s.probeFn(ctx, tun.ProxyURL(), st.CheckAntigravity)
		if status == "blocked" || status == "error" {
			lastErr = pErr
			config.DefaultLogger().Log("WARN", "route", "vpn candidate rejected idx=%d status=%s err=%q", idx, status, pErr)
			s.mu.Lock()
			s.cooldowns[entry.Link] = time.Now().Add(FailureCooldown)
			s.mu.Unlock()
			_ = tun.Stop()
			continue
		}

		s.mu.Lock()
		if s.gen != myGen || s.stopped {
			s.mu.Unlock()
			_ = tun.Stop()
			return
		}
		s.tunnel = tun
		s.activeLink = entry.Link
		s.activeAntiDPI = st.AntiDPI
		s.activeBaseText = st.BaseText
		if mt, ok := tun.(*ManagedTunnel); ok && bypassSnap.Signature != "" && !mt.BypassApplied() {
			s.activeBypass = ""
			config.DefaultLogger().Log("WARN", "route", "bypass rules not applied for direct proxy server=%q", entry.Name)
		} else {
			s.activeBypass = bypassSnap.Signature
		}
		s.runtime = VPNRuntime{
			Running:     true,
			Status:      "connected",
			ProxyURL:    tun.ProxyURL(),
			ActiveIndex: idx,
			ServerName:  entry.Name,
		}
		rt := s.runtime
		s.mu.Unlock()
		config.DefaultLogger().Log("INFO", "route", "vpn connected server=%q idx=%d proxy=%s anti_dpi=%v", entry.Name, idx, tun.ProxyURL(), st.AntiDPI)

		if s.upstreamStore != nil {
			if cfg, err := netutil.ParseProxyURL(tun.ProxyURL()); err == nil {
				_ = s.upstreamStore.Set(cfg, s.proxyPort)
				_, upGen, _ := s.upstreamStore.GetWithGen()
				s.mu.Lock()
				s.activeUpstreamGen = upGen
				s.mu.Unlock()
			}
		}
		if oldTun != nil && oldTun != tun {
			_ = oldTun.Stop()
		}
		if s.paths != nil {
			_ = SaveVPNRuntime(s.paths, rt)
		}
		return
	}

	targetLink := st.Servers[startIdx].Link
	bypassOnlyChange := bypassSnap.Signature != "" &&
		oldBypass != bypassSnap.Signature &&
		oldLink == targetLink &&
		oldAntiDPI == st.AntiDPI &&
		oldBaseText == st.BaseText
	if bypassOnlyChange && oldTun != nil && oldAlive && oldTun.IsAlive() {
		msg := fmt.Sprintf("bypass activation failed (%s); keeping previous healthy tunnel active", lastErr)
		config.DefaultLogger().Log("WARN", "route", "%s", msg)
		s.mu.Lock()
		if s.gen != myGen || s.stopped {
			s.mu.Unlock()
			return
		}
		s.runtime.LastError = msg
		rt := s.runtime
		s.mu.Unlock()
		if s.paths != nil {
			_ = SaveVPNRuntime(s.paths, rt)
		}
		return
	}
	if oldTun != nil {
		_ = oldTun.Stop()
	}
	if tunIP := netutil.DetectTUNConflict(); tunIP != "" {
		lastErr = fmt.Sprintf("%s (possible TUN VPN conflict on %s)", lastErr, tunIP)
	}
	s.mu.Lock()
	if s.gen != myGen || s.stopped {
		s.mu.Unlock()
		return
	}
	s.tunnel = nil
	s.activeLink = ""
	s.activeBypass = ""
	s.runtime = VPNRuntime{
		Running:     false,
		Status:      "degraded",
		ActiveIndex: -1,
		LastError:   lastErr,
	}
	rt := s.runtime
	s.mu.Unlock()

	if s.upstreamStore != nil {
		s.upstreamStore.SetKillSwitch(true)
		_, upGen, _ := s.upstreamStore.GetWithGen()
		s.mu.Lock()
		s.activeUpstreamGen = upGen
		s.mu.Unlock()
	}
	if s.paths != nil {
		_ = SaveVPNRuntime(s.paths, rt)
	}
}

func (s *Supervisor) buildCandidateOrder(servers []ServerEntry, startIdx int, now time.Time) []int {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(servers)
	var fresh, cooled []int
	for offset := 0; offset < n; offset++ {
		idx := (startIdx + offset) % n
		cdUntil, onCD := s.cooldowns[servers[idx].Link]
		if onCD && now.Before(cdUntil) {
			cooled = append(cooled, idx)
		} else {
			fresh = append(fresh, idx)
		}
	}
	return append(fresh, cooled...)
}
