package vpn

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/bypass"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/proxy"
)

// ProbeFunc checks tunnel health and returns ("ok"|"blocked"|"error", latencyMs, errMsg).
type ProbeFunc func(ctx context.Context, proxyURL string, checkAntigravity bool) (string, int, string)

// TunnelFactory constructs a Tunnel for a given server link.
type TunnelFactory func(link, baseText string, antiDPI bool) Tunnel

type reloadWaiter struct {
	seq uint64
	ch  chan struct{}
}

// Supervisor manages the active VPN tunnel, watchdog probes, and automatic failover.
// It implements both proxy.VPNNotifier and proxy.ControlHandler.
type Supervisor struct {
	paths            *config.Paths
	upstreamStore    *proxy.UpstreamStore
	fallbackUpstream *netutil.ProxyConfig
	proxyPort        int
	probeFn          ProbeFunc
	factory          TunnelFactory

	mu                sync.Mutex
	gen               uint64
	activeUpstreamGen uint64
	stopped           bool
	state             VPNState
	runtime           VPNRuntime
	tunnel            Tunnel
	activeLink        string
	activeAntiDPI     bool
	activeBaseText    string
	activeBypass      string
	cooldowns         map[string]time.Time
	lastMtime         time.Time
	lastSize          int64
	lastBypassSig     string
	consecFailures    int
	degradedFailures  int
	nextDegradedRetry time.Time
	workCancel        context.CancelFunc

	reloadWaitMu  sync.Mutex
	reloadReqSeq  uint64
	reloadWaiters []reloadWaiter

	reloadCh   chan struct{}
	probeCh    chan struct{}
	failoverCh chan string
	quit       chan struct{}
	wg         sync.WaitGroup
}

// NewSupervisor creates a VPN Supervisor wired to paths and an optional proxy.UpstreamStore.
func NewSupervisor(paths *config.Paths, upstream *proxy.UpstreamStore, proxyPort int, probeFn ProbeFunc, factory TunnelFactory) *Supervisor {
	if probeFn == nil {
		probeFn = defaultProbeFunc
	}
	if factory == nil {
		factory = func(link, baseText string, antiDPI bool) Tunnel {
			return &ManagedTunnel{
				Link:           link,
				BaseText:       baseText,
				AntiDPI:        antiDPI,
				Paths:          paths,
				StartupTimeout: 6 * time.Second,
				TrackPID:       true,
			}
		}
	}
	var fallback *netutil.ProxyConfig
	if upstream != nil {
		fallback = upstream.Get()
	}
	return &Supervisor{
		paths:            paths,
		upstreamStore:    upstream,
		fallbackUpstream: fallback,
		proxyPort:        proxyPort,
		probeFn:          probeFn,
		factory:          factory,
		runtime:          DefaultVPNRuntime(),
		cooldowns:        make(map[string]time.Time),
		reloadCh:         make(chan struct{}, 1),
		probeCh:          make(chan struct{}, 1),
		failoverCh:       make(chan string, 1),
		quit:             make(chan struct{}),
	}
}

func defaultProbeFunc(ctx context.Context, proxyURL string, checkAntigravity bool) (string, int, string) {
	cfg, err := netutil.ParseProxyURL(proxyURL)
	if err != nil {
		return "error", 0, err.Error()
	}
	code, ms, rErr := checker.ProbeReach(ctx, cfg, 8*time.Second)
	if code == 403 {
		return "blocked", int(ms), "blocked (403)"
	}
	if rErr != "" {
		return "error", int(ms), rErr
	}
	if checkAntigravity {
		v, _, agErr := checker.ProbeAntigravity(ctx, cfg, 8*time.Second)
		if v != "ok" {
			return v, int(ms), agErr
		}
		if geo, gErr := checker.ProbeGeo(ctx, cfg, 4*time.Second); gErr == nil && geo != nil && geo.IsRestricted {
			return "blocked", int(ms), "restricted country: " + geo.CountryCode
		}
		return "ok", int(ms), ""
	}
	return "ok", int(ms), ""
}

// Start launches the background supervisor loop.
func (s *Supervisor) Start(ctx context.Context, initialWait time.Duration) {
	s.wg.Add(1)
	go s.loop(ctx, initialWait)
}

// Stop halts the supervisor loop and stops any active tunnel.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	s.gen++
	cancel := s.workCancel
	s.workCancel = nil
	tun := s.tunnel
	s.tunnel = nil
	s.runtime = DefaultVPNRuntime()
	close(s.quit)
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tun != nil {
		_ = tun.Stop()
	}
	s.wg.Wait()
	if s.upstreamStore != nil {
		_ = s.upstreamStore.Set(s.fallbackUpstream, s.proxyPort)
	}
	if s.paths != nil {
		_ = SaveVPNRuntime(s.paths, DefaultVPNRuntime())
	}
}

// ReloadAndWait signals the supervisor to reload vpn.state.json and waits for the sync cycle to complete.
func (s *Supervisor) ReloadAndWait(ctx context.Context) map[string]any {
	s.reloadWaitMu.Lock()
	s.reloadReqSeq++
	targetSeq := s.reloadReqSeq
	ch := make(chan struct{}, 1)
	s.reloadWaiters = append(s.reloadWaiters, reloadWaiter{seq: targetSeq, ch: ch})
	s.reloadWaitMu.Unlock()

	s.Reload()

	select {
	case <-ch:
	case <-ctx.Done():
	case <-s.quit:
	}
	return s.Status()
}

func (s *Supervisor) notifyReloadWaitersUpTo(seq uint64) {
	s.reloadWaitMu.Lock()
	remaining := s.reloadWaiters[:0]
	var toWake []chan struct{}
	for _, w := range s.reloadWaiters {
		if w.seq <= seq {
			toWake = append(toWake, w.ch)
		} else {
			remaining = append(remaining, w)
		}
	}
	s.reloadWaiters = remaining
	s.reloadWaitMu.Unlock()
	for _, ch := range toWake {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Reload signals the supervisor to reload vpn.state.json and returns current status.
func (s *Supervisor) Reload() map[string]any {
	s.mu.Lock()
	cancel := s.workCancel
	s.workCancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	select {
	case s.reloadCh <- struct{}{}:
	default:
	}
	return s.Status()
}

// VPNReload implements proxy.ControlHandler.
func (s *Supervisor) VPNReload() any {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return s.ReloadAndWait(ctx)
}

// VPNStatus implements proxy.ControlHandler.
func (s *Supervisor) VPNStatus() any { return s.Status() }

// Status returns a snapshot of the supervisor state without blocking on network I/O.
func (s *Supervisor) Status() map[string]any {
	s.mu.Lock()
	rt := s.runtime
	st := s.state
	s.mu.Unlock()

	return map[string]any{
		"enabled":      st.Enabled,
		"running":      rt.Running,
		"status":       rt.Status,
		"proxy_url":    rt.ProxyURL,
		"active_index": rt.ActiveIndex,
		"server_name":  rt.ServerName,
		"last_error":   rt.LastError,
		"server_count": len(st.Servers),
	}
}

// NoteSuccess implements proxy.VPNNotifier.
func (s *Supervisor) NoteSuccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteSuccessLocked()
}

// NoteSuccessGen implements proxy.GenVPNNotifier, ignoring stale generations.
func (s *Supervisor) NoteSuccessGen(gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.activeUpstreamGen {
		return
	}
	s.noteSuccessLocked()
}

func (s *Supervisor) noteSuccessLocked() {
	s.consecFailures = 0
	if s.runtime.Running && s.runtime.ActiveIndex >= 0 && s.runtime.ActiveIndex < len(s.state.Servers) {
		delete(s.cooldowns, s.state.Servers[s.runtime.ActiveIndex].Link)
	}
}

// NoteFailure implements proxy.VPNNotifier without blocking.
func (s *Supervisor) NoteFailure(_ string) {
	s.mu.Lock()
	enabled := s.state.Enabled && s.runtime.Running
	s.consecFailures++
	shouldProbe := enabled && s.consecFailures >= 3
	s.mu.Unlock()

	if shouldProbe {
		select {
		case s.probeCh <- struct{}{}:
		default:
		}
	}
}

// NoteFailureGen implements proxy.GenVPNNotifier, ignoring stale generations.
func (s *Supervisor) NoteFailureGen(gen uint64, reason string) {
	s.mu.Lock()
	if gen != s.activeUpstreamGen {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.NoteFailure(reason)
}

// NoteBlocked implements proxy.VPNNotifier without blocking.
func (s *Supervisor) NoteBlocked(reason string) {
	s.triggerCooldownAndFailover("blocked: " + reason)
}

// NoteBlockedGen implements proxy.GenVPNNotifier, ignoring stale generations.
func (s *Supervisor) NoteBlockedGen(gen uint64, reason string) {
	s.mu.Lock()
	if gen != s.activeUpstreamGen {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.triggerCooldownAndFailover("blocked: " + reason)
}

func (s *Supervisor) triggerCooldownAndFailover(reason string) {
	s.mu.Lock()
	running := s.runtime.Running
	if running && s.runtime.ActiveIndex >= 0 && s.runtime.ActiveIndex < len(s.state.Servers) {
		s.cooldowns[s.state.Servers[s.runtime.ActiveIndex].Link] = time.Now().Add(FailureCooldown)
	}
	s.mu.Unlock()
	if !running {
		return
	}

	select {
	case s.failoverCh <- reason:
	default:
	}
}

func (s *Supervisor) loop(ctx context.Context, initialWait time.Duration) {
	defer s.wg.Done()
	if initialWait > 0 {
		select {
		case <-time.After(initialWait):
		case <-s.quit:
			return
		case <-ctx.Done():
			return
		}
	}

	s.runWork(ctx, s.syncFromDisk)

	ticker := time.NewTicker(WatchdogInterval)
	defer ticker.Stop()
	mtimeTicker := time.NewTicker(2 * time.Second)
	defer mtimeTicker.Stop()

	for {
		select {
		case <-s.quit:
			return
		case <-ctx.Done():
			return
		case <-s.reloadCh:
			s.runWork(ctx, s.syncFromDisk)
		case reason := <-s.failoverCh:
			select {
			case <-s.reloadCh:
				s.runWork(ctx, s.syncFromDisk)
				continue
			default:
			}
			s.runWork(ctx, func(wCtx context.Context) {
				s.handleFailover(wCtx, reason)
			})
		case <-s.probeCh:
			s.runWork(ctx, s.watchdogCheck)
		case <-mtimeTicker.C:
			if s.stateFileChanged() {
				s.runWork(ctx, s.syncFromDisk)
			}
		case <-ticker.C:
			s.runWork(ctx, s.watchdogCheck)
		}
	}
}

func (s *Supervisor) runWork(parent context.Context, fn func(context.Context)) {
	workCtx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		cancel()
		return
	}
	prev := s.workCancel
	s.workCancel = cancel
	s.mu.Unlock()
	if prev != nil {
		prev()
	}

	defer func() {
		cancel()
		s.mu.Lock()
		s.workCancel = nil
		s.mu.Unlock()
	}()
	fn(workCtx)
}

func (s *Supervisor) stateFileChanged() bool {
	if s.paths == nil {
		return false
	}
	changed := false
	if info, err := os.Stat(s.paths.VPNStateFile()); err == nil {
		s.mu.Lock()
		if !info.ModTime().Equal(s.lastMtime) || info.Size() != s.lastSize {
			s.lastMtime = info.ModTime()
			s.lastSize = info.Size()
			changed = true
		}
		s.mu.Unlock()
	}
	bypassSig := bypass.ActiveSignature(s.paths)
	s.mu.Lock()
	if bypassSig != s.lastBypassSig {
		s.lastBypassSig = bypassSig
		changed = true
	}
	s.mu.Unlock()
	return changed
}

func (s *Supervisor) syncFromDisk(ctx context.Context) {
	s.reloadWaitMu.Lock()
	syncSeq := s.reloadReqSeq
	s.reloadWaitMu.Unlock()
	defer func() {
		if ctx.Err() == nil {
			s.notifyReloadWaitersUpTo(syncSeq)
		}
	}()
	if MaintenanceMode() {
		DisableForMaintenance(s.paths)
		s.deactivate(MaintenanceLabel)
		return
	}
	DisableIfPreviousBoot(s.paths)

	st, err := LoadVPNState(s.paths)
	if err != nil {
		return
	}
	if s.paths != nil {
		if info, err := os.Stat(s.paths.VPNStateFile()); err == nil {
			s.mu.Lock()
			s.lastMtime = info.ModTime()
			s.lastSize = info.Size()
			s.mu.Unlock()
		}
	}

	bypassSig := bypass.ActiveSignature(s.paths)

	s.mu.Lock()
	s.state = st
	s.lastBypassSig = bypassSig
	targetIdx := st.ActiveIndex
	if targetIdx < 0 || targetIdx >= len(st.Servers) {
		targetIdx = 0
	}
	unchangedAlive := st.Enabled && len(st.Servers) > 0 &&
		s.tunnel != nil && s.tunnel.IsAlive() && s.runtime.Running &&
		s.activeLink == st.Servers[targetIdx].Link &&
		s.activeAntiDPI == st.AntiDPI &&
		s.activeBaseText == st.BaseText &&
		s.activeBypass == bypassSig
	if unchangedAlive {
		s.runtime.ActiveIndex = targetIdx
		s.runtime.ServerName = st.Servers[targetIdx].Name
		if strings.HasPrefix(s.runtime.LastError, "bypass activation failed") {
			s.runtime.LastError = ""
		}
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	if !st.Enabled || len(st.Servers) == 0 {
		s.deactivate("")
		return
	}
	s.activateBest(ctx, st.ActiveIndex)
}

func (s *Supervisor) watchdogCheck(ctx context.Context) {
	s.mu.Lock()
	enabled := s.state.Enabled
	checkAG := s.state.CheckAntigravity
	tun := s.tunnel
	degraded := s.runtime.Status == "degraded"
	nextRetry := s.nextDegradedRetry
	s.mu.Unlock()

	if !enabled {
		return
	}
	if degraded && !nextRetry.IsZero() && time.Now().Before(nextRetry) {
		return
	}
	if tun == nil || !tun.IsAlive() {
		s.handleFailover(ctx, "tunnel not alive")
		return
	}
	status, _, errMsg := s.probeFn(ctx, tun.ProxyURL(), checkAG)
	if status == "blocked" || status == "error" {
		s.triggerCooldownAndFailover(errMsg)
	}
}

func (s *Supervisor) handleFailover(ctx context.Context, reason string) {
	if stDisk, err := LoadVPNState(s.paths); err == nil && !stDisk.Enabled {
		s.deactivate("")
		return
	}
	s.mu.Lock()
	st := s.state
	curIdx := s.runtime.ActiveIndex
	s.mu.Unlock()

	if !st.Enabled || len(st.Servers) == 0 {
		return
	}
	nextIdx := 0
	if curIdx >= 0 {
		nextIdx = (curIdx + 1) % len(st.Servers)
	}
	_ = reason
	s.activateBest(ctx, nextIdx)
	s.mu.Lock()
	if s.runtime.Status == "degraded" {
		s.degradedFailures++
		backoff := 30 * time.Second
		if s.degradedFailures == 2 {
			backoff = 60 * time.Second
		} else if s.degradedFailures >= 3 {
			backoff = 120 * time.Second
		}
		s.nextDegradedRetry = time.Now().Add(backoff)
	} else {
		s.degradedFailures = 0
		s.nextDegradedRetry = time.Time{}
	}
	s.mu.Unlock()
}

func (s *Supervisor) deactivate(lastErr string) {
	s.mu.Lock()
	s.gen++
	s.consecFailures = 0
	tun := s.tunnel
	s.tunnel = nil
	s.activeLink = ""
	s.activeAntiDPI = false
	s.activeBaseText = ""
	s.activeBypass = ""
	s.runtime = VPNRuntime{
		Running:     false,
		Status:      "disabled",
		ActiveIndex: -1,
		LastError:   lastErr,
	}
	rt := s.runtime
	s.mu.Unlock()

	if tun != nil {
		_ = tun.Stop()
	}
	if s.upstreamStore != nil {
		_ = s.upstreamStore.Set(s.fallbackUpstream, s.proxyPort)
		_, upGen, _ := s.upstreamStore.GetWithGen()
		s.mu.Lock()
		s.activeUpstreamGen = upGen
		s.mu.Unlock()
	}
	if s.paths != nil {
		_ = SaveVPNRuntime(s.paths, rt)
	}
}
