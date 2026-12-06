package proxy

import (
	"fmt"
	"sync"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// VPNNotifier receives proxy-level upstream health signals.
type VPNNotifier interface {
	NoteSuccess()
	NoteFailure(reason string)
	NoteBlocked(reason string)
}

// GenVPNNotifier is an optional extension of VPNNotifier that carries the UpstreamStore generation
// so stale signals from an older tunnel do not affect a newly switched tunnel.
type GenVPNNotifier interface {
	NoteSuccessGen(gen uint64)
	NoteFailureGen(gen uint64, reason string)
	NoteBlockedGen(gen uint64, reason string)
}

// UpstreamStore holds the active upstream proxy configuration in a thread-safe manner.
type UpstreamStore struct {
	mu         sync.RWMutex
	cfg        *netutil.ProxyConfig
	gen        uint64
	killSwitch bool
}

// NewUpstreamStore creates an empty UpstreamStore (direct connection by default).
func NewUpstreamStore() *UpstreamStore {
	return &UpstreamStore{}
}

// Set updates the upstream proxy, clearing kill-switch mode and rejecting self-loops to listenPort.
func (u *UpstreamStore) Set(cfg *netutil.ProxyConfig, listenPort int) error {
	if cfg != nil && netutil.IsSelfProxy(cfg.Host, cfg.Port, listenPort) {
		return fmt.Errorf("refusing self-loop upstream proxy %s on listen port %d", cfg.RedactedString(), listenPort)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.gen++
	u.killSwitch = false
	if cfg == nil {
		u.cfg = nil
		return nil
	}
	cp := *cfg
	u.cfg = &cp
	return nil
}

// SetKillSwitch enables fail-closed mode (blocking non-local outbound traffic while VPN reconnects).
func (u *UpstreamStore) SetKillSwitch(enabled bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.gen++
	u.killSwitch = enabled
	if enabled {
		u.cfg = nil
	}
}

// IsKillSwitch reports whether fail-closed kill-switch mode is active.
func (u *UpstreamStore) IsKillSwitch() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.killSwitch
}

// Get returns a copy of the current upstream proxy configuration, or nil for direct connections.
func (u *UpstreamStore) Get() *netutil.ProxyConfig {
	cfg, _, _ := u.GetWithGen()
	return cfg
}

// GetWithGen returns the current upstream proxy config, its generation counter, and kill-switch state.
func (u *UpstreamStore) GetWithGen() (*netutil.ProxyConfig, uint64, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.cfg == nil {
		return nil, u.gen, u.killSwitch
	}
	cp := *u.cfg
	return &cp, u.gen, u.killSwitch
}

// Display returns a redacted string representation of the active upstream, or "direct".
func (u *UpstreamStore) Display() string {
	cfg := u.Get()
	if cfg == nil {
		return "direct"
	}
	return cfg.RedactedString()
}
