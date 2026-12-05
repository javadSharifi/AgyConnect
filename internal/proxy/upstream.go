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

// UpstreamStore holds the active upstream proxy configuration in a thread-safe manner.
type UpstreamStore struct {
	mu  sync.RWMutex
	cfg *netutil.ProxyConfig
}

// NewUpstreamStore creates an empty UpstreamStore (direct connection by default).
func NewUpstreamStore() *UpstreamStore {
	return &UpstreamStore{}
}

// Set updates the upstream proxy, rejecting self-loops to listenPort.
func (u *UpstreamStore) Set(cfg *netutil.ProxyConfig, listenPort int) error {
	if cfg != nil && netutil.IsSelfProxy(cfg.Host, cfg.Port, listenPort) {
		return fmt.Errorf("refusing self-loop upstream proxy %s on listen port %d", cfg.RedactedString(), listenPort)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if cfg == nil {
		u.cfg = nil
		return nil
	}
	cp := *cfg
	u.cfg = &cp
	return nil
}

// Get returns a copy of the current upstream proxy configuration, or nil for direct connections.
func (u *UpstreamStore) Get() *netutil.ProxyConfig {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.cfg == nil {
		return nil
	}
	cp := *u.cfg
	return &cp
}

// Display returns a redacted string representation of the active upstream, or "direct".
func (u *UpstreamStore) Display() string {
	cfg := u.Get()
	if cfg == nil {
		return "direct"
	}
	return cfg.RedactedString()
}
