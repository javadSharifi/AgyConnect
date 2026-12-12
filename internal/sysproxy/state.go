package sysproxy

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// State persists the AgyConnect-managed system proxy configuration and
// the user's previous OS proxy settings for clean restoration.
type State struct {
	Enabled        bool     `json:"enabled"`
	RestorePending bool     `json:"restore_pending,omitempty"`
	Host           string   `json:"host,omitempty"`
	Port           int      `json:"port,omitempty"`
	PrevEnabled    bool     `json:"prev_enabled"`
	PrevServer     string   `json:"prev_server,omitempty"`
	PrevOverride   string   `json:"prev_override,omitempty"`
	Services       []string `json:"services,omitempty"`
}

// StatusInfo describes the live system proxy state for the API and UI.
type StatusInfo struct {
	Enabled   bool   `json:"enabled"`
	Active    bool   `json:"active"`
	Address   string `json:"address,omitempty"`
	Supported bool   `json:"supported"`
}

var mu sync.Mutex

// StatePath returns the path to system_proxy.json inside paths.BaseDir.
func StatePath(paths *config.Paths) string {
	if paths == nil {
		return ""
	}
	return filepath.Join(paths.BaseDir, "system_proxy.json")
}

// LoadState reads the persisted system proxy state, returning a zero State if missing.
func LoadState(paths *config.Paths) (State, error) {
	p := StatePath(paths)
	if p == "" {
		return State{}, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return State{}, nil
		}
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, err
	}
	return st, nil
}

// SaveState writes st atomically to system_proxy.json.
func SaveState(paths *config.Paths, st State) error {
	p := StatePath(paths)
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(p, data, 0o600)
}

func isOwnProxyAddr(addr, host string, port int) bool {
	clean := strings.TrimSpace(addr)
	if clean == "" {
		return false
	}
	if clean == net.JoinHostPort(host, strconv.Itoa(port)) {
		return true
	}
	if clean == net.JoinHostPort("127.0.0.1", strconv.Itoa(config.DefaultPort)) {
		return true
	}
	for _, fp := range config.FallbackPorts {
		if clean == net.JoinHostPort("127.0.0.1", strconv.Itoa(fp)) {
			return true
		}
	}
	return false
}

// Enable configures the OS system proxy to route traffic through host:port.
func Enable(paths *config.Paths, host string, port int) error {
	mu.Lock()
	defer mu.Unlock()

	st, _ := LoadState(paths)
	return enableLocked(paths, st, host, port)
}

func enableLocked(paths *config.Paths, st State, host string, port int) error {
	if !IsSupported() {
		return fmt.Errorf("system proxy toggle is not supported on this environment")
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid proxy port %d", port)
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}

	if !st.Enabled && !st.RestorePending {
		prev, err := queryOSProxy()
		if err == nil && !isOwnProxyAddr(prev.Server, host, port) {
			st.PrevEnabled = prev.Enabled
			st.PrevServer = prev.Server
			st.PrevOverride = prev.Override
			st.Services = prev.Services
		}
	}

	if err := applyOSProxy(host, port); err != nil {
		return err
	}

	st.Enabled = true
	st.RestorePending = false
	st.Host = host
	st.Port = port
	return SaveState(paths, st)
}

// SuspendForRestart restores the previous OS proxy while a replacement daemon starts.
func SuspendForRestart(paths *config.Paths) error {
	mu.Lock()
	defer mu.Unlock()

	st, err := LoadState(paths)
	if err != nil || !st.Enabled {
		return err
	}
	return suspendLocked(paths, st)
}

func suspendLocked(paths *config.Paths, st State) error {
	if !IsSupported() {
		return fmt.Errorf("system proxy toggle is not supported on this environment")
	}
	if !st.RestorePending {
		// Record intent before changing OS settings so it survives a startup failure.
		st.RestorePending = true
		if err := SaveState(paths, st); err != nil {
			return err
		}
	}
	if err := restoreOSProxy(st); err != nil {
		return err
	}
	st.Enabled = false
	return SaveState(paths, st)
}

// RestoreAfterRestart applies pending intent, or moves an active system proxy to the healthy port.
func RestoreAfterRestart(paths *config.Paths, host string, port int) error {
	mu.Lock()
	defer mu.Unlock()

	st, err := LoadState(paths)
	if err != nil || (!st.RestorePending && (!st.Enabled || st.Port == port)) {
		return err
	}
	return enableLocked(paths, st, host, port)
}

// CancelPendingRestore discards intent when the user explicitly pauses the proxy.
func CancelPendingRestore(paths *config.Paths) error {
	mu.Lock()
	defer mu.Unlock()

	st, err := LoadState(paths)
	if err != nil || !st.RestorePending {
		return err
	}
	st.RestorePending = false
	if !st.Enabled {
		st = State{}
	}
	return SaveState(paths, st)
}

// Disable turns off the AgyConnect-managed OS proxy and clears any pending restore.
func Disable(paths *config.Paths) error {
	mu.Lock()
	defer mu.Unlock()

	st, _ := LoadState(paths)
	if st.RestorePending && !st.Enabled {
		return SaveState(paths, State{})
	}
	return disableLocked(paths, st)
}

func disableLocked(paths *config.Paths, st State) error {
	if !IsSupported() {
		return nil
	}
	if err := restoreOSProxy(st); err != nil {
		return err
	}
	return SaveState(paths, State{})
}

// DisableIfActive restores previous settings while preserving pending replacement intent.
func DisableIfActive(paths *config.Paths) error {
	mu.Lock()
	defer mu.Unlock()

	st, err := LoadState(paths)
	if err != nil || !st.Enabled {
		return err
	}
	if st.RestorePending {
		return suspendLocked(paths, st)
	}
	return disableLocked(paths, st)
}

// Status returns the live system proxy status, cross-checking OS settings against persisted state.
func Status(paths *config.Paths, proxyPort int) StatusInfo {
	supported := IsSupported()
	info := StatusInfo{
		Supported: supported,
	}
	if !supported {
		return info
	}

	mu.Lock()
	st, _ := LoadState(paths)
	mu.Unlock()

	osState, err := queryOSProxy()
	if err != nil {
		info.Enabled = st.Enabled
		if st.Enabled && st.Port > 0 {
			host := st.Host
			if host == "" {
				host = "127.0.0.1"
			}
			info.Address = net.JoinHostPort(host, strconv.Itoa(st.Port))
		}
		return info
	}

	expectedHost := st.Host
	if expectedHost == "" {
		expectedHost = "127.0.0.1"
	}
	expectedPort := st.Port
	if expectedPort <= 0 {
		expectedPort = proxyPort
	}
	expectedAddr := ""
	if expectedPort > 0 {
		expectedAddr = net.JoinHostPort(expectedHost, strconv.Itoa(expectedPort))
	}

	active := osState.Enabled && expectedAddr != "" && strings.EqualFold(strings.TrimSpace(osState.Server), expectedAddr)
	if proxyPort > 0 && st.Port > 0 && st.Port != proxyPort {
		active = false
	}
	info.Active = active
	info.Enabled = active
	if active {
		info.Address = expectedAddr
	}
	return info
}
