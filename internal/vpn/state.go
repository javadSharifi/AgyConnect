package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	DefaultTopSpeedCount = 5
	DefaultMaxPool       = 15
	WatchdogInterval     = 25 * time.Second
	FailureCooldown      = 45 * time.Second
	DegradedRetry        = 30 * time.Second
	MaintenanceEnv       = "AGY_VPN_MAINTENANCE"
	MaintenanceLabel     = "Under Maintenance"
)

// ServerEntry represents a saved or benchmarked VPN server candidate.
type ServerEntry struct {
	Name        string  `json:"name"`
	Protocol    string  `json:"protocol"`
	Link        string  `json:"link"`
	Status      string  `json:"status,omitempty"`
	LatencyMs   int64   `json:"latency_ms,omitempty"`
	SpeedKbps   float64 `json:"speed_kbps,omitempty"`
	CountryCode string  `json:"country_code,omitempty"`
}

// FlexTimestamp marshals as a v1-compatible Unix epoch float64 and unmarshals both float64 and RFC3339 strings.
type FlexTimestamp float64

// UnmarshalJSON accepts either a JSON number (v1) or an RFC3339 string.
func (t *FlexTimestamp) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*t = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		if ts, err := time.Parse(time.RFC3339, str); err == nil {
			*t = FlexTimestamp(ts.Unix())
		}
		return nil
	}
	var f float64
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	*t = FlexTimestamp(f)
	return nil
}

// FlexEpoch unmarshals integer or floating-point Unix timestamps (and null).
type FlexEpoch int64

// UnmarshalJSON accepts int, float, or null.
func (e *FlexEpoch) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*e = 0
		return nil
	}
	var f float64
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	*e = FlexEpoch(int64(f))
	return nil
}

// VPNState is the persisted configuration and server pool stored in vpn_state.json.
type VPNState struct {
	Enabled          bool          `json:"enabled"`
	ActiveIndex      int           `json:"active_index"`
	BaseText         string        `json:"base_text,omitempty"`
	AntiDPI          bool          `json:"anti_dpi"`
	CheckAntigravity bool          `json:"check_antigravity,omitempty"`
	BootTime         FlexEpoch     `json:"boot_time,omitempty"`
	UpdatedAt        FlexTimestamp `json:"updated_at,omitempty"`
	Servers          []ServerEntry `json:"servers"`
}

// VPNRuntime is the live tunnel status persisted in vpn_runtime.json.
type VPNRuntime struct {
	Running     bool          `json:"running"`
	Status      string        `json:"status"` // disabled, connecting, connected, degraded, error
	ProxyURL    string        `json:"proxy_url,omitempty"`
	ActiveIndex int           `json:"active_index"`
	ServerName  string        `json:"server_name,omitempty"`
	LastError   string        `json:"last_error,omitempty"`
	UpdatedAt   FlexTimestamp `json:"updated_at,omitempty"`
}

// QuickVerifySummary summarizes a QuickVerifySavedPool run.
type QuickVerifySummary struct {
	Total   int  `json:"total"`
	Alive   int  `json:"alive"`
	Removed int  `json:"removed"`
	Skipped bool `json:"skipped"`
}

// DefaultVPNState returns an initialized disabled VPNState.
func DefaultVPNState() VPNState {
	return VPNState{
		Enabled: false,
		Servers: []ServerEntry{},
	}
}

// DefaultVPNRuntime returns an initialized disabled VPNRuntime.
func DefaultVPNRuntime() VPNRuntime {
	return VPNRuntime{
		Running:     false,
		Status:      "disabled",
		ActiveIndex: -1,
	}
}

// MaintenanceMode reports whether AGY_VPN_MAINTENANCE is enabled.
func MaintenanceMode() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(MaintenanceEnv)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// DisableForMaintenance disables persisted VPN state when MaintenanceMode is active.
func DisableForMaintenance(paths *config.Paths) bool {
	if !MaintenanceMode() || paths == nil {
		return false
	}
	changed := false
	_ = UpdateVPNState(context.Background(), paths, func(st *VPNState) (bool, error) {
		if !st.Enabled {
			return false, nil
		}
		st.Enabled = false
		changed = true
		return true, nil
	})
	return changed
}

// IsStateFromPreviousBoot reports whether state was enabled during an earlier OS boot.
func IsStateFromPreviousBoot(state VPNState, currentBoot int64) bool {
	if !state.Enabled || state.BootTime <= 0 || currentBoot <= 0 {
		return false
	}
	diff := currentBoot - int64(state.BootTime)
	if diff < 0 {
		diff = -diff
	}
	return diff > 60
}

// DisableIfPreviousBoot disables VPN state if it was enabled before the current OS boot.
func DisableIfPreviousBoot(paths *config.Paths) bool {
	if paths == nil {
		return false
	}
	boot, ok := GetBootEpoch()
	if !ok {
		return false
	}
	changed := false
	_ = UpdateVPNState(context.Background(), paths, func(st *VPNState) (bool, error) {
		if !st.Enabled || !IsStateFromPreviousBoot(*st, boot) {
			return false, nil
		}
		st.Enabled = false
		st.BootTime = 0
		changed = true
		return true, nil
	})
	return changed
}

// UpdateVPNState performs a cross-process locked read-modify-write of vpn_state.json.
func UpdateVPNState(ctx context.Context, paths *config.Paths, fn func(*VPNState) (bool, error)) error {
	if paths == nil {
		return fmt.Errorf("nil paths")
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	unlock, err := acquireVPNStateLock(lockCtx, paths)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := LoadVPNState(paths)
	if err != nil {
		return err
	}
	save, err := fn(&st)
	if err != nil {
		return err
	}
	if !save {
		return nil
	}
	return SaveVPNState(paths, st)
}

// LoadVPNState reads vpn.state.json, returning DefaultVPNState if missing.
func LoadVPNState(paths *config.Paths) (VPNState, error) {
	if paths == nil {
		return DefaultVPNState(), fmt.Errorf("nil paths")
	}
	raw, err := os.ReadFile(paths.VPNStateFile())
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultVPNState(), nil
		}
		return DefaultVPNState(), err
	}
	var st VPNState
	if err := json.Unmarshal(raw, &st); err != nil {
		return DefaultVPNState(), err
	}
	if st.Servers == nil {
		st.Servers = []ServerEntry{}
	}
	return st, nil
}

// SaveVPNState atomically persists VPNState to vpn_state.json.
func SaveVPNState(paths *config.Paths, st VPNState) error {
	if paths == nil {
		return fmt.Errorf("nil paths")
	}
	st.UpdatedAt = FlexTimestamp(time.Now().Unix())
	if !st.Enabled {
		st.BootTime = 0
	} else if boot, ok := GetBootEpoch(); ok && st.BootTime == 0 {
		st.BootTime = FlexEpoch(boot)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(paths.VPNStateFile(), data, 0o600)
}

// LoadVPNRuntime reads vpn.runtime.json, returning DefaultVPNRuntime if missing.
func LoadVPNRuntime(paths *config.Paths) (VPNRuntime, error) {
	if paths == nil {
		return DefaultVPNRuntime(), fmt.Errorf("nil paths")
	}
	raw, err := os.ReadFile(paths.VPNRuntimeFile())
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultVPNRuntime(), nil
		}
		return DefaultVPNRuntime(), err
	}
	var rt VPNRuntime
	if err := json.Unmarshal(raw, &rt); err != nil {
		return DefaultVPNRuntime(), err
	}
	return rt, nil
}

// SaveVPNRuntime atomically persists VPNRuntime to vpn_runtime.json.
func SaveVPNRuntime(paths *config.Paths, rt VPNRuntime) error {
	if paths == nil {
		return fmt.Errorf("nil paths")
	}
	rt.UpdatedAt = FlexTimestamp(time.Now().Unix())
	data, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(paths.VPNRuntimeFile(), data, 0o600)
}

// FormatSpeed formats kbps into a human-readable rate string.
func FormatSpeed(speedKbps float64) string {
	if speedKbps <= 0 {
		return "0 kbps"
	}
	if speedKbps >= 1000 {
		return fmt.Sprintf("%.1f Mbps", speedKbps/1000.0)
	}
	return fmt.Sprintf("%.0f kbps", speedKbps)
}

// ResultToServerEntry converts a checker.ConfigResult to a ServerEntry.
func ResultToServerEntry(res checker.ConfigResult) ServerEntry {
	var speed float64
	if res.Speed != nil {
		speed = res.Speed.SpeedKbps
	}
	var cc string
	if res.Geo != nil {
		cc = res.Geo.CountryCode
	}
	return ServerEntry{
		Name:        res.Name,
		Protocol:    res.Protocol,
		Link:        res.Link,
		Status:      res.Status,
		LatencyMs:   res.LatencyMs,
		SpeedKbps:   speed,
		CountryCode: cc,
	}
}

// LinkToServerEntry parses link into a ServerEntry.
func LinkToServerEntry(link, _ string) ServerEntry {
	name, out, direct, err := checker.ParseLink(link)
	if err != nil {
		return ServerEntry{Name: link, Protocol: "invalid", Link: link}
	}
	proto := "proxy"
	if direct == "socks5" {
		proto = "socks5"
	} else if direct == "" && out != nil {
		if p, ok := out["protocol"].(string); ok {
			proto = p
		}
	}
	return ServerEntry{
		Name:     name,
		Protocol: proto,
		Link:     link,
	}
}

// CleanupOrphanConfigs removes stale agy_vpn_*.json and agy_xray_err_*.log files
// when no managed xray PID is alive.
func CleanupOrphanConfigs(paths *config.Paths, isPIDAlive func(int) bool) int {
	if paths != nil {
		pidPath := filepath.Join(paths.BaseDir, "vpn_xray.pid")
		if raw, err := os.ReadFile(pidPath); err == nil {
			if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
				if isPIDAlive != nil && isPIDAlive(pid) {
					return 0
				}
			}
			_ = os.Remove(pidPath)
		}
	}

	dirs := []string{os.TempDir()}
	if paths != nil {
		dirs = append(dirs, paths.BaseDir, filepath.Join(paths.BaseDir, "runtime"))
	}

	removed := 0
	seen := make(map[string]bool)
	for _, dir := range dirs {
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if (strings.HasPrefix(n, "agy_vpn_") && strings.HasSuffix(n, ".json")) ||
				(strings.HasPrefix(n, "agy_xray_err_") && strings.HasSuffix(n, ".log")) {
				if dir == os.TempDir() {
					if info, iErr := e.Info(); iErr == nil && time.Since(info.ModTime()) < 5*time.Minute {
						continue
					}
				}
				if os.Remove(filepath.Join(dir, n)) == nil {
					removed++
				}
			}
		}
	}
	return removed
}
