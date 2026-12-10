package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// ProxyDaemonController decouples VPN pool commands from internal/launcher.
type ProxyDaemonController interface {
	FindHealthyPort(preferred int) int
	RestartProxy(preferred int) (int, error)
}

// PreferredPortProvider is an optional interface for ProxyDaemonController to supply a custom port.
type PreferredPortProvider interface {
	PreferredPort() int
}

func ctrlPreferredPort(ctrl ProxyDaemonController) int {
	if pp, ok := ctrl.(PreferredPortProvider); ok {
		if p := pp.PreferredPort(); p > 0 {
			return p
		}
	}
	return config.DefaultPort
}

// SendProxyControl sends an authenticated request to /_agy_vpn_status or /_agy_vpn_reload.
func SendProxyControl(ctx context.Context, port int, path string, paths *config.Paths, timeout time.Duration) (map[string]any, error) {
	if port <= 0 || paths == nil {
		return nil, fmt.Errorf("invalid port or nil paths")
	}
	tokBytes, err := os.ReadFile(paths.TokenFile())
	if err != nil {
		return nil, fmt.Errorf("read proxy token: %w", err)
	}
	token := strings.TrimSpace(string(tokBytes))
	if token == "" {
		return nil, fmt.Errorf("empty proxy token")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	method := http.MethodGet
	if path == "/_agy_vpn_reload" {
		method = http.MethodPost
	}
	host := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	req, err := http.NewRequestWithContext(ctx, method, "http://"+host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("X-Agy-Token", token)

	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy control %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode control response: %w", err)
	}
	return out, nil
}

// GetActiveProxyURL returns the active VPN proxy URL if enabled, healthy, and TCP-reachable.
func GetActiveProxyURL(paths *config.Paths) string {
	if paths == nil || MaintenanceMode() {
		return ""
	}
	st, err := LoadVPNState(paths)
	if err != nil || !st.Enabled {
		return ""
	}
	rt, err := LoadVPNRuntime(paths)
	if err != nil || !rt.Running || rt.ProxyURL == "" {
		return ""
	}
	cfg, err := netutil.ParseProxyURL(rt.ProxyURL)
	if err != nil {
		return ""
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), 400*time.Millisecond)
	if err != nil {
		return ""
	}
	_ = c.Close()
	return rt.ProxyURL
}

// SyncProxyDaemon notifies the running proxy daemon to reload VPN state, or restarts it if needed.
func SyncProxyDaemon(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController, preferredPort int) (map[string]any, error) {
	if ctrl == nil {
		return nil, nil
	}
	port := ctrl.FindHealthyPort(preferredPort)
	if port > 0 {
		if res, err := SendProxyControl(ctx, port, "/_agy_vpn_reload", paths, 15*time.Second); err == nil {
			return res, nil
		}
	}
	newPort, err := ctrl.RestartProxy(preferredPort)
	if err != nil {
		return nil, err
	}
	return SendProxyControl(ctx, newPort, "/_agy_vpn_status", paths, 5*time.Second)
}

// ActivateVPNPool persists servers, enables the built-in VPN, and syncs the proxy daemon.
func ActivateVPNPool(ctx context.Context, paths *config.Paths, servers []ServerEntry, baseText string, antiDPI, checkAG bool, ctrl ProxyDaemonController) error {
	if len(servers) == 0 {
		return fmt.Errorf("cannot activate empty server pool")
	}
	st := VPNState{
		Enabled:          true,
		ActiveIndex:      0,
		BaseText:         baseText,
		AntiDPI:          antiDPI,
		CheckAntigravity: checkAG,
		Servers:          servers,
	}
	err := UpdateVPNState(ctx, paths, func(dst *VPNState) (bool, error) {
		*dst = st
		return true, nil
	})
	if err != nil {
		return err
	}
	_, err = SyncProxyDaemon(ctx, paths, ctrl, ctrlPreferredPort(ctrl))
	return err
}

var ErrEmptyVPNPool = errors.New("no saved servers in pool")

// ConnectSavedVPNPool enables the saved selection or falls back to the first saved server.
func ConnectSavedVPNPool(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController, preferredPort int) error {
	return syncVPNSelection(ctx, paths, ctrl, preferredPort, nil)
}

// SwitchVPNServer switches the active index in vpn.state.json and reloads the proxy daemon.
func SwitchVPNServer(ctx context.Context, paths *config.Paths, index int, ctrl ProxyDaemonController) error {
	return syncVPNSelection(ctx, paths, ctrl, ctrlPreferredPort(ctrl), &index)
}

func syncVPNSelection(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController, preferredPort int, requestedIndex *int) error {
	var previous VPNState
	var newIndex int
	err := UpdateVPNState(ctx, paths, func(st *VPNState) (bool, error) {
		if len(st.Servers) == 0 {
			return false, ErrEmptyVPNPool
		}
		previous = *st
		newIndex = st.ActiveIndex
		if requestedIndex != nil {
			newIndex = *requestedIndex
			if newIndex < 0 || newIndex >= len(st.Servers) {
				return false, fmt.Errorf("server index %d out of range [0..%d)", newIndex, len(st.Servers))
			}
		} else if newIndex < 0 || newIndex >= len(st.Servers) {
			newIndex = 0
		}
		st.ActiveIndex = newIndex
		st.Enabled = true
		return true, nil
	})
	if err != nil {
		return err
	}
	_, syncErr := SyncProxyDaemon(ctx, paths, ctrl, preferredPort)
	if syncErr == nil {
		return nil
	}
	if err := UpdateVPNState(context.WithoutCancel(ctx), paths, func(st *VPNState) (bool, error) {
		if !st.Enabled || st.ActiveIndex != newIndex || !slices.EqualFunc(st.Servers, previous.Servers, func(a, b ServerEntry) bool {
			return a.Link == b.Link
		}) {
			return false, nil
		}
		st.Enabled = previous.Enabled
		st.ActiveIndex = previous.ActiveIndex
		st.BootTime = previous.BootTime
		return true, nil
	}); err != nil {
		return errors.Join(syncErr, fmt.Errorf("restore previous VPN selection: %w", err))
	}
	return syncErr
}

// FailoverNextServer advances ActiveIndex to the next server in the saved pool.
func FailoverNextServer(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController) error {
	st, err := LoadVPNState(paths)
	if err != nil {
		return err
	}
	if len(st.Servers) == 0 {
		return fmt.Errorf("no saved servers")
	}
	curIdx := st.ActiveIndex
	if rt, rErr := LoadVPNRuntime(paths); rErr == nil && rt.Running && rt.ActiveIndex >= 0 && rt.ActiveIndex < len(st.Servers) {
		curIdx = rt.ActiveIndex
	}
	next := (curIdx + 1) % len(st.Servers)
	return SwitchVPNServer(ctx, paths, next, ctrl)
}

// DisableBuiltinVPN disables the built-in VPN in vpn.state.json and reloads the proxy daemon if running.
func DisableBuiltinVPN(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController) error {
	err := UpdateVPNState(ctx, paths, func(st *VPNState) (bool, error) {
		st.Enabled = false
		return true, nil
	})
	if err != nil {
		return err
	}
	rt := DefaultVPNRuntime()
	rt.Status = "disabled"
	_ = SaveVPNRuntime(paths, rt)
	if ctrl != nil {
		if port := ctrl.FindHealthyPort(ctrlPreferredPort(ctrl)); port > 0 {
			_, _ = SendProxyControl(ctx, port, "/_agy_vpn_reload", paths, 15*time.Second)
		}
	}
	return nil
}

// ClearSavedVPNPool disables the VPN and clears all saved servers.
func ClearSavedVPNPool(ctx context.Context, paths *config.Paths, ctrl ProxyDaemonController) error {
	err := UpdateVPNState(ctx, paths, func(st *VPNState) (bool, error) {
		*st = DefaultVPNState()
		return true, nil
	})
	if err != nil {
		return err
	}
	rt := DefaultVPNRuntime()
	rt.Status = "disabled"
	_ = SaveVPNRuntime(paths, rt)
	if ctrl != nil {
		if port := ctrl.FindHealthyPort(ctrlPreferredPort(ctrl)); port > 0 {
			_, _ = SendProxyControl(ctx, port, "/_agy_vpn_reload", paths, 15*time.Second)
		}
	}
	return nil
}
