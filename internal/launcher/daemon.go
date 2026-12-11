package launcher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

// IsProxyHealthy checks GET /_agy_proxy_health for 200 OK and X-Agy-Proxy: 1.
func IsProxyHealthy(port int, timeout time.Duration) bool {
	healthy, _, _, _ := probeProxyHealth(port, timeout)
	return healthy
}

func probeProxyHealth(port int, timeout time.Duration) (healthy bool, pid int, hasCapture bool, dirTag string) {
	if port <= 0 {
		return false, 0, false, ""
	}
	if timeout <= 0 {
		timeout = 150 * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/_agy_proxy_health", port))
	if err != nil {
		return false, 0, false, ""
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agy-Proxy") != "1" {
		return false, 0, false, ""
	}
	if rawPID := strings.TrimSpace(resp.Header.Get("X-Agy-Proxy-PID")); rawPID != "" {
		if parsed, convErr := strconv.Atoi(rawPID); convErr == nil && parsed > 0 {
			pid = parsed
		}
	}
	hasCapture = resp.Header.Get("X-Agy-Proxy-Capture") == "1"
	dirTag = strings.TrimSpace(resp.Header.Get("X-Agy-Proxy-Dir"))
	return true, pid, hasCapture, dirTag
}

// ReadPortFile reads proxy.port, returning 0 if missing or invalid.
func ReadPortFile(paths *config.Paths) int {
	if paths == nil {
		return 0
	}
	raw, err := os.ReadFile(paths.PortFile())
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// ReadPIDFile reads an integer PID from path, returning 0 if missing or invalid.
func ReadPIDFile(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func isHealthyPortForDir(port int, timeout time.Duration, localDir string) bool {
	ok, _, _, remoteDir := probeProxyHealth(port, timeout)
	if !ok {
		return false
	}
	return localDir == "" || remoteDir == "" || remoteDir == localDir
}

// FindHealthyPort checks proxy.port, preferred, and optionally config.FallbackPorts concurrently.
func FindHealthyPort(preferred int, paths *config.Paths, checkFallbacks bool) int {
	localDir := ""
	if paths != nil {
		localDir = config.ProxyDirTag(paths.BaseDir)
	}
	if p := ReadPortFile(paths); p > 0 && isHealthyPortForDir(p, 150*time.Millisecond, localDir) {
		return p
	}
	if preferred > 0 && isHealthyPortForDir(preferred, 150*time.Millisecond, localDir) {
		return preferred
	}
	if !checkFallbacks {
		return 0
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	found := 0
	candidates := append(append([]int(nil), config.FallbackPorts...), 18899, 28899)
	for _, p := range candidates {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			if isHealthyPortForDir(port, 150*time.Millisecond, localDir) {
				mu.Lock()
				if found == 0 || port < found {
					found = port
				}
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return found
}

// StartProxyDaemon ensures a healthy proxy daemon is running, spawning one if needed.
func StartProxyDaemon(ctx context.Context, paths *config.Paths, preferredPort int, exePath string) (int, error) {
	if preferredPort <= 0 {
		preferredPort = config.DefaultPort
	}
	if paths != nil && paths.BaseDir != "" {
		_ = config.EnsureDir(paths.BaseDir, 0o700)
		lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		unlock, lErr := acquireGlobalTakeoverLock(lockCtx, filepath.Join(paths.BaseDir, "proxy_start.lock"))
		cancel()
		if lErr == nil {
			defer unlock()
		}
	}
	if conflicts := DetectConflictingUnlockers(preferredPort, paths); len(conflicts) > 0 {
		config.LogInfo("launcher", "auto-resolving conflicting unlockers: %s", strings.Join(conflicts, ", "))
		_ = ResolveConflictingUnlockers()
	}
	_ = SetProxyPaused(paths, false)
	localDir := ""
	wasSysProxyEnabled := false
	stoppedStale := false
	if paths != nil {
		localDir = config.ProxyDirTag(paths.BaseDir)
		if st, err := sysproxy.LoadState(paths); err == nil && st.Enabled {
			wasSysProxyEnabled = true
		}
	}
	if p := FindHealthyPort(preferredPort, paths, true); p > 0 {
		_, remotePID, hasCapture, remoteDir := probeProxyHealth(p, 250*time.Millisecond)
		filePID := 0
		if paths != nil {
			filePID = ReadPIDFile(paths.PIDFile())
		}
		otherDirDaemon := localDir != "" && remoteDir != "" && remoteDir != localDir
		staleDaemon := !otherDirDaemon && (!hasCapture || (paths != nil && remotePID > 0 && (filePID == 0 || filePID != remotePID)))
		if !otherDirDaemon && !staleDaemon {
			if st, err := sysproxy.LoadState(paths); err == nil && st.Enabled && st.Port != p {
				_ = sysproxy.Enable(paths, "127.0.0.1", p)
			}
			return p, nil
		}
		if staleDaemon {
			config.LogInfo("launcher", "replacing stale/legacy proxy daemon on port %d (remote_pid=%d file_pid=%d capture=%v)", p, remotePID, filePID, hasCapture)
			_ = StopProxyDaemon(paths, preferredPort)
			stoppedStale = true
			if remotePID > 0 && remotePID != os.Getpid() && PIDAlive(remotePID) {
				_ = StopProcessTree(remotePID)
			}
			waitDead := time.Now().Add(2 * time.Second)
			for time.Now().Before(waitDead) && IsProxyHealthy(p, 100*time.Millisecond) {
				time.Sleep(50 * time.Millisecond)
			}
		} else {
			config.LogInfo("launcher", "port %d belongs to another AgyConnect profile (%s); starting isolated proxy daemon", p, remoteDir)
		}
	}
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return 0, fmt.Errorf("resolve executable path: %w", err)
		}
	}
	if paths != nil {
		_ = config.EnsureDir(paths.BaseDir, 0o700)
	}

	args := []string{"proxy", "--port", strconv.Itoa(preferredPort)}
	cmd := exec.Command(exePath, args...)
	configureDetachedDaemon(cmd)
	envOverrides := map[string]string{ManagedChildEnvKey: "1"}
	if paths != nil {
		envOverrides["AGY_PROXY_DIR"] = paths.BaseDir
		if lf, err := os.OpenFile(paths.LogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			cmd.Stdout = lf
			cmd.Stderr = lf
			defer lf.Close()
		}
	}
	cmd.Env = mergeEnv(stripProxyEnv(os.Environ()), envOverrides)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start proxy daemon: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if paths == nil {
			if p := FindHealthyPort(preferredPort, nil, true); p > 0 {
				return p, nil
			}
		} else if p := ReadPortFile(paths); p > 0 {
			if ok, _, _, remoteDir := probeProxyHealth(p, 150*time.Millisecond); ok && (localDir == "" || remoteDir == "" || remoteDir == localDir) {
				caPEM := filepath.Join(paths.CADir(), "ca.pem")
				if _, err := os.Stat(caPEM); err == nil {
					if st, sErr := sysproxy.LoadState(paths); (stoppedStale && wasSysProxyEnabled) || (sErr == nil && st.Enabled && st.Port != p) {
						_ = sysproxy.Enable(paths, "127.0.0.1", p)
					}
					return p, nil
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return 0, fmt.Errorf("proxy daemon did not become healthy within 8s")
}

// StopProxyDaemon disables active system proxy, stops proxy/xray processes,
// resets vpn runtime, and removes runtime files (preserving watch.pid for OS service).
func StopProxyDaemon(paths *config.Paths, _ int) error {
	if paths == nil {
		return nil
	}
	_ = sysproxy.DisableIfActive(paths)
	for _, pidPath := range []string{
		paths.PIDFile(),
		filepath.Join(paths.BaseDir, "vpn_xray.pid"),
	} {
		if pid := ReadPIDFile(pidPath); pid > 0 && PIDAlive(pid) {
			_ = StopProcessTree(pid)
		}
		_ = os.Remove(pidPath)
	}

	_ = vpn.SaveVPNRuntime(paths, vpn.DefaultVPNRuntime())
	_ = os.Remove(paths.PIDFile())
	_ = os.Remove(paths.PortFile())
	_ = os.Remove(paths.TokenFile())
	return nil
}

// ProxyPausedPath returns the marker file path indicating the user manually stopped the proxy.
func ProxyPausedPath(paths *config.Paths) string {
	if paths == nil || paths.BaseDir == "" {
		return ""
	}
	return filepath.Join(paths.BaseDir, "proxy_paused")
}

func stripProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SOCKS_PROXY":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// IsProxyPaused reports whether the proxy was explicitly paused/stopped by the user.
func IsProxyPaused(paths *config.Paths) bool {
	p := ProxyPausedPath(paths)
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// SetProxyPaused sets or clears the user-paused marker so the background watcher does not restart a stopped proxy.
func SetProxyPaused(paths *config.Paths, paused bool) error {
	p := ProxyPausedPath(paths)
	if p == "" {
		return nil
	}
	if !paused {
		err := os.Remove(p)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return config.AtomicWriteFile(p, []byte("1\n"), 0o644)
}

var (
	diagLogMu   sync.Mutex
	lastDiagLog = make(map[string]string)
)

func logDiagnosticTransitions(checks []DiagnosticCheck) {
	diagLogMu.Lock()
	defer diagLogMu.Unlock()
	for _, c := range checks {
		if !c.OK {
			state := c.Code + ":" + c.Summary
			if lastDiagLog[c.Name] == state {
				continue
			}
			lastDiagLog[c.Name] = state
			comp := "antigravity"
			if c.Name == "tun_conflict" {
				comp = "route"
			}
			config.DefaultLogger().Log("WARN", comp, "diagnostic check failed name=%s code=%s summary=%q", c.Name, c.Code, c.Summary)
		} else {
			delete(lastDiagLog, c.Name)
		}
	}
}

// RunDiagnostics runs environment and daemon health checks.
func RunDiagnostics(paths *config.Paths, preferredPort int) []DiagnosticCheck {
	return RunDiagnosticsWithPort(paths, preferredPort, -1)
}

// RunDiagnosticsWithPort runs environment and daemon health checks, reusing knownPort if >= 0.
func RunDiagnosticsWithPort(paths *config.Paths, preferredPort, knownPort int) []DiagnosticCheck {
	var checks []DiagnosticCheck

	port := knownPort
	if port < 0 {
		port = FindHealthyPort(preferredPort, paths, true)
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "proxy",
		OK:      port > 0,
		Summary: fmt.Sprintf("port=%d", port),
		Code:    "PROXY_DOWN",
		Hint:    "Run 'agyconnect up' to start the proxy daemon.",
	})

	caOK := false
	if paths != nil {
		_, e1 := os.Stat(filepath.Join(paths.CADir(), "ca.pem"))
		_, e2 := os.Stat(paths.CABundle())
		caOK = e1 == nil && e2 == nil
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "ca",
		OK:      caOK,
		Summary: fmt.Sprintf("ready=%v", caOK),
		Code:    "CA_MISSING",
	})

	appPath := FindAntigravityApp()
	checks = append(checks, DiagnosticCheck{
		Name:    "antigravity_app",
		OK:      appPath != "",
		Summary: appPath,
		Code:    "APP_NOT_FOUND",
	})

	conflicts := DetectConflictingUnlockers(preferredPort, paths)
	checks = append(checks, DiagnosticCheck{
		Name:    "unlockers",
		OK:      len(conflicts) == 0,
		Summary: strings.Join(conflicts, ", "),
		Code:    "CONFLICTING_UNLOCKER",
	})

	tunIP := netutil.DetectTUNConflict()
	vpnState, _ := vpn.LoadVPNState(paths)
	vpnRT, _ := vpn.LoadVPNRuntime(paths)
	builtInVPN := vpnState.Enabled || vpnRT.Running
	tunOK := tunIP == "" || !builtInVPN
	tunSummary := ""
	if tunIP != "" {
		if builtInVPN {
			tunSummary = fmt.Sprintf("%s (conflicts with built-in VPN)", tunIP)
		} else {
			tunSummary = fmt.Sprintf("External VPN active (%s)", tunIP)
		}
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "tun_conflict",
		OK:      tunOK,
		Summary: tunSummary,
		Code:    "TUN_CONFLICT",
		Hint:    "Disable external TUN/VPN (e.g. NordVPN) while using AgyConnect's built-in VPN.",
	})

	svc := ServiceStatus(paths)
	checks = append(checks, DiagnosticCheck{
		Name:    "service",
		OK:      true,
		Summary: fmt.Sprintf("%s installed=%v enabled=%v", svc.Kind, svc.Installed, svc.Enabled),
	})

	logDiagnosticTransitions(checks)
	return checks
}
