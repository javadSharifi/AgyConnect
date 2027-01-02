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
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

// IsProxyHealthy checks GET /_agy_proxy_health for 200 OK and X-Agy-Proxy: 1.
func IsProxyHealthy(port int, timeout time.Duration) bool {
	healthy, _, _, _ := probeProxyHealth(port, timeout)
	return healthy
}

func probeProxyHealth(port int, timeout time.Duration) (healthy bool, pid int, hasCapture bool, dirTag string) {
	hdr := proxyHealthHeaders(port, timeout)
	if hdr == nil {
		return false, 0, false, ""
	}
	if rawPID := strings.TrimSpace(hdr.Get("X-Agy-Proxy-PID")); rawPID != "" {
		if parsed, convErr := strconv.Atoi(rawPID); convErr == nil && parsed > 0 {
			pid = parsed
		}
	}
	hasCapture = hdr.Get("X-Agy-Proxy-Capture") == "1"
	dirTag = strings.TrimSpace(hdr.Get("X-Agy-Proxy-Dir"))
	return true, pid, hasCapture, dirTag
}

func proxyHealthHeaders(port int, timeout time.Duration) http.Header {
	if port <= 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = 150 * time.Millisecond
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/_agy_proxy_health", port))
	if err != nil {
		return nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agy-Proxy") != "1" {
		return nil
	}
	return resp.Header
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

// recordedProxyListener ties a healthy port to local profile state and a kernel-owned socket.
func recordedProxyListener(paths *config.Paths, port, reportedPID int) int {
	if paths == nil || ReadPortFile(paths) != port {
		return 0
	}
	pid := ReadPIDFile(paths.PIDFile())
	if pid == 0 || (reportedPID != 0 && reportedPID != pid) || !ownsProxyListener(pid, port) {
		return 0
	}
	return pid
}

func restoreSystemProxy(paths *config.Paths, port int) error {
	if IsProxyPaused(paths) {
		return nil
	}
	if err := sysproxy.RestoreAfterRestart(paths, "127.0.0.1", port); err != nil {
		return fmt.Errorf("proxy daemon is ready on port %d, but restoring the system proxy failed: %w", port, err)
	}
	return nil
}

// StartProxyDaemon ensures a healthy proxy daemon is running, spawning one if needed.
func StartProxyDaemon(ctx context.Context, paths *config.Paths, preferredPort int, exePath string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if preferredPort <= 0 {
		preferredPort = config.DefaultPort
	}
	if paths != nil && paths.BaseDir != "" {
		if err := config.EnsureDir(paths.BaseDir, 0o700); err != nil {
			return 0, err
		}
		lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		unlock, lErr := acquireGlobalTakeoverLock(lockCtx, filepath.Join(paths.BaseDir, "proxy_start.lock"))
		cancel()
		if lErr != nil {
			return 0, fmt.Errorf("lock proxy startup: %w", lErr)
		}
		defer unlock()
	}
	if conflicts := DetectConflictingUnlockers(preferredPort, paths); len(conflicts) > 0 {
		config.LogInfo("launcher", "auto-resolving conflicting unlockers: %s", strings.Join(conflicts, ", "))
		_ = ResolveConflictingUnlockers()
	}
	_ = SetProxyPaused(paths, false)
	localDir := ""
	if paths != nil {
		localDir = config.ProxyDirTag(paths.BaseDir)
	}
	if p := FindHealthyPort(preferredPort, paths, true); p > 0 {
		healthy, remotePID, hasCapture, remoteDir := probeProxyHealth(p, 250*time.Millisecond)
		otherProfile := localDir != "" && remoteDir != "" && remoteDir != localDir
		if healthy && !otherProfile {
			stale := !hasCapture || (paths != nil &&
				(ReadPortFile(paths) != p || remotePID == 0 || remotePID != ReadPIDFile(paths.PIDFile())))
			if !stale {
				return p, restoreSystemProxy(paths, p)
			}
			if ownedPID := recordedProxyListener(paths, p, remotePID); ownedPID > 0 && ownedPID != os.Getpid() {
				config.LogInfo("launcher", "replacing verified legacy proxy daemon pid=%d on port %d", ownedPID, p)
				if err := ctx.Err(); err != nil {
					return 0, err
				}
				if err := sysproxy.SuspendForRestart(paths); err != nil {
					return 0, fmt.Errorf("suspend the system proxy before replacing the legacy daemon: %w", err)
				}
				// Changing OS proxy settings can take time. Verify socket ownership again before signaling.
				if recordedProxyListener(paths, p, remotePID) == ownedPID {
					if err := StopProcessTree(ownedPID); err != nil {
						return 0, fmt.Errorf("stop legacy proxy daemon: %w", err)
					}
					cleanProxyRuntime(paths, 0)
				}
			} else {
				config.LogInfo("launcher", "leaving unverified listener on port %d in place", p)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return 0, fmt.Errorf("resolve executable path: %w", err)
		}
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
	ready := false
	defer func() {
		if ready {
			_ = cmd.Process.Release()
		} else {
			// A canceled startup may have started VPN children without publishing runtime files.
			if err := stopStartingDaemon(cmd); err != nil {
				config.LogError("launcher", "terminate failed proxy startup: %v", err)
			}
			_ = cmd.Wait()
		}
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if paths == nil {
			if p := FindHealthyPort(preferredPort, nil, true); p > 0 {
				ready = true
				return p, nil
			}
		} else if p := ReadPortFile(paths); p > 0 {
			if ok, pid, _, remoteDir := probeProxyHealth(p, 150*time.Millisecond); ok && pid == cmd.Process.Pid && remoteDir == localDir {
				caPEM := filepath.Join(paths.CADir(), "ca.pem")
				if _, err := os.Stat(caPEM); err == nil {
					ready = true
					return p, restoreSystemProxy(paths, p)
				}
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return 0, fmt.Errorf("proxy daemon did not become healthy within 8s")
}

// StopProxyDaemon disables active system proxy, stops proxy/xray processes,
// resets vpn runtime, and removes runtime files (preserving watch.pid for OS service).
func StopProxyDaemon(paths *config.Paths, _ int) error {
	if paths != nil {
		pid := ReadPIDFile(paths.PIDFile())
		_ = sysproxy.DisableIfActive(paths)
		cleanProxyRuntime(paths, pid)
	}
	return nil
}

func cleanProxyRuntime(paths *config.Paths, proxyPID int) {
	xrayPath := filepath.Join(paths.BaseDir, "vpn_xray.pid")
	for _, pid := range []int{proxyPID, ReadPIDFile(xrayPath)} {
		if pid > 0 && pid != os.Getpid() && PIDAlive(pid) {
			_ = StopProcessTree(pid)
		}
	}
	_ = os.Remove(xrayPath)
	_ = vpn.SaveVPNRuntime(paths, vpn.DefaultVPNRuntime())
	_ = os.Remove(paths.PIDFile())
	_ = os.Remove(paths.PortFile())
	_ = os.Remove(paths.TokenFile())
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
	if err := config.AtomicWriteFile(p, []byte("1\n"), 0o644); err != nil {
		return err
	}
	return sysproxy.CancelPendingRestore(paths)
}
