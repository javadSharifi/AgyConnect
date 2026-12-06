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
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

// IsProxyHealthy checks GET /_agy_proxy_health for 200 OK and X-Agy-Proxy: 1.
func IsProxyHealthy(port int, timeout time.Duration) bool {
	if port <= 0 {
		return false
	}
	if timeout <= 0 {
		timeout = 150 * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/_agy_proxy_health", port))
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK && resp.Header.Get("X-Agy-Proxy") == "1"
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

// FindHealthyPort checks proxy.port, preferred, and optionally config.FallbackPorts concurrently.
func FindHealthyPort(preferred int, paths *config.Paths, checkFallbacks bool) int {
	if p := ReadPortFile(paths); p > 0 && IsProxyHealthy(p, 150*time.Millisecond) {
		return p
	}
	if preferred > 0 && IsProxyHealthy(preferred, 150*time.Millisecond) {
		return preferred
	}
	if !checkFallbacks {
		return 0
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	found := 0
	for _, p := range config.FallbackPorts {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			if IsProxyHealthy(port, 150*time.Millisecond) {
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
	if conflicts := DetectConflictingUnlockers(preferredPort, paths); len(conflicts) > 0 {
		config.LogInfo("launcher", "auto-resolving conflicting unlockers: %s", strings.Join(conflicts, ", "))
		_ = ResolveConflictingUnlockers()
	}
	if p := FindHealthyPort(preferredPort, paths, true); p > 0 {
		return p, nil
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
	cmd.Env = mergeEnv(os.Environ(), envOverrides)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start proxy daemon: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if p := FindHealthyPort(preferredPort, paths, true); p > 0 {
			if paths == nil {
				return p, nil
			}
			caPEM := filepath.Join(paths.CADir(), "ca.pem")
			if _, err := os.Stat(caPEM); err == nil {
				return p, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return 0, fmt.Errorf("proxy daemon did not become healthy within 8s")
}

// StopProxyDaemon stops watch/proxy/xray processes, resets vpn runtime, and removes runtime files.
func StopProxyDaemon(paths *config.Paths, _ int) error {
	if paths == nil {
		return nil
	}
	for _, pidPath := range []string{
		filepath.Join(paths.BaseDir, "watch.pid"),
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
	if len(conflicts) > 0 {
		config.LogInfo("launcher", "auto-resolving conflicting unlockers: %s", strings.Join(conflicts, ", "))
		_ = ResolveConflictingUnlockers()
		conflicts = DetectConflictingUnlockers(preferredPort, paths)
	}
	checks = append(checks, DiagnosticCheck{
		Name:    "unlockers",
		OK:      len(conflicts) == 0,
		Summary: strings.Join(conflicts, ", "),
		Code:    "CONFLICTING_UNLOCKER",
	})

	tunIP := netutil.DetectTUNConflict()
	checks = append(checks, DiagnosticCheck{
		Name:    "tun_conflict",
		OK:      tunIP == "",
		Summary: tunIP,
		Code:    "TUN_CONFLICT",
	})

	svc := ServiceStatus(paths)
	checks = append(checks, DiagnosticCheck{
		Name:    "service",
		OK:      true,
		Summary: fmt.Sprintf("%s installed=%v enabled=%v", svc.Kind, svc.Installed, svc.Enabled),
	})
	return checks
}
