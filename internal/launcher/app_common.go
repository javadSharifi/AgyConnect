package launcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const attachedPIDsFile = "attached.pids"

// DiagnosticCheck describes a single health/environment diagnostic result.
type DiagnosticCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Summary string `json:"summary"`
	Code    string `json:"code,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

// ServiceInfo describes OS auto-start service installation and enablement state.
type ServiceInfo struct {
	Kind      string `json:"kind"`
	Installed bool   `json:"installed"`
	Enabled   bool   `json:"enabled"`
}

// ReadAttachedPIDs loads attached.pids and returns only currently alive PIDs.
func ReadAttachedPIDs(paths *config.Paths) map[int]bool {
	out := make(map[int]bool)
	if paths == nil {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(paths.BaseDir, attachedPIDsFile))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err == nil && pid > 0 && PIDAlive(pid) {
			out[pid] = true
		}
	}
	return out
}

// RecordAttachedPIDs persists live PIDs atomically to attached.pids.
func RecordAttachedPIDs(paths *config.Paths, pids []int) {
	if paths == nil {
		return
	}
	unlock, err := lockAttachedPIDs(paths)
	if err != nil {
		config.LogError("launcher", "lock attachment records: %v", err)
		return
	}
	defer unlock()
	writeAttachedPIDs(paths, pids)
}

func lockAttachedPIDs(paths *config.Paths) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return acquireGlobalTakeoverLock(ctx, filepath.Join(paths.BaseDir, attachedPIDsFile+".lock"))
}

func writeAttachedPIDs(paths *config.Paths, pids []int) {
	seen := make(map[int]bool)
	var lines []string
	for _, pid := range pids {
		if pid > 0 && !seen[pid] && PIDAlive(pid) {
			seen[pid] = true
			lines = append(lines, strconv.Itoa(pid))
		}
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	_ = config.AtomicWriteFile(filepath.Join(paths.BaseDir, attachedPIDsFile), []byte(content), 0o644)
}

// AddAttachedPIDs merges pids into the live attached.pids set atomically.
func AddAttachedPIDs(paths *config.Paths, pids []int) {
	if paths == nil || len(pids) == 0 {
		return
	}
	unlock, err := lockAttachedPIDs(paths)
	if err != nil {
		config.LogError("launcher", "lock attachment records: %v", err)
		return
	}
	defer unlock()
	merged := ReadAttachedPIDs(paths)
	for _, pid := range pids {
		if pid > 0 && PIDAlive(pid) {
			merged[pid] = true
		}
	}
	all := make([]int, 0, len(merged))
	for pid := range merged {
		all = append(all, pid)
	}
	writeAttachedPIDs(paths, all)
}

// FindUnattachedAntigravity reports unattached processes without updating launch records.
func FindUnattachedAntigravity(paths *config.Paths) []int {
	return findUnattachedAntigravity(paths, false)
}

// ProxyEnvForPort builds the environment variables needed to attach Antigravity to the local proxy.
func ProxyEnvForPort(port int, caOnly bool, certFile string) map[string]string {
	env := map[string]string{
		"AGY_PROXY_ATTACHED": "1",
		"AG_LS_PROXY":        "",
		"NODE_USE_ENV_PROXY": "1",
	}
	if !caOnly && port > 0 {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
		env["HTTPS_PROXY"] = proxyURL
		env["https_proxy"] = proxyURL
		env["HTTP_PROXY"] = proxyURL
		env["http_proxy"] = proxyURL
	}
	if strings.TrimSpace(certFile) != "" {
		env["SSL_CERT_FILE"] = certFile
		env["NODE_EXTRA_CA_CERTS"] = certFile
		env["AGY_CA_CERT"] = certFile
	}
	return env
}

// AppControllerAdapter implements accounts.AppController using launcher primitives.
type AppControllerAdapter struct {
	Paths         *config.Paths
	PreferredPort int
	ExePath       string
}

// MainRunning verifies launch separately from the account store safety check.
func (a *AppControllerAdapter) MainRunning() bool {
	return len(ListAntigravityPIDs()) > 0
}

// Quit stops Antigravity gracefully within timeout.
func (a *AppControllerAdapter) Quit(timeout time.Duration) bool {
	return QuitAntigravity(timeout)
}

// Relaunch starts Antigravity, optionally attaching it to the local proxy.
// If attachProxy is true and Antigravity is already running, it quits the existing
// instance first so the new process inherits the proxy and CA environment variables.
func (a *AppControllerAdapter) Relaunch(attachProxy bool) error {
	appPath := FindAntigravityApp()
	if appPath == "" {
		return fmt.Errorf("antigravity executable not found")
	}
	var env map[string]string
	if attachProxy {
		port, err := StartProxyDaemon(context.Background(), a.Paths, a.PreferredPort, a.ExePath)
		if err != nil {
			return err
		}
		var certPath string
		if a.Paths != nil {
			certPath = a.Paths.CABundle()
		}
		env = ProxyEnvForPort(port, false, certPath)
		if a.IsRunning() {
			savedArgs := CaptureLaunchArgs(appPath)
			if !a.Quit(10 * time.Second) {
				return fmt.Errorf("failed to quit unattached Antigravity before relaunch")
			}
			return LaunchAntigravityWithArgs(appPath, savedArgs, env, a.Paths)
		}
	}
	return LaunchAntigravity(appPath, env, a.Paths)
}

// ProxyDaemonAdapter implements vpn.ProxyDaemonController using launcher primitives.
type ProxyDaemonAdapter struct {
	Paths   *config.Paths
	ExePath string
	Port    int
}

// PreferredPort returns the configured preferred proxy port, or 0 for default.
func (p *ProxyDaemonAdapter) PreferredPort() int {
	return p.Port
}

// FindHealthyPort locates a healthy local proxy port.
func (p *ProxyDaemonAdapter) FindHealthyPort(preferred int) int {
	if preferred <= 0 {
		preferred = p.Port
	}
	return FindHealthyPort(preferred, p.Paths, true)
}

// RestartProxy stops any existing proxy daemon and starts a fresh one.
func (p *ProxyDaemonAdapter) RestartProxy(preferred int) (int, error) {
	if preferred <= 0 {
		preferred = p.Port
	}
	_ = StopProxyDaemon(p.Paths, preferred)
	return StartProxyDaemon(context.Background(), p.Paths, preferred, p.ExePath)
}

func mergeEnv(base []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return base
	}
	m := make(map[string]string, len(base)+len(overrides))
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	for k, v := range overrides {
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}
