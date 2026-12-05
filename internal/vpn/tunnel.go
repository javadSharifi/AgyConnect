package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// Tunnel abstracts a running local proxy tunnel for testability.
type Tunnel interface {
	Start(ctx context.Context) error
	Stop() error
	IsAlive() bool
	ProxyURL() string
	Port() int
}

// ManagedTunnel manages either a direct upstream proxy or an Xray subprocess.
type ManagedTunnel struct {
	Link           string
	BaseText       string
	AntiDPI        bool
	Paths          *config.Paths
	StartupTimeout time.Duration
	TrackPID       bool

	mu        sync.Mutex
	cmd       *exec.Cmd
	port      int
	proxyURL  string
	xrayPID   int
	cfgFile   string
	stderrLog string
	pidFile   string
	stopFrag  func()
	alive     bool
}

// Start brings up the tunnel (direct reachability check or Xray subprocess).
func (t *ManagedTunnel) Start(ctx context.Context) error {
	timeout := t.StartupTimeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	var profile *checker.AntiDpiProfile
	if t.AntiDPI {
		profile = &checker.AntiDpiProfile{
			Fingerprint:  "chrome",
			ALPN:         []string{"h2", "http/1.1"},
			CipherSuites: checker.DefaultCipherSuites,
			Finalmask:    checker.DefaultFinalmask,
		}
	}

	_, _, directProxy, outs, stopFrag, err := checker.BuildTunnelOutbounds(ctx, t.Link, t.BaseText, profile)
	if err != nil {
		if stopFrag != nil {
			stopFrag()
		}
		return err
	}

	if directProxy != "" {
		if stopFrag != nil {
			stopFrag()
		}
		cfg, err := netutil.ParseProxyURL(directProxy)
		if err != nil {
			return err
		}
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		dCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, dErr := (&net.Dialer{}).DialContext(dCtx, "tcp", addr)
		cancel()
		if dErr != nil {
			return fmt.Errorf("direct proxy %s unreachable: %w", cfg.RedactedString(), dErr)
		}
		_ = conn.Close()

		t.mu.Lock()
		t.proxyURL = directProxy
		t.port = cfg.Port
		t.alive = true
		t.mu.Unlock()
		return nil
	}

	xrayBin := checker.FindXrayBinary(t.Paths)
	if xrayBin == "" {
		if stopFrag != nil {
			stopFrag()
		}
		return fmt.Errorf("xray binary not found")
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := pickLoopbackPort()
		if err != nil {
			lastErr = err
			continue
		}
		if err := t.startXrayAttempt(ctx, xrayBin, outs, port, timeout, stopFrag); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if stopFrag != nil {
		stopFrag()
	}
	return fmt.Errorf("start managed tunnel: %w", lastErr)
}

func (t *ManagedTunnel) startXrayAttempt(ctx context.Context, xrayBin string, outs []map[string]any, port int, timeout time.Duration, stopFrag func()) error {
	stderrFile, err := os.CreateTemp("", "agy_xray_err_*.log")
	if err != nil {
		return err
	}
	stderrPath := stderrFile.Name()

	cfgFile, err := os.CreateTemp("", "agy_vpn_*.json")
	if err != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		return err
	}
	cfgPath := cfgFile.Name()

	cfgData, _ := json.Marshal(checker.BuildManagedXrayConfig(outs, port, ""))
	_, wErr := cfgFile.Write(cfgData)
	_ = cfgFile.Close()
	if wErr != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		_ = os.Remove(cfgPath)
		return wErr
	}

	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", cfgPath)
	hideConsoleWindow(cmd)
	cmd.Env = cleanEnv(os.Environ())
	cmd.Stderr = stderrFile

	if err := cmd.Start(); err != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		_ = os.Remove(cfgPath)
		return err
	}
	_ = stderrFile.Close()

	t.mu.Lock()
	t.cmd = cmd
	t.port = port
	t.proxyURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
	t.xrayPID = cmd.Process.Pid
	t.cfgFile = cfgPath
	t.stderrLog = stderrPath
	t.stopFrag = stopFrag
	if t.TrackPID && t.Paths != nil {
		t.pidFile = filepath.Join(t.Paths.BaseDir, "vpn_xray.pid")
		_ = config.AtomicWriteFile(t.pidFile, []byte(strconv.Itoa(t.xrayPID)), 0o644)
	}
	t.mu.Unlock()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			_ = t.Stop()
			return ctx.Err()
		}
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			t.mu.Lock()
			t.alive = true
			t.mu.Unlock()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	snippet, _ := os.ReadFile(stderrPath)
	_ = t.Stop()
	return fmt.Errorf("xray failed to bind %s (%s)", addr, strings.TrimSpace(string(snippet)))
}

// IsAlive reports whether the tunnel is currently running.
func (t *ManagedTunnel) IsAlive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.alive {
		return false
	}
	if t.cmd != nil && t.cmd.ProcessState != nil && t.cmd.ProcessState.Exited() {
		t.alive = false
		return false
	}
	return true
}

// ProxyURL returns the local proxy URL.
func (t *ManagedTunnel) ProxyURL() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.proxyURL
}

// Port returns the bound port.
func (t *ManagedTunnel) Port() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.port
}

// XrayPID returns the managed Xray PID, or 0 for direct proxies.
func (t *ManagedTunnel) XrayPID() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.xrayPID
}

// Stop terminates the managed Xray process, stops FragProxy, and cleans up temp files.
func (t *ManagedTunnel) Stop() error {
	t.mu.Lock()
	cmd := t.cmd
	cfgFile := t.cfgFile
	stderrLog := t.stderrLog
	pidFile := t.pidFile
	stopFrag := t.stopFrag
	t.cmd = nil
	t.cfgFile = ""
	t.stderrLog = ""
	t.pidFile = ""
	t.stopFrag = nil
	t.alive = false
	t.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	if stopFrag != nil {
		stopFrag()
	}
	if cfgFile != "" {
		_ = os.Remove(cfgFile)
	}
	if stderrLog != "" {
		_ = os.Remove(stderrLog)
	}
	if pidFile != "" {
		_ = os.Remove(pidFile)
	}
	return nil
}

func pickLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func cleanEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}
