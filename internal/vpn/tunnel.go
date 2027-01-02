package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/bypass"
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
	bypassSnapshot *bypass.Snapshot
	bypassApplied  bool

	mu        sync.Mutex
	cmd       *exec.Cmd
	tunCancel context.CancelFunc
	waitDone  chan struct{}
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
// ctx governs startup cancellation only; once Start returns nil, the tunnel
// stays alive until Stop() is called or the subprocess exits.
func (t *ManagedTunnel) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := t.StartupTimeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	tunCtx, tunCancel := context.WithCancel(context.Background())
	t.mu.Lock()
	t.tunCancel = tunCancel
	t.mu.Unlock()

	stopStartWatch := func() {}
	if ctx.Done() != nil {
		doneCh := make(chan struct{})
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			select {
			case <-ctx.Done():
				_ = t.Stop()
			case <-doneCh:
			}
		}()
		stopStartWatch = func() {
			close(doneCh)
			<-watchDone
		}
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

	_, _, directProxy, outs, stopFrag, err := checker.BuildTunnelOutbounds(tunCtx, t.Link, t.BaseText, profile)
	if err != nil {
		stopStartWatch()
		if stopFrag != nil {
			stopFrag()
		}
		tunCancel()
		return err
	}

	if directProxy != "" {
		stopStartWatch()
		if stopFrag != nil {
			stopFrag()
		}
		tunCancel()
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
		t.bypassApplied = false
		t.mu.Unlock()
		return nil
	}

	t.mu.Lock()
	t.stopFrag = stopFrag
	t.mu.Unlock()

	xrayBin := checker.FindXrayBinary(t.Paths)
	if xrayBin == "" {
		stopStartWatch()
		_ = t.Stop()
		return fmt.Errorf("xray binary not found")
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		port, err := pickLoopbackPort()
		if err != nil {
			lastErr = err
			continue
		}
		if err := t.startXrayAttempt(ctx, tunCtx, xrayBin, outs, port, timeout); err != nil {
			lastErr = err
			continue
		}
		stopStartWatch()
		if ctx.Err() != nil {
			_ = t.Stop()
			return ctx.Err()
		}
		return nil
	}
	stopStartWatch()
	_ = t.Stop()
	return fmt.Errorf("start managed tunnel: %w", lastErr)
}

func (t *ManagedTunnel) runtimeTempDir() string {
	if t.Paths != nil && t.Paths.BaseDir != "" {
		dir := filepath.Join(t.Paths.BaseDir, "runtime")
		if err := config.EnsureDir(dir, 0o700); err == nil {
			return dir
		}
	}
	return ""
}

type ringBuffer struct {
	mu   sync.Mutex
	buf  []byte
	max  int
}

func newRingBuffer(maxBytes int) *ringBuffer {
	return &ringBuffer{max: maxBytes}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.max <= 0 {
		return len(p), nil
	}
	if len(p) >= r.max {
		r.buf = append([]byte(nil), p[len(p)-r.max:]...)
		return len(p), nil
	}
	r.buf = append(r.buf, p...)
	if len(r.buf) > r.max {
		r.buf = append([]byte(nil), r.buf[len(r.buf)-r.max:]...)
	}
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.TrimSpace(string(r.buf))
}

func (t *ManagedTunnel) startXrayAttempt(startCtx, tunCtx context.Context, xrayBin string, outs []map[string]any, port int, timeout time.Duration) error {
	tmpDir := t.runtimeTempDir()
	cfgFile, err := os.CreateTemp(tmpDir, "agy_vpn_*.json")
	if err != nil {
		return err
	}
	cfgPath := cfgFile.Name()

	var assetDir string
	var bypassDomains, bypassIPs []string
	if t.bypassSnapshot != nil {
		assetDir = t.bypassSnapshot.AssetDir
		bypassDomains = t.bypassSnapshot.Domains
		bypassIPs = t.bypassSnapshot.IPRules
	} else {
		assetDir, bypassDomains, bypassIPs = bypass.ActiveRules(t.Paths)
	}
	cfgData, _ := json.Marshal(checker.BuildManagedXrayConfigWithBypass(outs, port, "", bypassDomains, bypassIPs))
	_, wErr := cfgFile.Write(cfgData)
	_ = cfgFile.Close()
	if wErr != nil {
		_ = os.Remove(cfgPath)
		return wErr
	}

	stderrBuf := newRingBuffer(32 * 1024)
	cmd := exec.CommandContext(tunCtx, xrayBin, "run", "-c", cfgPath)
	hideConsoleWindow(cmd)
	env := cleanEnv(os.Environ())
	if assetDir != "" {
		env = append(env, "XRAY_LOCATION_ASSET="+assetDir)
	}
	cmd.Env = env
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		_ = os.Remove(cfgPath)
		return err
	}
	t.mu.Lock()
	t.bypassApplied = assetDir != "" || len(bypassDomains) > 0 || len(bypassIPs) > 0
	t.mu.Unlock()

	waitDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		t.mu.Lock()
		if t.cmd == cmd {
			t.alive = false
		}
		t.mu.Unlock()
		close(waitDone)
	}()

	t.mu.Lock()
	t.cmd = cmd
	t.waitDone = waitDone
	t.port = port
	t.proxyURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
	t.xrayPID = cmd.Process.Pid
	t.cfgFile = cfgPath
	t.stderrLog = ""
	if t.TrackPID && t.Paths != nil {
		t.pidFile = filepath.Join(t.Paths.BaseDir, "vpn_xray.pid")
		_ = config.AtomicWriteFile(t.pidFile, []byte(strconv.Itoa(t.xrayPID)), 0o644)
	}
	t.mu.Unlock()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if startCtx.Err() != nil {
			t.stopXrayAttempt()
			return startCtx.Err()
		}
		if probeSOCKS5Ready(addr) {
			select {
			case <-waitDone:
				t.stopXrayAttempt()
				return fmt.Errorf("xray exited immediately after binding %s (%s)", addr, stderrBuf.String())
			default:
			}
			t.mu.Lock()
			t.alive = true
			t.mu.Unlock()
			return nil
		}
		select {
		case <-waitDone:
			t.stopXrayAttempt()
			return fmt.Errorf("xray exited before binding %s (%s)", addr, stderrBuf.String())
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.stopXrayAttempt()
	return fmt.Errorf("xray failed to bind %s (%s)", addr, stderrBuf.String())
}

func probeSOCKS5Ready(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var resp [2]byte
	if _, err := c.Read(resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x05 && resp[1] == 0x00
}

func (t *ManagedTunnel) stopXrayAttempt() string {
	t.mu.Lock()
	cmd := t.cmd
	waitDone := t.waitDone
	cfgFile := t.cfgFile
	stderrLog := t.stderrLog
	pidFile := t.pidFile
	expectedPID := t.xrayPID
	t.cmd = nil
	t.waitDone = nil
	t.cfgFile = ""
	t.stderrLog = ""
	t.pidFile = ""
	t.port = 0
	t.proxyURL = ""
	t.xrayPID = 0
	t.alive = false
	t.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if waitDone != nil {
		<-waitDone
	}
	var snippet string
	if stderrLog != "" {
		if b, err := os.ReadFile(stderrLog); err == nil {
			snippet = strings.TrimSpace(string(b))
		}
		_ = os.Remove(stderrLog)
	}
	if cfgFile != "" {
		_ = os.Remove(cfgFile)
	}
	if pidFile != "" && expectedPID > 0 {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid == expectedPID {
				_ = os.Remove(pidFile)
			}
		}
	}
	return snippet
}

// IsAlive reports whether the tunnel is currently running.
// BypassApplied reports whether bypass routing rules were loaded into this tunnel.
func (t *ManagedTunnel) BypassApplied() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.bypassApplied
}

func (t *ManagedTunnel) IsAlive() bool {
	t.mu.Lock()
	if !t.alive {
		t.mu.Unlock()
		return false
	}
	waitDone := t.waitDone
	proxyURL := t.proxyURL
	t.mu.Unlock()

	if waitDone != nil {
		select {
		case <-waitDone:
			t.mu.Lock()
			t.alive = false
			t.mu.Unlock()
			return false
		default:
		}
		return true
	}
	// Direct proxy has no child process; probe TCP reachability.
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil && u.Host != "" {
			c, err := net.DialTimeout("tcp", u.Host, time.Second)
			if err != nil {
				t.mu.Lock()
				t.alive = false
				t.mu.Unlock()
				return false
			}
			_ = c.Close()
		}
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
	tunCancel := t.tunCancel
	stopFrag := t.stopFrag
	t.tunCancel = nil
	t.stopFrag = nil
	t.mu.Unlock()

	if tunCancel != nil {
		tunCancel()
	}
	t.stopXrayAttempt()
	if stopFrag != nil {
		stopFrag()
	}
	return nil
}

var (
	portAllocMu    sync.Mutex
	recentlyPicked = make(map[int]time.Time)
)

func pickLoopbackPort() (int, error) {
	portAllocMu.Lock()
	defer portAllocMu.Unlock()

	now := time.Now()
	for p, exp := range recentlyPicked {
		if now.After(exp) {
			delete(recentlyPicked, p)
		}
	}

	var hold []net.Listener
	defer func() {
		for _, l := range hold {
			_ = l.Close()
		}
	}()

	for i := 0; i < 16; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if exp, used := recentlyPicked[port]; used && now.Before(exp) {
			hold = append(hold, ln)
			continue
		}
		_ = ln.Close()
		recentlyPicked[port] = now.Add(5 * time.Second)
		return port, nil
	}
	return 0, fmt.Errorf("failed to allocate unique loopback port")
}

func cleanEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SOCKS_PROXY", "SSL_CERT_FILE", "XRAY_LOCATION_ASSET":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}
