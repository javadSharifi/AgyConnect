package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/ca"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/proxy"
)

type mockTunnel struct {
	proxyURL string
	alive    atomic.Bool
	stopped  atomic.Bool
}

func (m *mockTunnel) Start(context.Context) error {
	m.alive.Store(true)
	return nil
}
func (m *mockTunnel) Stop() error {
	m.alive.Store(false)
	m.stopped.Store(true)
	return nil
}
func (m *mockTunnel) IsAlive() bool    { return m.alive.Load() }
func (m *mockTunnel) ProxyURL() string { return m.proxyURL }
func (m *mockTunnel) Port() int        { return 1080 }

func TestStateBootMaintenanceAndCleanup(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	boot, ok := GetBootEpoch()
	if !ok || boot <= 0 {
		t.Fatalf("GetBootEpoch() = (%d, %v)", boot, ok)
	}

	st := VPNState{
		Enabled:  true,
		BootTime: FlexEpoch(boot - 3600), // previous boot
		Servers:  []ServerEntry{{Name: "s1", Link: "socks5://127.0.0.1:1080"}},
	}
	if !IsStateFromPreviousBoot(st, boot) {
		t.Fatal("expected IsStateFromPreviousBoot == true")
	}
	if err := SaveVPNState(paths, st); err != nil {
		t.Fatal(err)
	}
	if !DisableIfPreviousBoot(paths) {
		t.Fatal("expected DisableIfPreviousBoot to disable state")
	}
	loaded, err := LoadVPNState(paths)
	if err != nil || loaded.Enabled || loaded.BootTime != 0 {
		t.Fatalf("expected disabled state with BootTime=0 after previous-boot check, got %+v (err=%v)", loaded, err)
	}
	// Re-enabling after reboot must stamp current BootTime and not be disabled again.
	loaded.Enabled = true
	if err := SaveVPNState(paths, loaded); err != nil {
		t.Fatal(err)
	}
	if DisableIfPreviousBoot(paths) {
		t.Fatal("expected DisableIfPreviousBoot == false after re-enabling in current boot")
	}
	if IsStateFromPreviousBoot(VPNState{Enabled: true, BootTime: FlexEpoch(boot - 10)}, boot) {
		t.Fatal("expected 10s NTP clock drift not to be treated as previous boot")
	}

	// Maintenance mode
	loaded.Enabled = true
	_ = SaveVPNState(paths, loaded)
	t.Setenv(MaintenanceEnv, "1")
	if !MaintenanceMode() || !DisableForMaintenance(paths) {
		t.Fatal("expected DisableForMaintenance to disable state")
	}

	if got := FormatSpeed(1500); got != "1.5 Mbps" {
		t.Fatalf("FormatSpeed(1500) = %q", got)
	}
	if got := FormatSpeed(500); got != "500 kbps" {
		t.Fatalf("FormatSpeed(500) = %q", got)
	}

	// CleanupOrphanConfigs removes both agy_vpn_*.json and agy_xray_err_*.log
	f1 := filepath.Join(paths.BaseDir, "agy_vpn_123.json")
	f2 := filepath.Join(paths.BaseDir, "agy_xray_err_123.log")
	_ = os.WriteFile(f1, []byte("{}"), 0o600)
	_ = os.WriteFile(f2, []byte("err"), 0o600)
	if removed := CleanupOrphanConfigs(paths, func(int) bool { return false }); removed < 2 {
		t.Fatalf("expected >=2 orphan files removed, got %d", removed)
	}
}

func TestManagedTunnelDirectProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	tun := &ManagedTunnel{
		Link:           fmt.Sprintf("socks5://127.0.0.1:%d", port),
		StartupTimeout: 2 * time.Second,
	}
	if err := tun.Start(context.Background()); err != nil {
		t.Fatalf("ManagedTunnel.Start error: %v", err)
	}
	if !tun.IsAlive() || tun.Port() != port {
		t.Fatalf("expected alive tunnel on port %d", port)
	}
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	if tun.IsAlive() {
		t.Fatal("expected tunnel not alive after Stop()")
	}
}

func TestSupervisorFailoverNonBlockingAndGeneration(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	boot, _ := GetBootEpoch()
	_ = SaveVPNState(paths, VPNState{
		Enabled:  true,
		BootTime: FlexEpoch(boot),
		Servers: []ServerEntry{
			{Name: "srv1", Link: "socks5://127.0.0.1:1081"},
			{Name: "srv2", Link: "socks5://127.0.0.1:1082"},
		},
	})

	var mu sync.Mutex
	var created []*mockTunnel
	probeHold := make(chan struct{})
	var holdFirst atomic.Bool
	holdFirst.Store(true)

	factory := func(link, _ string, _ bool) Tunnel {
		m := &mockTunnel{proxyURL: link}
		mu.Lock()
		created = append(created, m)
		mu.Unlock()
		return m
	}

	probeFn := func(ctx context.Context, proxyURL string, _ bool) (string, int, string) {
		if holdFirst.CompareAndSwap(true, false) {
			select {
			case <-probeHold:
			case <-ctx.Done():
				return "error", 0, "canceled"
			}
		}
		return "ok", 10, ""
	}

	sup := NewSupervisor(paths, proxy.NewUpstreamStore(), 8899, probeFn, factory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx, 0)
	defer sup.Stop()

	// Wait briefly until first probe is blocked inside probeFn, then verify Status() and NoteFailure() do not block!
	time.Sleep(60 * time.Millisecond)
	start := time.Now()
	_ = sup.Status()
	sup.NoteFailure("non-blocking test")
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Status/NoteFailure blocked for %s during probe", elapsed)
	}

	// Release probeHold -> superseded generation or failover completes cleanly
	close(probeHold)

	// Wait until connected
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := sup.Status()
		if st["status"] == "connected" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := sup.Status(); st["status"] != "connected" {
		t.Fatalf("expected connected status, got %v", st)
	}

	// Trigger NoteBlocked("403") -> should fail over to the other server
	firstName := sup.Status()["server_name"]
	sup.NoteBlocked("403")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := sup.Status()
		if st["status"] == "connected" && st["server_name"] != firstName {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := sup.Status(); st["server_name"] == firstName {
		t.Fatalf("expected failover away from %v, still got %v", firstName, st)
	}
}

func TestSendProxyControlWithRealProxyServer(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	caMgr, err := ca.NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := caMgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	sup := NewSupervisor(paths, nil, 0, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx, 0)
	defer sup.Stop()

	srv, err := proxy.NewServer(caMgr, proxy.Options{
		Paths:          paths,
		PreferredPort:  19100,
		ControlHandler: sup,
		VPNNotifier:    sup,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	st, err := SendProxyControl(ctx, srv.Port(), "/_agy_vpn_status", paths, 3*time.Second)
	if err != nil {
		t.Fatalf("GET /_agy_vpn_status error: %v", err)
	}
	if st["status"] == nil {
		t.Fatalf("unexpected status payload: %v", st)
	}

	rl, err := SendProxyControl(ctx, srv.Port(), "/_agy_vpn_reload", paths, 3*time.Second)
	if err != nil {
		t.Fatalf("POST /_agy_vpn_reload error: %v", err)
	}
	if rl["status"] == nil {
		t.Fatalf("unexpected reload payload: %v", rl)
	}
}

func TestMain(m *testing.M) {
	if os.Getenv("AGY_TEST_XRAY_HELPER") == "1" {
		runFakeXrayHelper()
		return
	}
	os.Exit(m.Run())
}

func runFakeXrayHelper() {
	var cfgPath string
	for i := 0; i+1 < len(os.Args); i++ {
		if os.Args[i] == "-c" {
			cfgPath = os.Args[i+1]
			break
		}
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		os.Exit(2)
	}
	var cfg struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Inbounds) == 0 || cfg.Inbounds[0].Port <= 0 {
		os.Exit(3)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Inbounds[0].Port))
	if err != nil {
		os.Exit(4)
	}
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		var buf [3]byte
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := c.Read(buf[:]); err == nil && n >= 1 && buf[0] == 0x05 {
			_, _ = c.Write([]byte{0x05, 0x00})
		}
		_ = c.Close()
	}
}

func TestManagedTunnelSurvivesStartContextCancelAndDetectsExit(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := config.ResolvePaths(t.TempDir())
	t.Setenv("AGY_TEST_XRAY_HELPER", "1")
	t.Setenv("AGY_XRAY_PATH", exe)

	tun := &ManagedTunnel{
		Link:           "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#Test",
		Paths:          paths,
		StartupTimeout: 3 * time.Second,
		TrackPID:       true,
	}
	startCtx, cancelStart := context.WithCancel(context.Background())
	if err := tun.Start(startCtx); err != nil {
		t.Fatalf("ManagedTunnel.Start: %v", err)
	}
	defer func() { _ = tun.Stop() }()

	// Cancel startCtx (as Supervisor.runWork does immediately after connect).
	cancelStart()
	time.Sleep(150 * time.Millisecond)

	if !tun.IsAlive() {
		t.Fatal("expected ManagedTunnel to stay alive after startCtx cancellation")
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tun.Port()), 500*time.Millisecond)
	if err != nil {
		t.Fatalf("expected tunnel port %d to remain reachable after startCtx cancel: %v", tun.Port(), err)
	}
	_ = c.Close()

	// Killing the subprocess externally must flip IsAlive() to false.
	proc, err := os.FindProcess(tun.XrayPID())
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && tun.IsAlive() {
		time.Sleep(25 * time.Millisecond)
	}
	if tun.IsAlive() {
		t.Fatal("expected IsAlive() == false after subprocess exited")
	}
}

func TestQuickVerifySavedPool_PreservesOnAllFailure(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	_ = SaveVPNState(paths, VPNState{
		Enabled: true,
		Servers: []ServerEntry{
			{Name: "s1", Protocol: "socks5", Link: "socks5://127.0.0.1:1"},
			{Name: "s2", Protocol: "socks5", Link: "socks5://127.0.0.1:2"},
		},
	})
	sum := QuickVerifySavedPool(context.Background(), paths, QuickVerifyOptions{
		Timeout: 500 * time.Millisecond,
	})
	if !sum.Skipped {
		t.Fatalf("expected Skipped=true when all servers fail, got %+v", sum)
	}
	st, _ := LoadVPNState(paths)
	if len(st.Servers) != 2 {
		t.Fatalf("expected 2 servers preserved, got %d", len(st.Servers))
	}
}

type mockProxyCtrl struct {
	port int
}

func (m *mockProxyCtrl) FindHealthyPort(int) int       { return m.port }
func (m *mockProxyCtrl) RestartProxy(int) (int, error) { return m.port, nil }

func TestNoteBlockedGenIgnoresStaleGeneration(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	_ = SaveVPNState(paths, VPNState{
		Enabled:     true,
		ActiveIndex: 0,
		Servers: []ServerEntry{
			{Name: "s1", Protocol: "socks5", Link: "socks5://127.0.0.1:41001"},
			{Name: "s2", Protocol: "socks5", Link: "socks5://127.0.0.1:41002"},
		},
	})
	upStore := proxy.NewUpstreamStore()
	factory := func(link, _ string, _ bool) Tunnel {
		return &mockTunnel{proxyURL: link}
	}
	probeFn := func(context.Context, string, bool) (string, int, string) {
		return "ok", 10, ""
	}
	sup := NewSupervisor(paths, upStore, 8899, probeFn, factory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx, 0)
	defer sup.Stop()

	sup.VPNReload()
	st := sup.Status()
	if st["status"] != "connected" || st["active_index"] != 0 {
		t.Fatalf("expected connected on index 0, got %+v", st)
	}
	_, currentGen, _ := upStore.GetWithGen()
	if currentGen == 0 {
		t.Fatal("expected non-zero upstream generation after activation")
	}

	// Stale generation (0 and currentGen-1) must be ignored.
	sup.NoteBlockedGen(0, "stale")
	if currentGen > 1 {
		sup.NoteBlockedGen(currentGen-1, "stale")
	}
	time.Sleep(50 * time.Millisecond)
	stAfter := sup.Status()
	if stAfter["status"] != "connected" || stAfter["active_index"] != 0 {
		t.Fatalf("stale NoteBlockedGen triggered failover/disconnect: %+v", stAfter)
	}
}

func TestActivateVPNPoolImmediateProxyURL(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	upStore := proxy.NewUpstreamStore()
	factory := func(link, _ string, _ bool) Tunnel {
		return &mockTunnel{proxyURL: link}
	}
	probeFn := func(context.Context, string, bool) (string, int, string) {
		return "ok", 10, ""
	}

	var sup *Supervisor
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_agy_vpn_reload" {
			body := sup.VPNReload()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	sup = NewSupervisor(paths, upStore, port, probeFn, factory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx, 0)
	defer sup.Stop()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	_ = config.AtomicWriteFile(filepath.Join(paths.BaseDir, "proxy.token"), []byte("test-token"), 0o600)
	err = ActivateVPNPool(ctx, paths, []ServerEntry{
		{Name: "s1", Protocol: "socks5", Link: "socks5://" + ln.Addr().String()},
	}, "", true, false, &mockProxyCtrl{port: port})
	if err != nil {
		t.Fatalf("ActivateVPNPool: %v", err)
	}
	got := GetActiveProxyURL(paths)
	if got == "" {
		t.Fatal("expected GetActiveProxyURL to return non-empty URL immediately after ActivateVPNPool")
	}
}

func TestSupervisorPreservesFallbackUpstream(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	_ = SaveVPNState(paths, VPNState{
		Enabled:     true,
		ActiveIndex: 0,
		Servers: []ServerEntry{
			{Name: "s1", Protocol: "socks5", Link: "socks5://127.0.0.1:41004"},
		},
	})
	fallback, err := netutil.ParseProxyURL("socks5://127.0.0.1:9999")
	if err != nil {
		t.Fatal(err)
	}
	upStore := proxy.NewUpstreamStore()
	if err := upStore.Set(fallback, 8899); err != nil {
		t.Fatal(err)
	}

	factory := func(link, _ string, _ bool) Tunnel {
		return &mockTunnel{proxyURL: link}
	}
	probeFn := func(context.Context, string, bool) (string, int, string) {
		return "ok", 10, ""
	}
	sup := NewSupervisor(paths, upStore, 8899, probeFn, factory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx, 0)
	defer sup.Stop()

	sup.VPNReload()
	if cur := upStore.Get(); cur == nil || cur.Port != 41004 {
		t.Fatalf("expected active upstream port 41004, got %+v", cur)
	}

	_ = SaveVPNState(paths, VPNState{Enabled: false})
	sup.VPNReload()
	cur := upStore.Get()
	if cur == nil || cur.Port != 9999 {
		t.Fatalf("expected fallback upstream port 9999 to be preserved on disable, got %+v", cur)
	}
}

func TestUpdateVPNState_ConcurrentSerialized(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	if err := SaveVPNState(paths, VPNState{Enabled: true, ActiveIndex: 0}); err != nil {
		t.Fatal(err)
	}

	const workers = 12
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := UpdateVPNState(context.Background(), paths, func(st *VPNState) (bool, error) {
				st.ActiveIndex++
				return true, nil
			}); err != nil {
				t.Errorf("UpdateVPNState failed: %v", err)
			}
		}()
	}
	wg.Wait()

	st, err := LoadVPNState(paths)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveIndex != workers {
		t.Fatalf("ActiveIndex = %d, want %d (lost update)", st.ActiveIndex, workers)
	}
}
