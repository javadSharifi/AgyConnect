package vpn

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/ca"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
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
	if err != nil || loaded.Enabled {
		t.Fatalf("expected disabled state after previous-boot check, got %+v (err=%v)", loaded, err)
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
