package launcher

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/ca"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/proxy"
)

func TestPIDAliveAndAttachedPIDsRoundTrip(t *testing.T) {
	if !PIDAlive(os.Getpid()) {
		t.Fatal("expected PIDAlive(os.Getpid()) == true")
	}
	if PIDAlive(-1) {
		t.Fatal("expected PIDAlive(-1) == false")
	}

	paths, _ := config.ResolvePaths(t.TempDir())
	RecordAttachedPIDs(paths, []int{os.Getpid(), 99999999})
	got := ReadAttachedPIDs(paths)
	if !got[os.Getpid()] {
		t.Fatalf("expected current pid in attached.pids, got %v", got)
	}
	if got[99999999] {
		t.Fatalf("expected dead pid 99999999 to be pruned, got %v", got)
	}
}

func TestIsProxyHealthyFindPortAndStopCleanup(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	caMgr, err := ca.NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := caMgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	srv, err := proxy.NewServer(caMgr, proxy.Options{
		Paths:         paths,
		PreferredPort: 19200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if !IsProxyHealthy(srv.Port(), time.Second) {
		t.Fatalf("expected proxy on port %d to be healthy", srv.Port())
	}
	if p := FindHealthyPort(srv.Port(), paths, false); p != srv.Port() {
		t.Fatalf("FindHealthyPort = %d, want %d", p, srv.Port())
	}

	// Verify StopProxyDaemon cleans up proxy.pid, proxy.port, and proxy.token.
	_ = srv.Close()
	_ = os.WriteFile(paths.PIDFile(), []byte("99999999"), 0o644)
	_ = os.WriteFile(paths.PortFile(), []byte("19200"), 0o644)
	_ = os.WriteFile(paths.TokenFile(), []byte("tok"), 0o600)
	_ = os.WriteFile(filepath.Join(paths.BaseDir, "watch.pid"), []byte("99999999"), 0o644)

	if err := StopProxyDaemon(paths, 19200); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{paths.PIDFile(), paths.PortFile(), paths.TokenFile()} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed by StopProxyDaemon", f)
		}
	}
}

func TestWatchStepNoUnattachedApp(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	// When no Antigravity process is running, WatchStep returns (false, nil).
	if len(ListAntigravityPIDs()) == 0 {
		relaunched, err := WatchStep(context.Background(), WatchOptions{Paths: paths})
		if err != nil || relaunched {
			t.Fatalf("WatchStep = (%v, %v), want (false, nil)", relaunched, err)
		}
	}
}

func TestSingleInstanceTakeoverKillsPreviousAndCleansState(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(tmp, "state"))
	_ = config.EnsureDir(paths.BaseDir, 0o700)
	_ = os.WriteFile(paths.PIDFile(), []byte("99999999"), 0o644)
	_ = os.WriteFile(paths.PortFile(), []byte("19200"), 0o644)
	_ = os.WriteFile(paths.TokenFile(), []byte("tok"), 0o600)

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 > nul")
	} else {
		cmd = exec.Command("sleep", "30")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy previous process: %v", err)
	}
	oldPID := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if PIDAlive(oldPID) {
			_ = StopProcessTree(oldPID)
		}
	})

	pidFile := filepath.Join(tmp, "agyconnect.instance.pid")
	lockFile := filepath.Join(tmp, "agyconnect.takeover.lock")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(oldPID)), 0o644)

	err := acquireSingleInstanceWith(context.Background(), paths, 19200, pidFile, lockFile, func() []int {
		return []int{oldPID}
	})
	if err != nil {
		t.Fatalf("acquireSingleInstanceWith: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected previous process %d to be terminated", oldPID)
	}
	if PIDAlive(oldPID) {
		t.Fatalf("expected PIDAlive(%d) == false after takeover", oldPID)
	}
	if got := ReadPIDFile(pidFile); got != os.Getpid() {
		t.Fatalf("instance pid = %d, want %d", got, os.Getpid())
	}
	for _, f := range []string{paths.PIDFile(), paths.PortFile(), paths.TokenFile()} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed during takeover", f)
		}
	}

	// Release should remove pidFile when it belongs to current process.
	releaseSingleInstanceWith(pidFile)
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed by releaseSingleInstanceWith", pidFile)
	}

	// Release must NOT remove pidFile if another instance owns it.
	_ = os.WriteFile(pidFile, []byte("99999998"), 0o644)
	releaseSingleInstanceWith(pidFile)
	if _, err := os.Stat(pidFile); err != nil {
		t.Fatalf("expected %s owned by another PID to remain, got err=%v", pidFile, err)
	}
}

func TestIsManagedChildEnv(t *testing.T) {
	t.Setenv(ManagedChildEnvKey, "")
	if IsManagedChild() {
		t.Fatal("expected IsManagedChild() == false when unset")
	}
	t.Setenv(ManagedChildEnvKey, "1")
	if !IsManagedChild() {
		t.Fatal("expected IsManagedChild() == true when set to 1")
	}
}
