package launcher

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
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

	// AddAttachedPIDs must merge without dropping existing live PIDs.
	cmd := exec.Command("cmd", "/c", "ping -n 10 127.0.0.1 > nul")
	if runtime.GOOS != "windows" {
		cmd = exec.Command("sleep", "10")
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	otherPID := cmd.Process.Pid
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() {
		if PIDAlive(otherPID) {
			_ = StopProcessTree(otherPID)
		}
	})
	AddAttachedPIDs(paths, []int{otherPID})
	merged := ReadAttachedPIDs(paths)
	if !merged[os.Getpid()] || !merged[otherPID] {
		t.Fatalf("expected both %d and %d in merged attached.pids, got %v", os.Getpid(), otherPID, merged)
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
	if ok, pid, hasCap, dirTag := probeProxyHealth(srv.Port(), time.Second); !ok || pid != os.Getpid() || !hasCap || dirTag != config.ProxyDirTag(paths.BaseDir) {
		t.Fatalf("probeProxyHealth = (%v, %d, %v, %q), want (true, %d, true, %q)", ok, pid, hasCap, dirTag, os.Getpid(), config.ProxyDirTag(paths.BaseDir))
	}
	if p := FindHealthyPort(srv.Port(), paths, false); p != srv.Port() {
		t.Fatalf("FindHealthyPort = %d, want %d", p, srv.Port())
	}

	// An alias should discover the same running profile without changing path spelling.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(paths.BaseDir, alias); err == nil {
		aliasPaths, err := config.ResolvePaths(alias)
		if err != nil || aliasPaths.BaseDir != alias {
			t.Fatalf("ResolvePaths alias = %v, %v", aliasPaths, err)
		}
		if p := FindHealthyPort(srv.Port(), aliasPaths, false); p != srv.Port() {
			t.Errorf("FindHealthyPort via alias = %d, want %d", p, srv.Port())
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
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
	}, false)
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

func TestSingleInstancePreservesEnabledService(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(tmp, "state"))
	_ = config.EnsureDir(paths.BaseDir, 0o700)
	_ = os.WriteFile(paths.PortFile(), []byte("19200"), 0o644)
	_ = os.WriteFile(paths.TokenFile(), []byte("tok"), 0o600)

	startSleep := func() (*exec.Cmd, chan error) {
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 > nul")
		} else {
			cmd = exec.Command("sleep", "30")
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start dummy process: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() {
			if PIDAlive(cmd.Process.Pid) {
				_ = StopProcessTree(cmd.Process.Pid)
			}
		})
		return cmd, done
	}

	watchCmd, _ := startSleep()
	proxyCmd, _ := startSleep()
	oldUICmd, oldUIDone := startSleep()

	_ = os.WriteFile(filepath.Join(paths.BaseDir, "watch.pid"), []byte(strconv.Itoa(watchCmd.Process.Pid)), 0o644)
	_ = os.WriteFile(paths.PIDFile(), []byte(strconv.Itoa(proxyCmd.Process.Pid)), 0o644)

	pidFile := filepath.Join(tmp, "agyconnect.instance.pid")
	lockFile := filepath.Join(tmp, "agyconnect.takeover.lock")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(oldUICmd.Process.Pid)), 0o644)

	err := acquireSingleInstanceWith(context.Background(), paths, 19200, pidFile, lockFile, func() []int {
		return []int{watchCmd.Process.Pid, proxyCmd.Process.Pid, oldUICmd.Process.Pid}
	}, true)
	if err != nil {
		t.Fatalf("acquireSingleInstanceWith(preserveService=true): %v", err)
	}

	select {
	case <-oldUIDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected previous UI process %d to be terminated", oldUICmd.Process.Pid)
	}
	if !PIDAlive(watchCmd.Process.Pid) {
		t.Fatalf("expected watch process %d to remain alive when service is preserved", watchCmd.Process.Pid)
	}
	if !PIDAlive(proxyCmd.Process.Pid) {
		t.Fatalf("expected proxy process %d to remain alive when service is preserved", proxyCmd.Process.Pid)
	}
	for _, f := range []string{paths.PIDFile(), paths.PortFile(), paths.TokenFile()} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("expected %s to remain when service is preserved, got err=%v", f, err)
		}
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

func TestSingleInstanceSkipsRestartParentPID(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(tmp, "state"))
	_ = config.EnsureDir(paths.BaseDir, 0o700)

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 > nul")
	} else {
		cmd = exec.Command("sleep", "30")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy parent: %v", err)
	}
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() {
		if PIDAlive(cmd.Process.Pid) {
			_ = StopProcessTree(cmd.Process.Pid)
		}
	})

	t.Setenv(RestartParentPIDEnvKey, strconv.Itoa(cmd.Process.Pid))
	pidFile := filepath.Join(tmp, "agyconnect.instance.pid")
	lockFile := filepath.Join(tmp, "agyconnect.takeover.lock")

	err := acquireSingleInstanceWith(context.Background(), paths, 19200, pidFile, lockFile, func() []int {
		return []int{cmd.Process.Pid}
	}, false)
	if err != nil {
		t.Fatalf("acquireSingleInstanceWith: %v", err)
	}
	if got := os.Getenv(RestartParentPIDEnvKey); got != "" {
		t.Fatalf("expected %s to be unset after acquisition, got %q", RestartParentPIDEnvKey, got)
	}
	if !PIDAlive(cmd.Process.Pid) {
		t.Fatalf("expected restart parent PID %d not to be killed via StopProcessTree", cmd.Process.Pid)
	}
}

func TestSingleInstancePathsIsolatedByBaseDir(t *testing.T) {
	tmp := t.TempDir()
	p1, _ := config.ResolvePaths(filepath.Join(tmp, "dir1"))
	p2, _ := config.ResolvePaths(filepath.Join(tmp, "dir2"))
	if instancePIDPath(p1) == instancePIDPath(p2) {
		t.Fatalf("expected distinct instance.pid paths, got %s", instancePIDPath(p1))
	}
	if takeoverLockPath(p1) == takeoverLockPath(p2) {
		t.Fatalf("expected distinct takeover.lock paths, got %s", takeoverLockPath(p1))
	}
}

func TestWatchStepSkipsWhenProxyPaused(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(tmp, "state"))
	_ = config.EnsureDir(paths.BaseDir, 0o700)
	if err := SetProxyPaused(paths, true); err != nil {
		t.Fatal(err)
	}
	if !IsProxyPaused(paths) {
		t.Fatal("expected IsProxyPaused to be true")
	}
	relaunched, err := WatchStep(context.Background(), WatchOptions{Paths: paths})
	if err != nil || relaunched {
		t.Fatalf("WatchStep when paused = (%v, %v), want (false, nil)", relaunched, err)
	}
	if err := SetProxyPaused(paths, false); err != nil {
		t.Fatal(err)
	}
	if IsProxyPaused(paths) {
		t.Fatal("expected IsProxyPaused to be false after clearing")
	}
}

func TestAnalyzeAntigravityLSLog_AndTail(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "language_server.log")
	content := strings.Join([]string{
		"I1209 12:06:32.000 Shutting down language server",
		"E1209 12:06:37.527 Failed to poll ListExperiments: error getting token source: You are not logged into Antigravity.",
		`E1209 12:06:38.000 Post "https://oauth2.googleapis.com/token": dial tcp 209.85.233.95:443: connectex: An attempt was made to access a socket in a way forbidden by its access permissions.`,
	}, "\n")
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := TailAntigravityLSLog(logPath, 10)
	if err != nil {
		t.Fatalf("TailAntigravityLSLog: %v", err)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	sum := AnalyzeAntigravityLSLog(lines)
	if !sum.Found || !sum.NotLoggedIn || !sum.SocketBlocked10013 || sum.RestartCount != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.IssueCode != "SOCKET_ACCESS_DENIED" {
		t.Fatalf("expected SOCKET_ACCESS_DENIED, got %q", sum.IssueCode)
	}

	wcSum := AnalyzeAntigravityLSLog([]string{
		"W1209 13:06:44.394 WebChannel: XMLHTTP Bad status 0 (rpc)",
		"E1209 13:06:54.077 WebChannel error callback triggered: 1",
	})
	if wcSum.WebChannelDrops != 2 || wcSum.WebChannelUnrecovered != 2 || wcSum.IssueCode != "WEBCHANNEL_DISCONNECT" {
		t.Fatalf("unexpected WebChannel summary: %+v", wcSum)
	}

	wcRecovered := AnalyzeAntigravityLSLog([]string{
		"W1209 13:06:44.394 WebChannel: XMLHTTP Bad status 0 (rpc)",
		"I1209 13:06:54.553 Connection status: Connected",
	})
	if wcRecovered.WebChannelDrops != 1 || wcRecovered.WebChannelUnrecovered != 0 || !wcRecovered.WebChannelReconnected || wcRecovered.IssueCode != "" {
		t.Fatalf("expected self-recovered WebChannel to clear issue, got %+v", wcRecovered)
	}
}

func TestAnalyzeAntigravityLSLogAuthenticationTransitions(t *testing.T) {
	lines := []string{
		"I1210 11:49:31.110232 auth_status_telemetry.go:58] [auth-status] rpc=has_auth_token has_token=false",
		"E1210 11:49:31.591892 errorreport.go:282] failed to construct executor: unknown model key MODEL_PLACEHOLDER_M526: model not found",
	}
	if sum := AnalyzeAntigravityLSLog(lines); sum.IssueCode != "AUTH_NOT_LOGGED_IN" || !sum.NotLoggedIn {
		t.Fatalf("missing-token telemetry did not explain the agent failure: %+v", sum)
	}
	if sum := AnalyzeAntigravityLSLog(lines[1:]); sum.IssueCode != "MODEL_NOT_FOUND" {
		t.Fatalf("model failure was not recognized: %+v", sum)
	}
	lines = append(lines,
		"W1210 11:49:35.069863 cache.go:269] error getting token source: You are not logged into Antigravity.",
		"I1210 11:50:04.015646 server.go:5714] Auth succeeded, refreshing features and managers",
	)
	if sum := AnalyzeAntigravityLSLog(lines); sum.IssueCode != "" || sum.NotLoggedIn {
		t.Fatalf("historical outage still shown after successful login: %+v", sum)
	}
}

func TestWebChannelMonitorAndIncrementalRead(t *testing.T) {
	var m webChannelMonitor
	now := time.Now()

	if m.observeEvents(2, false, now) != 2 || m.due(now) {
		t.Fatalf("expected 2 drops below threshold, monitor=%+v", m)
	}
	// Self-recovery clears pending drops so healthy reconnects do not restart IDE.
	m.observeEvents(0, true, now)
	if len(m.drops) != 0 || m.due(now) {
		t.Fatalf("expected reconnect to clear drops, monitor=%+v", m)
	}

	if m.observeEvents(3, false, now) != 3 || !m.due(now) {
		t.Fatalf("expected threshold reached after 3 unrecovered drops, monitor=%+v", m)
	}
	m.recovered(now)
	if m.due(now) {
		t.Fatal("expected cooldown to suppress recovery")
	}

	later := now.Add(webChannelRecoveryCooldown + time.Minute)
	m.observeEvents(2, false, later)
	if m.due(later) {
		t.Fatal("expected 2 drops after cooldown not to trigger")
	}
	m.observeEvents(1, false, later)
	if !m.due(later) {
		t.Fatalf("expected 3 drops after cooldown to trigger, monitor=%+v", m)
	}

	// Verify ReadAppendedAntigravityLSLog starts at EOF, reads only appended lines, and handles truncation.
	tmp := t.TempDir()
	p := filepath.Join(tmp, "ls.log")
	if err := os.WriteFile(p, []byte("old line 1\nold line 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	offset := int64(-1)
	lines, err := ReadAppendedAntigravityLSLog(p, &offset)
	if err != nil || len(lines) != 0 {
		t.Fatalf("initial read = (%v, %v), want empty", lines, err)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("new drop 1\nnew drop 2\n")
	_ = f.Close()

	lines, err = ReadAppendedAntigravityLSLog(p, &offset)
	if err != nil || len(lines) != 2 || lines[0] != "new drop 1" {
		t.Fatalf("appended read = (%v, %v), want 2 new lines", lines, err)
	}
	// Truncate and write 1 line -> offset must reset cleanly.
	if err := os.WriteFile(p, []byte("rotated line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err = ReadAppendedAntigravityLSLog(p, &offset)
	if err != nil || len(lines) != 1 || lines[0] != "rotated line" {
		t.Fatalf("truncated read = (%v, %v), want rotated line", lines, err)
	}
}

func TestIsAccountOperationActive_DetectsRollbackMarker(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	if err := config.EnsureDir(paths.AccountsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if isAccountOperationActive(paths) {
		t.Fatal("expected isAccountOperationActive=false initially")
	}
	rbPath := filepath.Join(paths.AccountsDir(), ".rollback.json")
	if err := os.WriteFile(rbPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isAccountOperationActive(paths) {
		t.Fatal("expected isAccountOperationActive=true when .rollback.json exists")
	}
	_ = os.Remove(rbPath)
	if isAccountOperationActive(paths) {
		t.Fatal("expected isAccountOperationActive=false after .rollback.json removed")
	}
}

func TestAddAttachedPIDsWaitsForProfileFileLock(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	unlock, err := acquireGlobalTakeoverLock(context.Background(), filepath.Join(paths.BaseDir, "attached.pids.lock"))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		AddAttachedPIDs(paths, []int{os.Getpid()})
		close(done)
	}()
	select {
	case <-done:
		t.Error("attachment merge completed while another writer held the profile lock")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	<-done
	if !ReadAttachedPIDs(paths)[os.Getpid()] {
		t.Fatal("attachment was not recorded after releasing the profile lock")
	}
}
