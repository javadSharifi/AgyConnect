package launcher

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestStartProxyDaemonDoesNotSpawnAfterCancellation(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := StartProxyDaemon(ctx, paths, listener.Addr().(*net.TCPAddr).Port, filepath.Join(t.TempDir(), "missing-agyconnect")); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartProxyDaemon on canceled context = %v, want context.Canceled", err)
	}
}

func TestRecordedProxyListenerRequiresProfileStateAndSocketOwner(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	pid := os.Getpid()
	if got := recordedProxyListener(paths, port, pid); got != 0 {
		t.Fatalf("listener without profile files accepted with PID %d", got)
	}
	if err := config.AtomicWriteFile(paths.PortFile(), []byte(strconv.Itoa(port)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.AtomicWriteFile(paths.PIDFile(), []byte(strconv.Itoa(pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := recordedProxyListener(paths, port, 0); got != pid {
		t.Fatalf("local legacy listener with recorded PID not recognized: got %d, want %d", got, pid)
	}
	if got := recordedProxyListener(paths, port, pid+1); got != 0 {
		t.Fatalf("listener with mismatched PID accepted: %d", got)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if got := recordedProxyListener(paths, port, pid); got != 0 {
		t.Fatalf("local PID without active listener accepted: %d", got)
	}
}

func TestCanceledProxyStartupStopsChildWithoutRuntimeFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell as the starting child")
	}
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("AG_LS_PROXY", "")
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(tmp, "launchctl"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	paths, _ := config.ResolvePaths(tmp)
	pidFile := filepath.Join(tmp, "starting.pid")
	descendantFile := filepath.Join(tmp, "descendant.pid")
	t.Setenv("AGY_TEST_DESCENDANT_PID_FILE", descendantFile)
	t.Setenv("AGY_TEST_STARTING_PID_FILE", pidFile)
	fixture := filepath.Join(tmp, "starting-proxy")
	if err := os.WriteFile(fixture, []byte(`#!/bin/sh
/bin/sleep 30 &
printf '%s' "$!" > "$AGY_TEST_DESCENDANT_PID_FILE"
printf '%s' "$$" > "$AGY_TEST_STARTING_PID_FILE"
wait
`), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, path := range []string{pidFile, descendantFile} {
			if pid := ReadPIDFile(path); pid > 0 && PIDAlive(pid) {
				_ = StopProcessTree(pid)
			}
		}
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := StartProxyDaemon(ctx, paths, listener.Addr().(*net.TCPAddr).Port, fixture)
		done <- err
	}()
	var pid int
	for pid == 0 && ctx.Err() == nil {
		pid = ReadPIDFile(pidFile)
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || pid == 0 {
		t.Fatalf("startup cancellation = %v, starting child PID = %d", err, pid)
	}
	if PIDAlive(pid) {
		t.Fatalf("starting proxy PID %d survived cancellation before publishing runtime state", pid)
	}
	descendant := ReadPIDFile(descendantFile)
	if descendant == 0 {
		t.Fatal("proxy fixture did not start a child")
	}
	deadline := time.Now().Add(2 * time.Second)
	for PIDAlive(descendant) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if PIDAlive(descendant) {
		t.Fatalf("descendant PID %d survived proxy startup cancellation", descendant)
	}
}
