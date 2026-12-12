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
	paths, _ := config.ResolvePaths(tmp)
	pidFile := filepath.Join(tmp, "starting.pid")
	t.Setenv("AGY_TEST_STARTING_PID_FILE", pidFile)
	fixture := filepath.Join(tmp, "starting-proxy")
	if err := os.WriteFile(fixture, []byte(`#!/bin/sh
printf '%s' "$$" > "$AGY_TEST_STARTING_PID_FILE"
exec /bin/sleep 30
`), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if pid := ReadPIDFile(pidFile); pid > 0 && PIDAlive(pid) {
			_ = StopProcessTree(pid)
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
}
