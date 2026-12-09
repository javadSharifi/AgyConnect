package cli

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorChildStartup_HealthyLongRunningProcess(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "agyconnect.exe")
	backup := exe + ".old"
	_ = os.WriteFile(exe, []byte("NEW"), 0o755)
	_ = os.WriteFile(backup, []byte("OLD"), 0o755)

	readyFile := filepath.Join(dir, "ready.flag")
	waitCh := make(chan error, 1)
	var killed atomic.Bool

	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = os.WriteFile(readyFile, []byte("ready\n"), 0o600)
		// Stay alive longer than startupTimeout to prove healthy processes are NOT killed.
		time.Sleep(250 * time.Millisecond)
		waitCh <- nil
	}()

	err := monitorChildStartup(waitCh, func() error {
		killed.Store(true)
		return nil
	}, readyFile, exe, 120*time.Millisecond)
	if err != nil {
		t.Fatalf("expected healthy long-running child to exit cleanly, got %v", err)
	}
	if killed.Load() {
		t.Fatal("healthy process was killed despite signaling readiness")
	}
}

func TestMonitorChildStartup_UnexpectedExitTriggersRollback(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "agyconnect.exe")
	backup := exe + ".old"
	_ = os.WriteFile(exe, []byte("BROKEN_NEW"), 0o755)
	_ = os.WriteFile(backup, []byte("GOOD_OLD"), 0o755)

	readyFile := filepath.Join(dir, "ready.flag")
	waitCh := make(chan error, 1)
	waitCh <- errors.New("exit status 1")

	err := monitorChildStartup(waitCh, nil, readyFile, exe, 500*time.Millisecond)
	if err == nil {
		t.Fatal("expected error on unexpected child exit")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "GOOD_OLD" {
		t.Fatalf("expected rollback to GOOD_OLD, got %q", got)
	}
}

func TestMonitorChildStartup_StartupTimeoutKillsAndRollsBack(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "agyconnect.exe")
	backup := exe + ".old"
	_ = os.WriteFile(exe, []byte("HUNG_NEW"), 0o755)
	_ = os.WriteFile(backup, []byte("GOOD_OLD"), 0o755)

	readyFile := filepath.Join(dir, "ready.flag")
	waitCh := make(chan error, 1)
	var killed atomic.Bool

	err := monitorChildStartup(waitCh, func() error {
		killed.Store(true)
		waitCh <- errors.New("killed")
		return nil
	}, readyFile, exe, 80*time.Millisecond)
	if err == nil {
		t.Fatal("expected error on startup timeout")
	}
	if !killed.Load() {
		t.Fatal("expected hung child process to be killed")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "GOOD_OLD" {
		t.Fatalf("expected rollback to GOOD_OLD after timeout, got %q", got)
	}
}
