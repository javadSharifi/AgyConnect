//go:build darwin

package launcher

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestDarwinServiceLifecycle(t *testing.T) {
	dir := t.TempDir()
	paths, err := config.ResolvePaths(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}

	st := serviceStatusDarwin(dir)
	if st.Kind != "launchd" || st.Installed || st.Enabled {
		t.Fatalf("initial status = %+v, want launchd installed=false enabled=false", st)
	}

	var calls [][]string
	run := func(args ...string) error {
		calls = append(calls, args)
		return nil
	}

	if err := enableServiceDarwin(dir, paths, "/usr/local/bin/agyconnect", run); err != nil {
		t.Fatalf("enableServiceDarwin: %v", err)
	}

	st = serviceStatusDarwin(dir)
	if !st.Installed || !st.Enabled {
		t.Fatalf("after enable status = %+v, want installed=true enabled=true", st)
	}

	plistBytes, err := os.ReadFile(filepath.Join(dir, "com.agy-proxy.plist"))
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	plist := string(plistBytes)
	if !strings.Contains(plist, "<string>watch</string>") || !strings.Contains(plist, "<key>RunAtLoad</key><true/>") {
		t.Fatalf("unexpected plist contents:\n%s", plist)
	}

	if err := disableServiceDarwin(dir, run); err != nil {
		t.Fatalf("disableServiceDarwin: %v", err)
	}
	st = serviceStatusDarwin(dir)
	if !st.Installed || st.Enabled {
		t.Fatalf("after disable status = %+v, want installed=true enabled=false", st)
	}
	if len(calls) < 3 {
		t.Fatalf("expected launchctl calls, got %v", calls)
	}
	if !strings.Contains(plist, "<key>ThrottleInterval</key><integer>10</integer>") || !strings.Contains(plist, "<key>PATH</key>") {
		t.Fatalf("expected ThrottleInterval and PATH in plist:\n%s", plist)
	}

	// Failing launchctl load should return error and remove incomplete plist.
	errFail := enableServiceDarwin(dir, paths, "/usr/local/bin/agyconnect", func(args ...string) error {
		if len(args) > 0 && (args[0] == "load" || args[0] == "bootstrap") {
			return errors.New("load failed")
		}
		return nil
	})
	if errFail == nil {
		t.Fatal("expected enableServiceDarwin to fail when launchctl load fails")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "com.agy-proxy.plist")); !os.IsNotExist(statErr) {
		t.Fatal("expected plist to be removed after failed launchctl load")
	}
}

func TestStopProcessTreeKillsChildrenDarwin(t *testing.T) {
	childPidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := exec.Command("sh", "-c", "sleep 30 & echo $! > "+childPidFile+"; wait")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start parent: %v", err)
	}
	t.Cleanup(func() {
		_ = StopProcessTree(cmd.Process.Pid)
		_ = cmd.Wait()
	})

	var childPID int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(childPidFile); err == nil {
			if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p > 0 {
				childPID = p
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("child PID was not written")
	}
	if err := StopProcessTree(cmd.Process.Pid); err != nil {
		t.Fatalf("StopProcessTree: %v", err)
	}
	_ = cmd.Wait()
	time.Sleep(100 * time.Millisecond)
	if PIDAlive(childPID) {
		t.Fatalf("expected child PID %d to be terminated by StopProcessTree", childPID)
	}
}
