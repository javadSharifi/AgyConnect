//go:build darwin

package launcher

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// FindAntigravityApp locates Antigravity.app on macOS.
func FindAntigravityApp() string {
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env
		}
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/Applications/Antigravity.app",
		filepath.Join(home, "Applications", "Antigravity.app"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if out, err := exec.Command("mdfind", "kMDItemCFBundleIdentifier == 'com.google.antigravity'").Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if p := strings.TrimSpace(line); p != "" {
				return p
			}
		}
	}
	return ""
}

// ListAntigravityPIDs returns PIDs of running Antigravity processes.
func ListAntigravityPIDs() []int {
	out, err := exec.Command("pgrep", "-x", "Antigravity").Output()
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// PIDAlive reports whether pid is alive on macOS.
func PIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// StopProcessTree terminates pid on macOS.
func StopProcessTree(pid int) error {
	if pid <= 0 {
		return nil
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	time.Sleep(300 * time.Millisecond)
	if PIDAlive(pid) {
		return syscall.Kill(pid, syscall.SIGKILL)
	}
	return nil
}

// FindUnattachedAntigravity returns PIDs not attached to the proxy.
func FindUnattachedAntigravity(paths *config.Paths) []int {
	pids := ListAntigravityPIDs()
	if len(pids) == 0 {
		return nil
	}
	attached := ReadAttachedPIDs(paths)
	var unattached []int
	for _, pid := range pids {
		if attached[pid] {
			continue
		}
		if out, err := exec.Command("ps", "eww", "-p", strconv.Itoa(pid), "-o", "command=").Output(); err == nil {
			if strings.Contains(string(out), "AGY_PROXY_ATTACHED=1") {
				continue
			}
		}
		unattached = append(unattached, pid)
	}
	return unattached
}

// QuitAntigravity quits Antigravity gracefully via osascript, falling back to pkill.
func QuitAntigravity(timeout time.Duration) bool {
	_ = exec.Command("osascript", "-e", `tell application "Antigravity" to quit`).Run()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if len(ListAntigravityPIDs()) == 0 {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = exec.Command("pkill", "-9", "-x", "Antigravity").Run()
	return len(ListAntigravityPIDs()) == 0
}

// LaunchAntigravity launches Antigravity.app with env and records live PIDs up to 5s.
func LaunchAntigravity(appPath string, env map[string]string, paths *config.Paths) error {
	args := []string{"-n", "-a", appPath}
	for k, v := range env {
		args = append(args, "--env", k+"="+v)
	}
	if err := exec.Command("open", args...).Start(); err != nil {
		return err
	}
	if len(env) > 0 && paths != nil {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if pids := ListAntigravityPIDs(); len(pids) > 0 {
				RecordAttachedPIDs(paths, pids)
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}

// DetectConflictingUnlockers checks for conflicting LaunchAgents or AG_LS_PROXY.
func DetectConflictingUnlockers(_ int, _ *config.Paths) []string {
	var found []string
	if v := strings.TrimSpace(os.Getenv("AG_LS_PROXY")); v != "" {
		found = append(found, "AG_LS_PROXY="+v)
	} else if out, err := exec.Command("launchctl", "getenv", "AG_LS_PROXY").Output(); err == nil {
		if lv := strings.TrimSpace(string(out)); lv != "" {
			found = append(found, "AG_LS_PROXY="+lv)
		}
	}
	home, _ := os.UserHomeDir()
	matches, _ := filepath.Glob(filepath.Join(home, "Library", "LaunchAgents", "com.agunlocker.*.plist"))
	found = append(found, matches...)
	return found
}

// ResolveConflictingUnlockers unloads conflicting unlocker LaunchAgents and clears AG_LS_PROXY.
func ResolveConflictingUnlockers() error {
	_ = os.Unsetenv("AG_LS_PROXY")
	_ = exec.Command("launchctl", "unsetenv", "AG_LS_PROXY").Run()
	home, _ := os.UserHomeDir()
	matches, _ := filepath.Glob(filepath.Join(home, "Library", "LaunchAgents", "com.agunlocker.*.plist"))
	uid := fmt.Sprintf("gui/%d", os.Getuid())
	for _, m := range matches {
		_ = exec.Command("launchctl", "unload", "-w", m).Run()
		_ = exec.Command("launchctl", "bootout", uid, m).Run()
		if err := os.Rename(m, m+".disabled"); err != nil && !os.IsNotExist(err) {
			_ = os.Remove(m)
		}
	}
	return nil
}
