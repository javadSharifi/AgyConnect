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

func darwinAppName() string {
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		base := strings.TrimSuffix(filepath.Base(env), ".app")
		if base != "" {
			return base
		}
	}
	return "Antigravity"
}

// ListAntigravityPIDs returns PIDs of running Antigravity processes.
func ListAntigravityPIDs() []int {
	out, err := exec.Command("pgrep", "-U", strconv.Itoa(os.Getuid()), "-x", darwinAppName()).Output()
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

func collectDescendantPIDs(rootPID int) []int {
	var all []int
	seen := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out, err := exec.Command("pgrep", "-P", strconv.Itoa(cur)).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if child, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && child > 0 && !seen[child] {
				seen[child] = true
				all = append(all, child)
				queue = append(queue, child)
			}
		}
	}
	return all
}

// StopProcessTree terminates pid and all of its descendant processes on macOS.
func StopProcessTree(pid int) error {
	if pid <= 0 {
		return nil
	}
	descendants := collectDescendantPIDs(pid)
	for i := len(descendants) - 1; i >= 0; i-- {
		_ = syscall.Kill(descendants[i], syscall.SIGTERM)
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	time.Sleep(300 * time.Millisecond)
	for i := len(descendants) - 1; i >= 0; i-- {
		if PIDAlive(descendants[i]) {
			_ = syscall.Kill(descendants[i], syscall.SIGKILL)
		}
	}
	if PIDAlive(pid) {
		return syscall.Kill(pid, syscall.SIGKILL)
	}
	return nil
}

func findUnattachedAntigravity(paths *config.Paths, _ bool) []int {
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

func listAntigravityAppProcessPIDs() []int {
	pattern := "/" + darwinAppName() + ".app/Contents/"
	out, err := exec.Command("pgrep", "-U", strconv.Itoa(os.Getuid()), "-f", pattern).Output()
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

// QuitAntigravity quits Antigravity gracefully via osascript, falling back to SIGTERM then pkill -9.
func QuitAntigravity(timeout time.Duration) bool {
	if len(ListAntigravityPIDs()) == 0 && len(listAntigravityAppProcessPIDs()) == 0 {
		return true
	}
	uid := strconv.Itoa(os.Getuid())
	appName := darwinAppName()
	waitUntil := timeout
	if err := exec.Command("osascript", "-e", fmt.Sprintf(`tell application %q to quit`, appName)).Run(); err != nil {
		// Without macOS Automation permission (-1743), osascript fails immediately;
		// send SIGTERM and wait up to 3s instead of stalling the full timeout.
		_ = exec.Command("pkill", "-TERM", "-U", uid, "-x", appName).Run()
		_ = exec.Command("pkill", "-TERM", "-U", uid, "-f", "/"+appName+".app/Contents/").Run()
		if waitUntil > 3*time.Second {
			waitUntil = 3 * time.Second
		}
	}
	deadline := time.Now().Add(waitUntil)
	for time.Now().Before(deadline) {
		if len(ListAntigravityPIDs()) == 0 && len(listAntigravityAppProcessPIDs()) == 0 {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = exec.Command("pkill", "-9", "-U", uid, "-x", appName).Run()
	_ = exec.Command("pkill", "-9", "-U", uid, "-f", "/"+appName+".app/Contents/").Run()
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if len(ListAntigravityPIDs()) == 0 && len(listAntigravityAppProcessPIDs()) == 0 {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return len(ListAntigravityPIDs()) == 0 && len(listAntigravityAppProcessPIDs()) == 0
}

// LaunchAntigravity launches Antigravity.app with env and records newly spawned PIDs up to 12s.
func LaunchAntigravity(appPath string, env map[string]string, paths *config.Paths) error {
	return LaunchAntigravityWithArgs(appPath, nil, env, paths)
}

// LaunchAntigravityWithArgs launches Antigravity.app with optional safe launch arguments.
func LaunchAntigravityWithArgs(appPath string, extraArgs []string, env map[string]string, paths *config.Paths) error {
	before := make(map[int]bool)
	for _, p := range ListAntigravityPIDs() {
		before[p] = true
	}
	args := []string{"-n", "-a", appPath}
	for k, v := range env {
		args = append(args, "--env", k+"="+v)
	}
	if safe := FilterRelaunchArgs(extraArgs); len(safe) > 0 {
		args = append(args, "--args")
		args = append(args, safe...)
	}
	if err := exec.Command("open", args...).Run(); err != nil {
		return err
	}
	if len(env) > 0 && paths != nil {
		recordSeen := func(seenNew map[int]bool) {
			allPIDs := make([]int, 0, len(seenNew))
			for p := range seenNew {
				allPIDs = append(allPIDs, p)
			}
			AddAttachedPIDs(paths, allPIDs)
		}

		deadline := time.Now().Add(12 * time.Second)
		var settleUntil time.Time
		seenNew := make(map[int]bool)
		for time.Now().Before(deadline) {
			added := false
			for _, p := range ListAntigravityPIDs() {
				if !before[p] && !seenNew[p] {
					seenNew[p] = true
					added = true
					if settleUntil.IsZero() {
						settleUntil = time.Now().Add(1500 * time.Millisecond)
					}
				}
			}
			if added {
				recordSeen(seenNew)
			}
			if !settleUntil.IsZero() && time.Now().After(settleUntil) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		recordSeen(seenNew)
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
