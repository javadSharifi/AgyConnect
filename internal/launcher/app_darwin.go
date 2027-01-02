//go:build darwin

package launcher

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func darwinCmdPath(name, fallback string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return fallback
}

// FindAntigravityApp locates Antigravity.app on macOS.
func FindAntigravityApp() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return findAntigravityAppContext(ctx)
}

func findAntigravityAppContext(ctx context.Context) string {
	apps := findAntigravityAppsContext(ctx)
	if len(apps) > 0 {
		return apps[0]
	}
	return ""
}

func findAntigravityAppsContext(ctx context.Context) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		key := p
		if abs, err := filepath.Abs(p); err == nil {
			key = abs
		}
		if resolved, err := filepath.EvalSymlinks(key); err == nil {
			key = resolved
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, p)
	}
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		if _, err := os.Stat(env); err == nil {
			add(env)
		}
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/Applications/Antigravity.app",
		filepath.Join(home, "Applications", "Antigravity.app"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			add(c)
		}
	}
	if raw, err := exec.CommandContext(ctx, darwinCmdPath("mdfind", "/usr/bin/mdfind"), "kMDItemCFBundleIdentifier == 'com.google.antigravity'").Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if p := strings.TrimSpace(line); p != "" {
				if _, err := os.Stat(p); err == nil {
					add(p)
				}
			}
		}
	}
	return out
}

type darwinBundle struct {
	path       string
	resolved   string
	executable string
}

func identifyBundle(path string) darwinBundle {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return identifyBundleContext(ctx, path)
}

func identifyBundleContext(ctx context.Context, path string) darwinBundle {
	if path == "" {
		return darwinBundle{}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return darwinBundle{}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		resolved = path
	}
	exe := "Antigravity"
	plist := filepath.Join(resolved, "Contents", "Info.plist")
	if out, err := exec.CommandContext(ctx, "/usr/libexec/PlistBuddy", "-c", "Print :CFBundleExecutable", plist).Output(); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" && name != "." && name != ".." && filepath.Base(name) == name {
			exe = name
		}
	}
	return darwinBundle{path, resolved, exe}
}

type darwinPIDs struct {
	main []int
	all  []int
}

// comm excludes arguments so paths passed to editors or shells never qualify.
func (b darwinBundle) processes(ctx context.Context) (darwinPIDs, error) {
	var pids darwinPIDs
	out, err := exec.CommandContext(ctx, darwinCmdPath("ps", "/bin/ps"), "-ww", "-U", strconv.Itoa(os.Getuid()), "-o", "pid=,comm=").Output()
	if err != nil {
		return pids, err
	}
	mainRel := strings.ToLower("MacOS/" + b.executable)
	translocMarker := ""
	if b.resolved != "" {
		translocMarker = strings.ToLower("/" + filepath.Base(b.resolved) + "/Contents/")
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sep])
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		exe := strings.TrimSpace(line[sep:])
		if !filepath.IsAbs(exe) {
			continue
		}
		exeLower := strings.ToLower(exe)
		if b.path == "" {
			// Discovery failed. Recognize an exact main executable for status and keep helpers in all.
			if strings.HasSuffix(exeLower, "/antigravity.app/contents/macos/antigravity") {
				pids.main = append(pids.main, pid)
				pids.all = append(pids.all, pid)
			} else if strings.Contains(exeLower, "/antigravity.app/contents/") {
				pids.all = append(pids.all, pid)
			}
			continue
		}
		matched := false
		for _, root := range []string{b.path, b.resolved} {
			prefix := strings.ToLower(root + "/Contents/")
			rel, ok := strings.CutPrefix(exeLower, prefix)
			if !ok {
				continue
			}
			pids.all = append(pids.all, pid)
			if rel == mainRel {
				pids.main = append(pids.main, pid)
			}
			matched = true
			break
		}
		if !matched && translocMarker != "" && strings.Contains(exeLower, "/apptranslocation/") {
			if _, rel, ok := strings.Cut(exeLower, translocMarker); ok {
				pids.all = append(pids.all, pid)
				if rel == mainRel {
					pids.main = append(pids.main, pid)
				}
			}
		}
	}
	return pids, nil
}

func (b darwinBundle) mainPIDsContext(ctx context.Context) []int {
	pids, _ := b.processes(ctx)
	return pids.main
}

func (b darwinBundle) mainPIDs() []int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return b.mainPIDsContext(ctx)
}

// ListAntigravityPIDs returns only main processes in the selected bundle.
func ListAntigravityPIDs() []int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return identifyBundleContext(ctx, findAntigravityAppContext(ctx)).mainPIDsContext(ctx)
}

// IsRunning guards writes to account stores. Helpers may outlive the main
// process. Check all discovered installations, and if enumeration fails,
// require Quit to confirm a clean shutdown.
func (a *AppControllerAdapter) IsRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	apps := findAntigravityAppsContext(ctx)
	for _, app := range apps {
		pids, err := identifyBundleContext(ctx, app).processes(ctx)
		if err != nil || len(pids.all) > 0 {
			return true
		}
	}
	return false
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

// QuitAntigravity never kills helpers or forces an exit over unsaved work.
func QuitAntigravity(timeout time.Duration) bool {
	return quitBundle(identifyBundle(FindAntigravityApp()), timeout, func(pid int) {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	})
}

func quitBundle(bundle darwinBundle, timeout time.Duration, terminate func(int)) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	initial, err := bundle.processes(ctx)
	if err != nil {
		return false
	}
	if len(initial.all) == 0 {
		return true
	}
	if bundle.path == "" {
		return false
	}
	if len(initial.main) > 0 {
		output, err := exec.CommandContext(ctx,
			darwinCmdPath("osascript", "/usr/bin/osascript"),
			"-e", "on run argv",
			"-e", "if application (item 1 of argv) is running then tell application (item 1 of argv) to quit",
			"-e", "end run",
			"--", bundle.resolved,
		).CombinedOutput()
		if err != nil {
			// A cancelled quit (e.g. unsaved changes) must never trigger SIGTERM.
			if ctx.Err() != nil || !strings.Contains(string(output), "(-1743)") {
				return false
			}
			current, err := bundle.processes(ctx)
			if err != nil {
				return false
			}
			for _, pid := range current.main {
				if slices.Contains(initial.main, pid) {
					terminate(pid)
				}
			}
			var stop context.CancelFunc
			ctx, stop = context.WithTimeout(ctx, 3*time.Second)
			defer stop()
		}
	} else if len(initial.all) > 0 {
		config.DefaultLogger().Log("WARN", "launcher", "Antigravity main process already exited; orphaned helper pids still running: %v", initial.all)
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		remaining, err := bundle.processes(ctx)
		if err != nil {
			return false
		}
		if len(remaining.all) == 0 {
			return true
		}
		select {
		case <-ctx.Done():
			config.DefaultLogger().Log("WARN", "launcher", "Antigravity still running after quit request (remaining pids=%v)", remaining.all)
			return false
		case <-ticker.C:
		}
	}
}

// LaunchAntigravity launches Antigravity.app with env and verifies startup.
func LaunchAntigravity(appPath string, env map[string]string, paths *config.Paths) error {
	return LaunchAntigravityWithArgs(appPath, nil, env, paths)
}

// LaunchAntigravityWithArgs launches Antigravity.app with optional safe launch arguments
// and verifies that a process starts and remains running briefly.
func LaunchAntigravityWithArgs(appPath string, extraArgs []string, env map[string]string, paths *config.Paths) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	bundle := identifyBundleContext(ctx, appPath)
	before := make(map[int]bool)
	for _, p := range bundle.mainPIDsContext(ctx) {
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
	if err := exec.CommandContext(ctx, darwinCmdPath("open", "/usr/bin/open"), args...).Run(); err != nil {
		return err
	}

	recordSeen := func(seenNew map[int]bool) {
		if len(env) == 0 || paths == nil || len(seenNew) == 0 {
			return
		}
		allPIDs := make([]int, 0, len(seenNew))
		for p := range seenNew {
			allPIDs = append(allPIDs, p)
		}
		AddAttachedPIDs(paths, allPIDs)
	}

	deadline := time.Now().Add(12 * time.Second)
	var settleUntil time.Time
	seenNew := make(map[int]bool)
	sawAny := false
	for time.Now().Before(deadline) {
		added := false
		cur := bundle.mainPIDsContext(ctx)
		for _, p := range cur {
			if !before[p] && !seenNew[p] {
				seenNew[p] = true
				added = true
				sawAny = true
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
	finalCur := bundle.mainPIDsContext(ctx)
	if !sawAny {
		// Check whether an existing instance accepted the open request.
		if len(finalCur) == 0 {
			return fmt.Errorf("Antigravity launch requested via open, but no running process was detected")
		}
	} else {
		alive := false
		for p := range seenNew {
			if slices.Contains(finalCur, p) {
				alive = true
				break
			}
		}
		if !alive {
			return fmt.Errorf("Antigravity process exited immediately after launch")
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
