//go:build linux

package launcher

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// FindAntigravityApp locates the Antigravity binary on Linux.
func FindAntigravityApp() string {
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		if info, err := os.Stat(env); err == nil && !info.IsDir() {
			return env
		}
	}
	if p, err := exec.LookPath("antigravity"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/usr/bin/antigravity",
		"/opt/Antigravity/antigravity",
		filepath.Join(home, ".local", "bin", "antigravity"),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

// ListAntigravityPIDs returns PIDs of running Antigravity processes on Linux
// by inspecting /proc/<pid>/exe and /proc/<pid>/comm (never matching unrelated command lines).
func ListAntigravityPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	targetBase := "antigravity"
	if app := FindAntigravityApp(); app != "" {
		if b := strings.ToLower(filepath.Base(app)); b != "" {
			targetBase = b
		}
	}
	self := os.Getpid()
	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		procDir := filepath.Join("/proc", e.Name())
		if !isCurrentLinuxUserProcess(procDir) {
			continue
		}
		exePath, _ := os.Readlink(filepath.Join(procDir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		exeBase := strings.ToLower(filepath.Base(exePath))
		commBytes, _ := os.ReadFile(filepath.Join(procDir, "comm"))
		comm := strings.ToLower(strings.TrimSpace(string(commBytes)))
		if exeBase == targetBase || comm == targetBase {
			pids = append(pids, pid)
		}
	}
	return pids
}

// Use the real UID from status. The ownership of /proc/PID itself changes
// for non-dumpable processes, even when the process still belongs to this user.
func isCurrentLinuxUserProcess(procDir string) bool {
	status, err := os.ReadFile(filepath.Join(procDir, "status"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(status), "\n") {
		if uids, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(uids)
			return len(fields) > 0 && fields[0] == strconv.Itoa(os.Getuid())
		}
	}
	return false
}

// PIDAlive reports whether pid is alive on Linux.
func PIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// StopProcessTree terminates pid on Linux.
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
		comm, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
		if strings.TrimSpace(string(comm)) == "chrome-sandbox" {
			continue
		}
		envBytes, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
		if err != nil {
			if os.IsPermission(err) {
				// Setuid helper processes (e.g. chrome-sandbox) have unreadable /proc/<pid>/environ.
				continue
			}
		} else if bytes.Contains(envBytes, []byte("AGY_PROXY_ATTACHED=1")) {
			continue
		}
		unattached = append(unattached, pid)
	}
	return unattached
}

// QuitAntigravity terminates running Antigravity processes within timeout.
func QuitAntigravity(timeout time.Duration) bool {
	for _, pid := range ListAntigravityPIDs() {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if len(ListAntigravityPIDs()) == 0 {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	for _, pid := range ListAntigravityPIDs() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	reapDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(reapDeadline) {
		if len(ListAntigravityPIDs()) == 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return len(ListAntigravityPIDs()) == 0
}

// LaunchAntigravity starts Antigravity detached with Setsid and records PIDs up to 5s.
func LaunchAntigravity(appPath string, env map[string]string, paths *config.Paths) error {
	cmd := exec.Command(appPath)
	cmd.Env = mergeEnv(os.Environ(), env)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	rootPID := cmd.Process.Pid
	_ = cmd.Process.Release()

	if len(env) > 0 && paths != nil {
		AddAttachedPIDs(paths, []int{rootPID})
		attached := []int{rootPID}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if pids := ListAntigravityPIDs(); len(pids) > 0 {
				attached = append(attached, pids...)
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		AddAttachedPIDs(paths, attached)
	}
	return nil
}

// DetectConflictingUnlockers checks for conflicting AG_LS_PROXY env var.
func DetectConflictingUnlockers(_ int, _ *config.Paths) []string {
	if v := strings.TrimSpace(os.Getenv("AG_LS_PROXY")); v != "" {
		return []string{"AG_LS_PROXY=" + v}
	}
	return nil
}

// ResolveConflictingUnlockers clears AG_LS_PROXY.
func ResolveConflictingUnlockers() error {
	return os.Unsetenv("AG_LS_PROXY")
}
