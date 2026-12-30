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

var linuxAntigravityBinNames = []string{
	"antigravity",
	"antigravity-app",
	"antigravity-ide",
}

func matchesLinuxAntigravityProcess(exeBase, comm, extraBase string) bool {
	exeBase = strings.ToLower(strings.TrimSpace(exeBase))
	comm = strings.ToLower(strings.TrimSpace(comm))
	extraBase = strings.ToLower(strings.TrimSpace(extraBase))
	for _, name := range linuxAntigravityBinNames {
		if exeBase == name || comm == name {
			return true
		}
	}
	return extraBase != "" && (exeBase == extraBase || comm == extraBase)
}

func parseDesktopExecBinary(content string) string {
	inEntry := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inEntry = line == "[Desktop Entry]"
			continue
		}
		if !inEntry {
			continue
		}
		val, ok := strings.CutPrefix(line, "Exec=")
		if !ok {
			continue
		}
		rest := strings.TrimSpace(val)
		for rest != "" {
			tok, next, ok := takePOSIXToken(rest)
			if !ok {
				return ""
			}
			if tok == "env" || (strings.HasPrefix(tok, "/") && filepath.Base(tok) == "env") || isPOSIXEnvAssignment(tok) {
				rest = next
				continue
			}
			if strings.HasPrefix(tok, "/") {
				return tok
			}
			return ""
		}
		return ""
	}
	return ""
}

func isValidLinuxAntigravityDesktopBinary(bin string) bool {
	if !strings.HasPrefix(bin, "/") {
		return false
	}
	base := strings.ToLower(filepath.Base(bin))
	for _, name := range linuxAntigravityBinNames {
		if base == name {
			return true
		}
	}
	switch base {
	case "sh", "bash", "dash", "zsh", "fish", "env", "flatpak", "snap", "xdg-open", "gtk-launch":
		return false
	}
	return strings.Contains(base, "antigravity")
}

func findAntigravityFromDesktopEntries(home string) string {
	var dirs []string
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		dirs = append(dirs, filepath.Join(xdg, "applications"))
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local", "share", "applications"))
	}
	dirs = append(dirs, "/usr/local/share/applications", "/usr/share/applications")

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			lower := strings.ToLower(e.Name())
			if !strings.HasPrefix(lower, "antigravity") || !strings.HasSuffix(lower, ".desktop") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			bin := parseDesktopExecBinary(string(raw))
			if !isValidLinuxAntigravityDesktopBinary(bin) {
				continue
			}
			if info, err := os.Stat(bin); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				return bin
			}
		}
	}
	return ""
}

var linuxDefaultAppRoots = []string{
	"/usr/bin",
	"/opt/Antigravity",
	"/opt/antigravity-app",
	"/opt/Antigravity IDE",
}

// FindAntigravityApp locates the Antigravity binary on Linux (including antigravity-app and antigravity-ide).
func FindAntigravityApp() string {
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		if info, err := os.Stat(env); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return env
		}
	}
	for _, name := range linuxAntigravityBinNames {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	home, _ := os.UserHomeDir()
	roots := append([]string(nil), linuxDefaultAppRoots...)
	if home != "" {
		roots = append(roots, filepath.Join(home, ".local", "bin"))
	}
	for _, root := range roots {
		for _, name := range linuxAntigravityBinNames {
			c := filepath.Join(root, name)
			if info, err := os.Stat(c); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				return c
			}
		}
	}
	return findAntigravityFromDesktopEntries(home)
}

// ListAntigravityPIDs returns PIDs of running Antigravity processes on Linux
// by inspecting /proc/<pid>/exe and /proc/<pid>/comm (never matching unrelated command lines).
func ListAntigravityPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	extraBase := ""
	if app := FindAntigravityApp(); app != "" {
		extraBase = filepath.Base(app)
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
		exeBase := filepath.Base(exePath)
		commBytes, _ := os.ReadFile(filepath.Join(procDir, "comm"))
		comm := strings.TrimSpace(string(commBytes))
		if matchesLinuxAntigravityProcess(exeBase, comm, extraBase) {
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
	return LaunchAntigravityWithArgs(appPath, nil, env, paths)
}

// LaunchAntigravityWithArgs starts Antigravity detached with optional launch arguments.
func LaunchAntigravityWithArgs(appPath string, args []string, env map[string]string, paths *config.Paths) error {
	cmd := exec.Command(appPath, FilterRelaunchArgs(args)...)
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
