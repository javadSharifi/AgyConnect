package launcher

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
)

// ManagedChildEnvKey marks child processes spawned by an already-verified primary instance
// so they do not terminate their parent during startup.
const ManagedChildEnvKey = "AGY_MANAGED_CHILD"

// RestartParentPIDEnvKey carries the exiting parent PID across a Windows self-restart
// so the child waits for the parent to exit instead of running StopProcessTree on its own tree.
const RestartParentPIDEnvKey = "AGY_RESTART_PARENT_PID"

// IsManagedChild reports whether the current process was spawned as a managed child daemon.
func IsManagedChild() bool {
	return strings.TrimSpace(os.Getenv(ManagedChildEnvKey)) == "1"
}

var (
	instanceMu          sync.Mutex
	activeInstancePID   string
)

func instancePIDPath(paths *config.Paths) string {
	if paths != nil && paths.BaseDir != "" {
		_ = config.EnsureDir(paths.BaseDir, 0o700)
		return filepath.Join(paths.BaseDir, "instance.pid")
	}
	return filepath.Join(os.TempDir(), "agyconnect.instance.pid")
}

func takeoverLockPath(paths *config.Paths) string {
	if paths != nil && paths.BaseDir != "" {
		_ = config.EnsureDir(paths.BaseDir, 0o700)
		return filepath.Join(paths.BaseDir, "takeover.lock")
	}
	return filepath.Join(os.TempDir(), "agyconnect.takeover.lock")
}

// AcquireSingleInstance enforces a single running primary instance of AgyConnect per BaseDir.
// Any previously running primary instances are terminated and their runtime state is cleaned up
// before the current process registers itself.
// When the OS auto-start service is enabled or a healthy proxy daemon is already running (e.g. via `up`),
// the background watcher, proxy daemon, and active VPN tunnel are preserved.
func AcquireSingleInstance(ctx context.Context, paths *config.Paths, preferredPort int) error {
	preserveService := paths != nil && (ServiceStatus(paths).Enabled || FindHealthyPort(preferredPort, paths, false) > 0)
	pidPath := instancePIDPath(paths)
	lockPath := takeoverLockPath(paths)
	// Only target the registered instance.pid (and managed daemons when not preserved),
	// never unrelated short-lived CLI commands such as `agyconnect exec`.
	if err := acquireSingleInstanceWith(ctx, paths, preferredPort, pidPath, lockPath, nil, preserveService); err != nil {
		return err
	}
	instanceMu.Lock()
	activeInstancePID = pidPath
	instanceMu.Unlock()
	return nil
}

func acquireSingleInstanceWith(
	ctx context.Context,
	paths *config.Paths,
	preferredPort int,
	pidFilePath string,
	lockFilePath string,
	listSelfPIDs func() []int,
	preserveService bool,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	restartParentPID := 0
	if raw := strings.TrimSpace(os.Getenv(RestartParentPIDEnvKey)); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 && p != os.Getpid() {
			restartParentPID = p
		}
		_ = os.Unsetenv(RestartParentPIDEnvKey)
	}
	parentWaiting := strings.TrimSpace(os.Getenv("AGY_RESTART_PARENT_WAITING")) == "1"
	_ = os.Unsetenv("AGY_RESTART_PARENT_WAITING")
	if restartParentPID > 0 && !parentWaiting {
		waitCtx, cancelWait := context.WithTimeout(ctx, 2*time.Second)
		for PIDAlive(restartParentPID) && waitCtx.Err() == nil {
			time.Sleep(25 * time.Millisecond)
		}
		cancelWait()
	}

	lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	unlock, err := acquireGlobalTakeoverLock(lockCtx, lockFilePath)
	if err != nil {
		return err
	}
	defer unlock()

	if paths != nil && !preserveService {
		_ = sysproxy.DisableIfActive(paths)
		_ = StopProxyDaemon(paths, preferredPort)
	}

	protectedPIDs := make(map[int]bool)
	if restartParentPID > 0 {
		protectedPIDs[restartParentPID] = true
	}
	if paths != nil && preserveService {
		for _, p := range []string{
			filepath.Join(paths.BaseDir, "watch.pid"),
			paths.PIDFile(),
		} {
			if pid := ReadPIDFile(p); pid > 0 {
				protectedPIDs[pid] = true
			}
		}
	}

	selfPID := os.Getpid()
	seen := make(map[int]bool)
	var targets []int
	addTarget := func(pid int) {
		if pid <= 0 || pid == selfPID || seen[pid] || protectedPIDs[pid] {
			return
		}
		seen[pid] = true
		targets = append(targets, pid)
	}

	if prevPID := ReadPIDFile(pidFilePath); prevPID > 0 {
		addTarget(prevPID)
	}
	if listSelfPIDs != nil {
		for _, pid := range listSelfPIDs() {
			addTarget(pid)
		}
	}

	if len(targets) > 0 {
		stopPIDs(ctx, targets)
	}

	if paths != nil && !preserveService {
		_ = StopProxyDaemon(paths, preferredPort)
	}

	return config.AtomicWriteFile(pidFilePath, []byte(strconv.Itoa(selfPID)), 0o644)
}

// ReleaseSingleInstance removes the instance PID file if it still belongs to this process.
func ReleaseSingleInstance() {
	instanceMu.Lock()
	p := activeInstancePID
	instanceMu.Unlock()
	if p == "" {
		p = instancePIDPath(nil)
	}
	releaseSingleInstanceWith(p)
}

func releaseSingleInstanceWith(pidFilePath string) {
	if ReadPIDFile(pidFilePath) == os.Getpid() {
		_ = os.Remove(pidFilePath)
	}
}

func selfExecutableNames() (exeReal, exeBase string) {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "", ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exeReal = resolved
	} else {
		exeReal = exe
	}
	base := filepath.Base(exeReal)
	// Never match Go test binaries as generic agyconnect instances.
	if strings.HasSuffix(strings.ToLower(base), ".test") || strings.HasSuffix(strings.ToLower(base), ".test.exe") {
		return "", ""
	}
	return exeReal, base
}
