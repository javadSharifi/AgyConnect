package launcher

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
)

// ManagedChildEnvKey marks child processes spawned by an already-verified primary instance
// so they do not terminate their parent during startup.
const ManagedChildEnvKey = "AGY_MANAGED_CHILD"

// IsManagedChild reports whether the current process was spawned as a managed child daemon.
func IsManagedChild() bool {
	return strings.TrimSpace(os.Getenv(ManagedChildEnvKey)) == "1"
}

func globalInstancePIDPath() string {
	return filepath.Join(os.TempDir(), "agyconnect.instance.pid")
}

func globalTakeoverLockPath() string {
	return filepath.Join(os.TempDir(), "agyconnect.takeover.lock")
}

// AcquireSingleInstance enforces a system-wide single running instance of AgyConnect.
// Any previously running instances (main UI, web, proxy, watch, xray) are terminated and
// their runtime state is cleaned up before the current process registers itself.
func AcquireSingleInstance(ctx context.Context, paths *config.Paths, preferredPort int) error {
	return acquireSingleInstanceWith(ctx, paths, preferredPort, globalInstancePIDPath(), globalTakeoverLockPath(), ListSelfBinaryPIDs)
}

func acquireSingleInstanceWith(
	ctx context.Context,
	paths *config.Paths,
	preferredPort int,
	pidFilePath string,
	lockFilePath string,
	listSelfPIDs func() []int,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	unlock, err := acquireGlobalTakeoverLock(lockCtx, lockFilePath)
	if err != nil {
		return err
	}
	defer unlock()

	if paths != nil {
		_ = sysproxy.DisableIfActive(paths)
		_ = StopProxyDaemon(paths, preferredPort)
	}

	selfPID := os.Getpid()
	seen := make(map[int]bool)
	var targets []int
	addTarget := func(pid int) {
		if pid <= 0 || pid == selfPID || seen[pid] {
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

	if paths != nil {
		_ = StopProxyDaemon(paths, preferredPort)
	}

	return config.AtomicWriteFile(pidFilePath, []byte(strconv.Itoa(selfPID)), 0o644)
}

// ReleaseSingleInstance removes the global instance PID file if it still belongs to this process.
func ReleaseSingleInstance() {
	releaseSingleInstanceWith(globalInstancePIDPath())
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
