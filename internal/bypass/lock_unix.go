//go:build !windows

package bypass

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func acquireBypassLock(ctx context.Context, geoDir string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := config.EnsureDir(geoDir, 0o755); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(geoDir, ".bypass.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open bypass lock %q: %w", lockPath, err)
	}

	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			_ = f.Close()
			return nil, fmt.Errorf("acquire bypass lock: %w", err)
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire bypass lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("acquire bypass lock: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func hideConsoleWindow(_ *exec.Cmd) {}
