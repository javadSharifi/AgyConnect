//go:build !windows

package accounts

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// AcquireSwitchLock acquires an exclusive non-blocking OS file lock in accountsDir,
// retrying until ctx is canceled. The lock file is never deleted on unlock.
func AcquireSwitchLock(ctx context.Context, accountsDir string) (func(), error) {
	if err := config.EnsureDir(accountsDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(accountsDir, ".switch.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open switch lock %q: %w", lockPath, err)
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
			return nil, fmt.Errorf("acquire switch lock: %w", err)
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire switch lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("acquire switch lock: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}
