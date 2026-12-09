//go:build !windows

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

var ErrUpdateInProgress = errors.New("another update is already in progress")

var inProcessUpdateMu sync.Mutex

// AcquireUpdateLock acquires both an in-process mutex and an exclusive OS file lock
// at <baseDir>/.update.lock. If nonBlocking is true, returns ErrUpdateInProgress immediately
// when another process or goroutine holds the lock.
func AcquireUpdateLock(ctx context.Context, baseDir string, nonBlocking bool) (func(), error) {
	if nonBlocking {
		if !inProcessUpdateMu.TryLock() {
			return nil, ErrUpdateInProgress
		}
	} else {
		inProcessUpdateMu.Lock()
	}

	if baseDir == "" {
		return func() { inProcessUpdateMu.Unlock() }, nil
	}
	if err := config.EnsureDir(baseDir, 0o700); err != nil {
		inProcessUpdateMu.Unlock()
		return nil, err
	}
	lockPath := filepath.Join(baseDir, ".update.lock")
	if info, lErr := os.Lstat(lockPath); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
		inProcessUpdateMu.Unlock()
		return nil, fmt.Errorf("refusing symlinked update lock %q", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		inProcessUpdateMu.Unlock()
		return nil, fmt.Errorf("open update lock %q: %w", lockPath, err)
	}

	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
				inProcessUpdateMu.Unlock()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, fmt.Errorf("acquire update lock: %w", err)
		}
		if nonBlocking {
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, ErrUpdateInProgress
		}
		if ctx.Err() != nil {
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, fmt.Errorf("acquire update lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, fmt.Errorf("acquire update lock: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}
