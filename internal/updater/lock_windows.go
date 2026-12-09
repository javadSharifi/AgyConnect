//go:build windows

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
	"unsafe"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2
)

var (
	ErrUpdateInProgress = errors.New("another update is already in progress")
	inProcessUpdateMu   sync.Mutex
	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx      = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx    = kernel32DLL.NewProc("UnlockFileEx")
)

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
	linfo, lErr := os.Lstat(lockPath)
	if lErr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		inProcessUpdateMu.Unlock()
		return nil, fmt.Errorf("refusing symlinked update lock %q", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil && lErr == nil {
		if finfo, sErr := f.Stat(); sErr != nil || !os.SameFile(linfo, finfo) {
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, fmt.Errorf("update lock changed during open %q", lockPath)
		}
	}
	if err != nil {
		inProcessUpdateMu.Unlock()
		return nil, fmt.Errorf("open update lock %q: %w", lockPath, err)
	}

	for {
		var ov syscall.Overlapped
		r1, _, callErr := procLockFileEx.Call(
			f.Fd(),
			uintptr(lockfileExclusiveLock|lockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var uov syscall.Overlapped
				_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uov)))
				_ = f.Close()
				inProcessUpdateMu.Unlock()
			}, nil
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno != 33 && errno != syscall.ERROR_IO_PENDING {
			_ = f.Close()
			inProcessUpdateMu.Unlock()
			return nil, fmt.Errorf("acquire update lock: %w", callErr)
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
