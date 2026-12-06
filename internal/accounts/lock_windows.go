//go:build windows

package accounts

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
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
			}, nil
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno != 33 && errno != syscall.ERROR_IO_PENDING {
			_ = f.Close()
			return nil, fmt.Errorf("acquire switch lock: %w", callErr)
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
