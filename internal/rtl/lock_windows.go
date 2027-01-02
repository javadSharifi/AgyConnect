//go:build windows

package rtl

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
	errorLockViolation      = syscall.Errno(33)
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

// acquirePatchLock acquires an exclusive cross-process OS file lock at paths.BaseDir/.rtl.lock.
// When paths is nil, it returns a no-op unlock (callers still hold the in-process patchMu).
func acquirePatchLock(ctx context.Context, paths *config.Paths) (func(), error) {
	if paths == nil {
		return func() {}, nil
	}
	if err := config.EnsureDir(paths.BaseDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(paths.BaseDir, ".rtl.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open rtl lock %q: %w", lockPath, err)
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
		if errno, ok := callErr.(syscall.Errno); ok && errno != errorLockViolation && errno != syscall.ERROR_IO_PENDING {
			_ = f.Close()
			return nil, fmt.Errorf("acquire rtl lock: %w", callErr)
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire rtl lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("acquire rtl lock: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}

// isDirLikelyWritable performs a non-mutating check for passive Inspect calls.
func isDirLikelyWritable(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	return info.Mode().Perm()&0o222 != 0
}
