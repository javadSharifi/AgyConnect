//go:build windows

package bypass

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	bypassLockFailImmediately = 0x1
	bypassLockExclusive       = 0x2
)

var (
	bypassKernel32     = syscall.NewLazyDLL("kernel32.dll")
	bypassLockFileEx   = bypassKernel32.NewProc("LockFileEx")
	bypassUnlockFileEx = bypassKernel32.NewProc("UnlockFileEx")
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
		var ov syscall.Overlapped
		r1, _, callErr := bypassLockFileEx.Call(
			f.Fd(),
			uintptr(bypassLockExclusive|bypassLockFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var uov syscall.Overlapped
				_, _, _ = bypassUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uov)))
				_ = f.Close()
			}, nil
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno != 33 && errno != syscall.ERROR_IO_PENDING {
			_ = f.Close()
			return nil, fmt.Errorf("acquire bypass lock: %w", callErr)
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

func hideConsoleWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}
