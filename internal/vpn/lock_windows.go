//go:build windows

package vpn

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
	vpnLockFailImmediately = 0x1
	vpnLockExclusive       = 0x2
)

var (
	vpnKernel32     = syscall.NewLazyDLL("kernel32.dll")
	vpnLockFileEx   = vpnKernel32.NewProc("LockFileEx")
	vpnUnlockFileEx = vpnKernel32.NewProc("UnlockFileEx")
)

func acquireVPNStateLock(ctx context.Context, paths *config.Paths) (func(), error) {
	if paths == nil || paths.BaseDir == "" {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lockPath := filepath.Join(paths.BaseDir, "vpn.state.lock")
	if err := config.EnsureDir(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open vpn state lock: %w", err)
	}

	for {
		var ov syscall.Overlapped
		r1, _, callErr := vpnLockFileEx.Call(
			f.Fd(),
			uintptr(vpnLockExclusive|vpnLockFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var uov syscall.Overlapped
				_, _, _ = vpnUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uov)))
				_ = f.Close()
			}, nil
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno != 33 {
			_ = f.Close()
			return nil, fmt.Errorf("acquire vpn state lock: %w", callErr)
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire vpn state lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("acquire vpn state lock: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}
