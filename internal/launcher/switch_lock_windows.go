//go:build windows

package launcher

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	switchLockK32          = syscall.NewLazyDLL("kernel32.dll")
	procSwitchLockFileEx   = switchLockK32.NewProc("LockFileEx")
	procSwitchUnlockFileEx = switchLockK32.NewProc("UnlockFileEx")
)

func isSwitchLockHeld(accountsDir string) bool {
	lockPath := filepath.Join(accountsDir, ".switch.lock")
	if _, err := os.Stat(lockPath); err != nil {
		return false
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	const (
		lockfileFailImmediately = 0x1
		lockfileExclusiveLock   = 0x2
	)
	var ov syscall.Overlapped
	r1, _, _ := procSwitchLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 == 0 {
		return true
	}
	var uov syscall.Overlapped
	_, _, _ = procSwitchUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uov)))
	return false
}
