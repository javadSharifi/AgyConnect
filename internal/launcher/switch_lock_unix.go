//go:build !windows

package launcher

import (
	"os"
	"path/filepath"
	"syscall"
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

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err == syscall.EWOULDBLOCK || err == syscall.EAGAIN
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}
