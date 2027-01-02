//go:build !windows

package rtl

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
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
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			_ = f.Close()
			return nil, fmt.Errorf("acquire rtl lock: %w", err)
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

// isDirLikelyWritable performs a non-mutating permission check for passive Inspect calls.
func isDirLikelyWritable(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info.Mode().Perm()&0o222 != 0
	}
	euid := os.Geteuid()
	if euid == 0 {
		return true
	}
	perm := info.Mode().Perm()
	if int(st.Uid) == euid {
		return perm&0o200 != 0
	}
	if perm&0o020 != 0 {
		if int(st.Gid) == os.Getegid() {
			return true
		}
		if groups, err := os.Getgroups(); err == nil {
			for _, g := range groups {
				if g == int(st.Gid) {
					return true
				}
			}
		}
	}
	return perm&0o002 != 0
}
