//go:build !windows

package vpn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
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
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = f.Close()
			return nil, fmt.Errorf("acquire vpn state lock: %w", err)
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
