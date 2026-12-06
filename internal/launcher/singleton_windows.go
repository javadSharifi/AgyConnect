//go:build windows

package launcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	winLockfileFailImmediately = 0x1
	winLockfileExclusiveLock   = 0x2
)

var (
	procWinLockFileEx   = k32.NewProc("LockFileEx")
	procWinUnlockFileEx = k32.NewProc("UnlockFileEx")
)

func acquireGlobalTakeoverLock(ctx context.Context, lockPath string) (func(), error) {
	if err := config.EnsureDir(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open takeover lock %q: %w", lockPath, err)
	}

	for {
		var ov syscall.Overlapped
		r1, _, _ := procWinLockFileEx.Call(
			f.Fd(),
			uintptr(winLockfileExclusiveLock|winLockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var uov syscall.Overlapped
				_, _, _ = procWinUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uov)))
				_ = f.Close()
			}, nil
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire takeover lock: %w", ctx.Err())
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("acquire takeover lock: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func stopPIDs(_ context.Context, pids []int) {
	for _, pid := range pids {
		if PIDAlive(pid) {
			_ = StopProcessTree(pid)
		}
	}
}

// ListSelfBinaryPIDs returns PIDs of all other running AgyConnect processes on Windows.
func ListSelfBinaryPIDs() []int {
	snap, _, _ := procCreateToolhelpSnapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == ^uintptr(0) {
		return nil
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))
	r1, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	if r1 == 0 {
		return nil
	}

	self := os.Getpid()
	_, exeBase := selfExecutableNames()
	exeBaseLower := strings.ToLower(exeBase)
	var pids []int
	for {
		pid := int(pe.ProcessID)
		if pid > 0 && pid != self {
			name := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
			if name == "agyconnect.exe" || (exeBaseLower != "" && name == exeBaseLower) {
				pids = append(pids, pid)
			}
		}
		r2, _, _ := procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
		if r2 == 0 {
			break
		}
	}
	return pids
}
