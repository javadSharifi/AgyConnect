//go:build windows

package vpn

import (
	"syscall"
	"time"
)

var (
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	procGetTickCount64 = kernel32.NewProc("GetTickCount64")
)

// GetBootEpoch returns the approximate OS boot time as a Unix timestamp in seconds.
func GetBootEpoch() (int64, bool) {
	ms, _, _ := procGetTickCount64.Call()
	if ms == 0 {
		return 0, false
	}
	uptimeSec := int64(ms / 1000)
	return time.Now().Unix() - uptimeSec, true
}
