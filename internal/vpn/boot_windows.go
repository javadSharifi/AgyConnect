//go:build windows

package vpn

import (
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetTickCount64 = kernel32.NewProc("GetTickCount64")
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyEx = advapi32.NewProc("RegCreateKeyExW")
)

const regOptionVolatile = 0x00000001

// GetBootEpoch returns a stable OS boot-session timestamp on Windows using a volatile
// registry key (cleared automatically by Windows on reboot, immune to Sleep/Hibernate/NTP drift),
// falling back to GetTickCount64 if registry access fails.
func GetBootEpoch() (int64, bool) {
	if epoch, ok := getOrInitVolatileBootEpoch(); ok {
		return epoch, true
	}
	r1, r2, _ := procGetTickCount64.Call()
	var ms uint64
	if runtime.GOARCH == "386" {
		ms = uint64(uint32(r1)) | (uint64(uint32(r2)) << 32)
	} else {
		ms = uint64(r1)
	}
	if ms == 0 {
		return 0, false
	}
	uptimeSec := int64(ms / 1000)
	return time.Now().Unix() - uptimeSec, true
}

func getOrInitVolatileBootEpoch() (int64, bool) {
	subKey, err := syscall.UTF16PtrFromString(`Software\AgyConnect\BootSession`)
	if err != nil {
		return 0, false
	}
	var hKey windows.Handle
	var disp uint32
	r1, _, _ := procRegCreateKeyEx.Call(
		uintptr(registry.CURRENT_USER),
		uintptr(unsafe.Pointer(subKey)),
		0,
		0,
		regOptionVolatile,
		uintptr(registry.QUERY_VALUE|registry.SET_VALUE),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r1 != 0 {
		return 0, false
	}
	k := registry.Key(hKey)
	defer k.Close()

	if val, _, err := k.GetStringValue("BootEpoch"); err == nil {
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil && parsed > 0 {
			return parsed, true
		}
	}
	now := time.Now().Unix()
	_ = k.SetStringValue("BootEpoch", strconv.FormatInt(now, 10))
	return now, true
}
