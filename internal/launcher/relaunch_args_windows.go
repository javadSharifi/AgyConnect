//go:build windows

package launcher

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll                         = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

const (
	processCommandLineInformation = 60
	statusInfoLengthMismatch      = 0xC0000004
	statusBufferTooSmall          = 0xC0000023
)

type winUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

func queryProcessCommandLine(handle windows.Handle) (string, bool) {
	buf := make([]byte, 4096)
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(handle),
		processCommandLineInformation,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	uStatus := uint32(status)
	if (uStatus == statusInfoLengthMismatch || uStatus == statusBufferTooSmall) && int(retLen) > len(buf) && retLen <= 128*1024 {
		buf = make([]byte, retLen)
		status, _, _ = procNtQueryInformationProcess.Call(
			uintptr(handle),
			processCommandLineInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		uStatus = uint32(status)
	}
	if uStatus != 0 || len(buf) < int(unsafe.Sizeof(winUnicodeString{})) {
		return "", false
	}
	us := *(*winUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Buffer == nil || us.Length == 0 || us.Length%2 != 0 {
		return "", false
	}
	baseAddr := uintptr(unsafe.Pointer(&buf[0]))
	ptrAddr := uintptr(unsafe.Pointer(us.Buffer))
	if ptrAddr < baseAddr {
		return "", false
	}
	diff := ptrAddr - baseAddr
	if diff > uintptr(len(buf)) || uintptr(us.Length) > uintptr(len(buf))-diff {
		return "", false
	}
	offset := int(diff)
	byteLen := int(us.Length)
	u16 := make([]uint16, byteLen/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(buf[offset+i*2 : offset+i*2+2])
	}
	return syscall.UTF16ToString(u16), true
}

func canonicalWinPathLower(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if abs, err := filepath.Abs(trimmed); err == nil && abs != "" {
		trimmed = abs
	}
	if resolved, err := filepath.EvalSymlinks(trimmed); err == nil && resolved != "" {
		trimmed = resolved
	}
	if u16, err := syscall.UTF16PtrFromString(trimmed); err == nil {
		var buf [1024]uint16
		if n, err := windows.GetLongPathName(u16, &buf[0], uint32(len(buf))); err == nil && n > 0 && n < uint32(len(buf)) {
			trimmed = syscall.UTF16ToString(buf[:n])
		}
	}
	return normalizeWinPathLower(trimmed)
}

func queryWindowsProcessInfo(pid uint32, includeArgs bool) (imagePath string, args []string, createdTicks uint64, ok bool) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", nil, 0, false
	}
	defer windows.CloseHandle(handle)

	var pathBuf [1024]uint16
	pathLen := uint32(len(pathBuf))
	if err := windows.QueryFullProcessImageName(handle, 0, &pathBuf[0], &pathLen); err != nil {
		return "", nil, 0, false
	}
	imagePath = syscall.UTF16ToString(pathBuf[:pathLen])

	if includeArgs {
		if cmdline, okCmd := queryProcessCommandLine(handle); okCmd {
			parsed := SplitWindowsArgs(cmdline)
			if len(parsed) > 1 {
				args = parsed[1:]
			}
		}
	}

	var created, exitT, kernelT, userT windows.Filetime
	if err := windows.GetProcessTimes(handle, &created, &exitT, &kernelT, &userT); err == nil {
		createdTicks = (uint64(created.HighDateTime) << 32) | uint64(created.LowDateTime)
	} else {
		createdTicks = math.MaxUint64
	}
	return imagePath, args, createdTicks, true
}

// CaptureLaunchArgs inspects the oldest running root process matching appPath and returns
// only safe, persistent user launch flags for relaunch.
func CaptureLaunchArgs(appPath string) []string {
	targetNorm := canonicalWinPathLower(appPath)
	targetName := strings.ToLower(filepath.Base(strings.TrimSpace(appPath)))
	if targetNorm != "" {
		if idx := strings.LastIndexByte(targetNorm, '\\'); idx >= 0 && idx+1 < len(targetNorm) {
			targetName = targetNorm[idx+1:]
		}
	}
	if targetName == "" || targetName == "." {
		return nil
	}
	ownPID := uint32(os.Getpid())
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil
	}

	snap, _, _ := procCreateToolhelpSnapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == ^uintptr(0) {
		return nil
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))
	if r1, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe))); r1 == 0 {
		return nil
	}

	type matchEntry struct {
		pid          uint32
		parentPID    uint32
		createdTicks uint64
		args         []string
	}
	var matching []matchEntry
	sameExePIDs := make(map[uint32]bool)
	for {
		pid := pe.ProcessID
		exe := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
		if pid != 0 && pid != ownPID && exe == targetName && windowsProcessOwnedBy(pid, user.User.Sid) {
			if img, args, ticks, ok := queryWindowsProcessInfo(pid, true); ok && canonicalWinPathLower(img) == targetNorm {
				sameExePIDs[pid] = true
				matching = append(matching, matchEntry{
					pid:          pid,
					parentPID:    pe.ParentProcessID,
					createdTicks: ticks,
					args:         args,
				})
			}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		if r2, _, _ := procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe))); r2 == 0 {
			break
		}
	}

	var (
		found     bool
		bestTicks uint64
		bestPID   uint32
		bestArgs  []string
	)
	for _, m := range matching {
		if sameExePIDs[m.parentPID] || IsChildProcessArgs(m.args) {
			continue
		}
		if !found || m.createdTicks < bestTicks || (m.createdTicks == bestTicks && m.pid < bestPID) {
			found = true
			bestTicks = m.createdTicks
			bestPID = m.pid
			bestArgs = FilterRelaunchArgs(m.args)
		}
	}
	return bestArgs
}
