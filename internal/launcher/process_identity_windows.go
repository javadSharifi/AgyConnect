package launcher

import (
	"bytes"
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func windowsProcessOwnedBy(pid uint32, sid *windows.SID) bool {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)

	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()

	owner, err := token.GetTokenUser()
	return err == nil && sid.Equals(owner.User.Sid)
}

// ownsProxyListener reads the kernel's IPv4 listener table with owner PIDs.
func ownsProxyListener(pid, port int) bool {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	const rowBytes = 24        // MIB_TCPROW_OWNER_PID has six DWORD fields.
	var size uint32
	result, _, _ := getExtendedTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDListener, 0)
	if result != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
		return false
	}

	for range 3 {
		if size < 4 {
			return false
		}
		table := make([]byte, size)
		result, _, _ = getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDListener, 0)
		if result == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if result != 0 {
			return false
		}
		count := int(binary.LittleEndian.Uint32(table[:4]))
		for i, rows := 0, table[4:]; i < count && len(rows) >= rowBytes; i, rows = i+1, rows[rowBytes:] {
			if bytes.Equal(rows[4:8], []byte{127, 0, 0, 1}) &&
				int(binary.BigEndian.Uint16(rows[8:10])) == port &&
				int(binary.LittleEndian.Uint32(rows[20:24])) == pid {
				return true
			}
		}
		return false
	}
	return false
}
