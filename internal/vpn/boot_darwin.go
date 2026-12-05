//go:build darwin

package vpn

import (
	"os/exec"
	"strconv"
	"strings"
)

// GetBootEpoch returns the OS boot time as a Unix timestamp in seconds on macOS.
func GetBootEpoch() (int64, bool) {
	out, err := exec.Command("sysctl", "-n", "kern.boottime").Output()
	if err != nil {
		return 0, false
	}
	s := string(out)
	idx := strings.Index(s, "sec =")
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimSpace(s[idx+len("sec ="):])
	if comma := strings.IndexByte(rest, ','); comma >= 0 {
		rest = rest[:comma]
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	if err != nil || sec <= 0 {
		return 0, false
	}
	return sec, true
}
