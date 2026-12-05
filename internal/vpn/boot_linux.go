//go:build linux

package vpn

import (
	"os"
	"strconv"
	"strings"
)

// GetBootEpoch returns the OS boot time as a Unix timestamp in seconds on Linux.
func GetBootEpoch() (int64, bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				sec, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil && sec > 0 {
					return sec, true
				}
			}
		}
	}
	return 0, false
}
