//go:build darwin

package launcher

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ListSelfBinaryPIDs returns PIDs of all other running AgyConnect processes on macOS.
func ListSelfBinaryPIDs() []int {
	out, err := exec.Command("ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil
	}
	self := os.Getpid()
	exeReal, exeBase := selfExecutableNames()
	var pids []int
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		comm := strings.TrimSpace(strings.Join(fields[1:], " "))
		base := filepath.Base(comm)
		if base == "agyconnect" ||
			(exeReal != "" && comm == exeReal) ||
			(exeBase != "" && base == exeBase) {
			pids = append(pids, pid)
		}
	}
	return pids
}
