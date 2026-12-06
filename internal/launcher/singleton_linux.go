//go:build linux

package launcher

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ListSelfBinaryPIDs returns PIDs of all other running AgyConnect processes on Linux.
func ListSelfBinaryPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	self := os.Getpid()
	exeReal, exeBase := selfExecutableNames()
	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		procExe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		procExe = strings.TrimSuffix(procExe, " (deleted)")
		procExeBase := filepath.Base(procExe)

		commBytes, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		comm := strings.TrimSpace(string(commBytes))

		if procExeBase == "agyconnect" ||
			comm == "agyconnect" ||
			(exeReal != "" && procExe == exeReal) ||
			(exeBase != "" && (procExeBase == exeBase || comm == exeBase)) {
			pids = append(pids, pid)
		}
	}
	return pids
}
