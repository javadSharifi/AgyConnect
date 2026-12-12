//go:build windows

package launcher

import (
	"os/exec"
	"syscall"
)

func configureDetachedDaemon(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x00000008 | 0x00000200, // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
		HideWindow:    true,
	}
}

func stopStartingDaemon(cmd *exec.Cmd) error {
	if err := StopProcessTree(cmd.Process.Pid); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
