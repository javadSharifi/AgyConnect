//go:build !windows

package launcher

import (
	"os/exec"
	"syscall"
)

func configureDetachedDaemon(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func stopStartingDaemon(cmd *exec.Cmd) error {
	// Setsid makes the proxy PID the process group ID. Its VPN children inherit that group.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
