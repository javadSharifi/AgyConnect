//go:build windows

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
)

func reexecSelf(exe string) error {
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return err
		}
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	var args []string
	if len(os.Args) > 1 {
		args = os.Args[1:]
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(),
		launcher.RestartParentPIDEnvKey+"="+strconv.Itoa(os.Getpid()),
		"AGY_RESTART_PARENT_WAITING=1",
	)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Wait()
}
