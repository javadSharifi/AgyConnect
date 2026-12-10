//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
)

func reexecSelf(exe, restartToken string) error {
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
	args := os.Args
	if len(args) == 0 {
		args = []string{exe}
	} else {
		args = append([]string{exe}, args[1:]...)
	}
	env := os.Environ()
	if restartToken != "" {
		env = append(env, "AGY_RESTART_TOKEN="+restartToken)
	}
	return syscall.Exec(exe, args, env)
}
