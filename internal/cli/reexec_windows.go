//go:build windows

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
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
	var args []string
	if len(os.Args) > 1 {
		args = os.Args[1:]
	}

	readyFile := filepath.Join(os.TempDir(), fmt.Sprintf("agy-ready-%d-%d.flag", os.Getpid(), time.Now().UnixNano()))
	_ = os.Remove(readyFile)
	defer os.Remove(readyFile)

	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(),
		launcher.RestartParentPIDEnvKey+"="+strconv.Itoa(os.Getpid()),
		"AGY_RESTART_PARENT_WAITING=1",
		startupReadyEnvKey+"="+readyFile,
	)
	if restartToken != "" {
		cmd.Env = append(cmd.Env, "AGY_RESTART_TOKEN="+restartToken)
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	return monitorChildStartup(waitCh, cmd.Process.Kill, readyFile, exe, 15*time.Second)
}
