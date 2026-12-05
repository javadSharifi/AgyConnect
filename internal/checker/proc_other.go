//go:build !windows

package checker

import "os/exec"

func hideConsoleWindow(_ *exec.Cmd) {}
