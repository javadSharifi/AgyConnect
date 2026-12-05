//go:build !windows

package vpn

import "os/exec"

func hideConsoleWindow(_ *exec.Cmd) {}
