//go:build linux

package launcher

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func linuxServicePaths() (isRoot bool, units []string) {
	if os.Geteuid() == 0 {
		return true, []string{"/etc/systemd/system/agyconnect.service"}
	}
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".config", "systemd", "user")
	return false, []string{
		filepath.Join(dir, "agy-proxy.service"),
		filepath.Join(dir, "agy-proxy-watch.service"),
	}
}

// ServiceStatus returns Linux systemd unit status.
func ServiceStatus(_ *config.Paths) ServiceInfo {
	isRoot, units := linuxServicePaths()
	kind := "systemd-user"
	if isRoot {
		kind = "systemd-system"
	}
	installed, enabled := false, true
	for _, u := range units {
		if _, err := os.Stat(u); err == nil {
			installed = true
		} else if _, err := os.Stat(u + ".disabled"); err == nil {
			installed = true
			enabled = false
		} else {
			enabled = false
		}
	}
	return ServiceInfo{Kind: kind, Installed: installed, Enabled: installed && enabled}
}

// EnableService writes and enables systemd units, degrading gracefully if systemctl is absent.
func EnableService(paths *config.Paths, exePath string) error {
	isRoot, units := linuxServicePaths()
	baseDir := ""
	if paths != nil {
		baseDir = paths.BaseDir
	}
	for i, u := range units {
		_ = os.Remove(u + ".disabled")
		subcmd := "proxy"
		if !isRoot && i == 1 {
			subcmd = "watch"
		}
		unitText := fmt.Sprintf("[Unit]\nDescription=AgyConnect (%s)\nAfter=network.target\n\n[Service]\nEnvironment=AGY_PROXY_DIR=%s\nExecStart=%s %s\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n",
			subcmd, baseDir, exePath, subcmd)
		if err := config.AtomicWriteFile(u, []byte(unitText), 0o644); err != nil {
			return err
		}
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		if isRoot {
			_ = exec.Command("systemctl", "daemon-reload").Run()
			_ = exec.Command("systemctl", "enable", "--now", "agyconnect.service").Run()
		} else {
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
			_ = exec.Command("systemctl", "--user", "enable", "--now", "agy-proxy.service", "agy-proxy-watch.service").Run()
		}
	}
	return nil
}

// DisableService stops/disables systemd units and renames them with .disabled markers.
func DisableService(_ *config.Paths) error {
	isRoot, units := linuxServicePaths()
	if _, err := exec.LookPath("systemctl"); err == nil {
		if isRoot {
			_ = exec.Command("systemctl", "disable", "--now", "agyconnect.service").Run()
		} else {
			_ = exec.Command("systemctl", "--user", "disable", "--now", "agy-proxy.service", "agy-proxy-watch.service").Run()
		}
	}
	for _, u := range units {
		if _, err := os.Stat(u); err == nil {
			if err := os.Rename(u, u+".disabled"); err != nil {
				return err
			}
		}
	}
	return nil
}
