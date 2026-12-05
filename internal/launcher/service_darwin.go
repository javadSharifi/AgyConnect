//go:build darwin

package launcher

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func darwinPlistPaths() (proxyPlist, watchPlist string) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "Library", "LaunchAgents")
	return filepath.Join(dir, "com.agy-proxy.plist"), filepath.Join(dir, "com.agy-proxy.watchdog.plist")
}

// ServiceStatus checks both macOS LaunchAgents.
func ServiceStatus(_ *config.Paths) ServiceInfo {
	p, w := darwinPlistPaths()
	_, pOK := os.Stat(p)
	_, wOK := os.Stat(w)
	_, pDis := os.Stat(p + ".disabled")
	_, wDis := os.Stat(w + ".disabled")
	installed := pOK == nil || wOK == nil || pDis == nil || wDis == nil
	enabled := pOK == nil && wOK == nil
	return ServiceInfo{Kind: "launchd", Installed: installed, Enabled: enabled}
}

// EnableService installs and loads both com.agy-proxy and com.agy-proxy.watchdog LaunchAgents.
func EnableService(paths *config.Paths, exePath string) error {
	p, w := darwinPlistPaths()
	_ = os.Remove(p + ".disabled")
	_ = os.Remove(w + ".disabled")

	proxyContent := renderPlist("com.agy-proxy", exePath, "proxy", paths)
	watchContent := renderPlist("com.agy-proxy.watchdog", exePath, "watch", paths)
	if err := config.AtomicWriteFile(p, []byte(proxyContent), 0o644); err != nil {
		return err
	}
	if err := config.AtomicWriteFile(w, []byte(watchContent), 0o644); err != nil {
		return err
	}
	_ = exec.Command("launchctl", "load", "-w", p).Run()
	_ = exec.Command("launchctl", "load", "-w", w).Run()
	return nil
}

// DisableService unloads and marks both LaunchAgents as .disabled.
func DisableService(_ *config.Paths) error {
	p, w := darwinPlistPaths()
	for _, plist := range []string{p, w} {
		if _, err := os.Stat(plist); err == nil {
			_ = exec.Command("launchctl", "unload", plist).Run()
			if err := os.Rename(plist, plist+".disabled"); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderPlist(label, exePath, subcmd string, paths *config.Paths) string {
	baseDir := ""
	if paths != nil {
		baseDir = paths.BaseDir
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>%s</string></array>
<key>EnvironmentVariables</key><dict><key>AGY_PROXY_DIR</key><string>%s</string></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
`, label, exePath, subcmd, baseDir)
}
