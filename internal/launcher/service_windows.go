//go:build windows

package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func startupVBSPath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return ""
	}
	return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "AgyConnect Auto-Attach.vbs")
}

func legacyStartupCmdPath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return ""
	}
	return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "AgyConnect Auto-Attach.cmd")
}

// ServiceStatus returns Windows Startup script status.
func ServiceStatus(_ *config.Paths) ServiceInfo {
	p := startupVBSPath()
	if p == "" {
		return ServiceInfo{Kind: "windows-startup"}
	}
	if _, err := os.Stat(p); err == nil {
		return ServiceInfo{Kind: "windows-startup", Installed: true, Enabled: true}
	}
	if _, err := os.Stat(p + ".disabled"); err == nil {
		return ServiceInfo{Kind: "windows-startup", Installed: true, Enabled: false}
	}
	if legacy := legacyStartupCmdPath(); legacy != "" {
		if _, err := os.Stat(legacy); err == nil {
			return ServiceInfo{Kind: "windows-startup", Installed: true, Enabled: true}
		}
	}
	return ServiceInfo{Kind: "windows-startup"}
}

// EnableService installs/enables a hidden Windows Startup VBScript launcher (no console flash).
func EnableService(paths *config.Paths, exePath string) error {
	p := startupVBSPath()
	if p == "" {
		return fmt.Errorf("APPDATA not set")
	}
	_ = os.Remove(p + ".disabled")
	if legacy := legacyStartupCmdPath(); legacy != "" {
		_ = os.Remove(legacy)
		_ = os.Remove(legacy + ".disabled")
	}

	escExe := strings.ReplaceAll(exePath, `"`, `""`)
	baseDir := ""
	if paths != nil {
		baseDir = strings.ReplaceAll(paths.BaseDir, `"`, `""`)
	}
	content := fmt.Sprintf("Set WshShell = CreateObject(\"WScript.Shell\")\r\nWshShell.Run \"\"\"%s\"\" watch --dir \"\"%s\"\"\", 0, False\r\n", escExe, baseDir)
	return config.AtomicWriteFile(p, []byte(content), 0o644)
}

// DisableService disables the Windows Startup script via .disabled marker.
func DisableService(_ *config.Paths) error {
	if legacy := legacyStartupCmdPath(); legacy != "" {
		_ = os.Remove(legacy)
	}
	p := startupVBSPath()
	if p == "" {
		return nil
	}
	if _, err := os.Stat(p); err == nil {
		return os.Rename(p, p+".disabled")
	}
	return nil
}
