//go:build linux

package launcher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindAntigravityApp_LinuxSupportsAppAndDesktopEntry(t *testing.T) {
	tmp := t.TempDir()
	origRoots := linuxDefaultAppRoots
	linuxDefaultAppRoots = nil
	t.Cleanup(func() { linuxDefaultAppRoots = origRoots })
	t.Setenv("AGY_APP_PATH", "")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, ".local", "share"))
	t.Setenv("PATH", tmp)

	appBin := filepath.Join(tmp, "antigravity-app")
	if err := os.WriteFile(appBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := FindAntigravityApp(); got != appBin {
		t.Fatalf("FindAntigravityApp() = %q, want %q", got, appBin)
	}

	// Remove binary from PATH and verify .desktop Exec= fallback.
	if err := os.Remove(appBin); err != nil {
		t.Fatal(err)
	}
	customBin := filepath.Join(tmp, "custom", "antigravity-app")
	if err := os.MkdirAll(filepath.Dir(customBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	desktopPath := filepath.Join(tmp, ".local", "share", "applications", "antigravity-app.desktop")
	if err := os.MkdirAll(filepath.Dir(desktopPath), 0o755); err != nil {
		t.Fatal(err)
	}
	desktopContent := "[Desktop Entry]\nName=Antigravity\nExec=\"" + customBin + "\" %U\n"
	if err := os.WriteFile(desktopPath, []byte(desktopContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := FindAntigravityApp(); got != customBin {
		t.Fatalf("FindAntigravityApp() via .desktop = %q, want %q", got, customBin)
	}
}

func TestIsLinuxAntigravityProcess(t *testing.T) {
	for _, tc := range []struct {
		exeBase string
		comm    string
		extra   string
		want    bool
	}{
		{"antigravity", "antigravity", "", true},
		{"antigravity-app", "antigravity-app", "", true},
		{"antigravity-ide", "antigravity-ide", "", true},
		{"my-custom-agy", "other", "my-custom-agy", true},
		{"chrome", "chrome", "antigravity", false},
	} {
		if got := matchesLinuxAntigravityProcess(tc.exeBase, tc.comm, tc.extra); got != tc.want {
			t.Errorf("matchesLinuxAntigravityProcess(%q, %q, %q) = %v, want %v", tc.exeBase, tc.comm, tc.extra, got, tc.want)
		}
	}
}

func TestParseDesktopExecBinary(t *testing.T) {
	cases := []struct {
		content string
		want    string
	}{
		{"[Desktop Entry]\nExec=/opt/antigravity/antigravity-app %U\n", "/opt/antigravity/antigravity-app"},
		{"[Desktop Entry]\nExec=\"/opt/My App/antigravity-app\" --flag %f\n", "/opt/My App/antigravity-app"},
		{"[Desktop Entry]\nExec=env FOO=1 /opt/antigravity/antigravity-app %U\n", "/opt/antigravity/antigravity-app"},
		{"[Desktop Entry]\nExec=/usr/bin/env FOO=1 /opt/antigravity/antigravity-app %U\n", "/opt/antigravity/antigravity-app"},
		{"[Desktop Entry]\n# Exec=/bad/comment\nExec=relative-bin\n", ""},
		{"[Desktop Action New]\nExec=/opt/wrong\n", ""},
	}
	for _, tc := range cases {
		if got := parseDesktopExecBinary(tc.content); got != tc.want {
			t.Errorf("parseDesktopExecBinary(%q) = %q, want %q", tc.content, got, tc.want)
		}
	}
}

func TestIsValidLinuxAntigravityDesktopBinary(t *testing.T) {
	for _, tc := range []struct {
		bin  string
		want bool
	}{
		{"/opt/antigravity/antigravity", true},
		{"/opt/antigravity/antigravity-app", true},
		{"/opt/antigravity/antigravity-ide", true},
		{"/opt/custom/my-antigravity-bin", true},
		{"/bin/sh", false},
		{"/usr/bin/bash", false},
		{"/usr/bin/flatpak", false},
		{"/usr/bin/snap", false},
		{"/usr/bin/python3", false},
		{"/usr/bin/xdg-open", false},
		{"/opt/other/app", false},
	} {
		if got := isValidLinuxAntigravityDesktopBinary(tc.bin); got != tc.want {
			t.Errorf("isValidLinuxAntigravityDesktopBinary(%q) = %v, want %v", tc.bin, got, tc.want)
		}
	}
}
