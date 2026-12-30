package launcher

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestFindRealAgyCLISkipsShimAndSelf(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGY_CLI_REAL_PATH", "")

	paths, err := config.ResolvePaths(filepath.Join(home, ".config", "agy-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.EnsureDir(paths.ShimsDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	name := "agy"
	if runtime.GOOS == "windows" {
		name = "agy.exe"
	}

	// Put a shim in ShimsDir and a real binary in a separate bin dir.
	if err := os.WriteFile(filepath.Join(paths.ShimsDir(), name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, name)
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\necho real\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", paths.ShimsDir()+string(os.PathListSeparator)+realDir)
	got := FindRealAgyCLI(paths)
	if got != realBin {
		t.Fatalf("FindRealAgyCLI() = %q, want %q", got, realBin)
	}
}

func TestInstallAndUninstallAgyShimUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX rc file test")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGY_PROXY_DIR", "")
	t.Setenv("AGY_SKIP_SHIM_AUTOINSTALL", "")

	// Seed an existing .zshrc with ~/.local/bin already in PATH, plus fish config.
	zshrc := filepath.Join(home, ".zshrc")
	if err := os.WriteFile(zshrc, []byte("export PATH=\"$HOME/.local/bin:$PATH\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fishDir := filepath.Join(home, ".config", "fish")
	if err := os.MkdirAll(fishDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fishCfg := filepath.Join(fishDir, "config.fish")
	if err := os.WriteFile(fishCfg, []byte("set -g fish_greeting\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeExe := filepath.Join(home, "agyconnect")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	paths, err := config.ResolvePaths("")
	if err != nil {
		t.Fatal(err)
	}

	st, err := InstallAgyShim(paths, fakeExe)
	if err != nil {
		t.Fatalf("InstallAgyShim: %v", err)
	}
	if !st.Installed || st.Disabled {
		t.Fatalf("unexpected shim status after install: %+v", st)
	}

	target, err := os.Readlink(paths.ShimPath())
	if err != nil {
		t.Fatalf("expected symlink at %s: %v", paths.ShimPath(), err)
	}
	resolvedExe, _ := filepath.EvalSymlinks(fakeExe)
	if target != resolvedExe && target != fakeExe {
		t.Fatalf("symlink target = %q, want %q", target, resolvedExe)
	}

	zshBytes, err := os.ReadFile(zshrc)
	if err != nil {
		t.Fatal(err)
	}
	zshText := string(zshBytes)
	localIdx := strings.Index(zshText, ".local/bin")
	shimIdx := strings.Index(zshText, shimMarkerStart)
	if shimIdx < 0 || shimIdx < localIdx {
		t.Fatalf("expected shim block after .local/bin in .zshrc, got:\n%s", zshText)
	}

	fishBytes, err := os.ReadFile(fishCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fishBytes), "fish_add_path -p") {
		t.Fatalf("expected fish_add_path in config.fish, got:\n%s", string(fishBytes))
	}

	// Idempotent second install should report no RC file rewrites.
	st2, err := InstallAgyShim(paths, fakeExe)
	if err != nil {
		t.Fatalf("second InstallAgyShim: %v", err)
	}
	if len(st2.RCFiles) != 0 {
		t.Fatalf("expected idempotent second install with 0 RC updates, got %v", st2.RCFiles)
	}

	if err := UninstallAgyShim(paths); err != nil {
		t.Fatalf("UninstallAgyShim: %v", err)
	}
	if _, err := os.Stat(paths.ShimPath()); !os.IsNotExist(err) {
		t.Fatalf("expected shim binary removed, stat err=%v", err)
	}
	if !IsShimDisabled(paths) {
		t.Fatal("expected .shim_disabled marker after uninstall")
	}

	zshAfter, _ := os.ReadFile(zshrc)
	if strings.Contains(string(zshAfter), shimMarkerStart) || !strings.Contains(string(zshAfter), ".local/bin") {
		t.Fatalf("unexpected .zshrc after uninstall:\n%s", string(zshAfter))
	}

	// EnsureAgyShimAuto must respect .shim_disabled.
	EnsureAgyShimAuto(paths, fakeExe)
	if _, err := os.Stat(paths.ShimPath()); !os.IsNotExist(err) {
		t.Fatal("EnsureAgyShimAuto recreated shim despite .shim_disabled")
	}
}

func TestInstallAgyShimPreservesSymlinkAndPermUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/mode test")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGY_PROXY_DIR", "")
	t.Setenv("AGY_SKIP_SHIM_AUTOINSTALL", "")

	targetRC := filepath.Join(home, "dotfiles", "zshrc")
	if err := os.MkdirAll(filepath.Dir(targetRC), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetRC, []byte("export FOO=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	zshrc := filepath.Join(home, ".zshrc")
	if err := os.Symlink(targetRC, zshrc); err != nil {
		t.Fatal(err)
	}

	fakeExe := filepath.Join(home, "agyconnect")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths, err := config.ResolvePaths("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAgyShim(paths, fakeExe); err != nil {
		t.Fatalf("InstallAgyShim: %v", err)
	}

	if fi, err := os.Lstat(zshrc); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected .zshrc to remain a symlink, err=%v mode=%v", err, fi.Mode())
	}
	if fi, err := os.Stat(targetRC); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected target rc mode 0600 preserved, err=%v mode=%o", err, fi.Mode().Perm())
	}
	body, err := os.ReadFile(targetRC)
	if err != nil || !strings.Contains(string(body), shimMarkerStart) {
		t.Fatalf("expected shim block written to symlink target, err=%v body=%q", err, string(body))
	}
}

func TestFindRealAgyCLISkipsIDEGeminiBin(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGY_CLI_REAL_PATH", "")

	paths, err := config.ResolvePaths(filepath.Join(home, ".config", "agy-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	name := "agy"
	if runtime.GOOS == "windows" {
		name = "agy.exe"
	}

	ideGeminiBinDir := filepath.Join(home, ".gemini", "bin")
	if err := os.MkdirAll(ideGeminiBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ideGeminiBinDir, name), []byte("#!/bin/sh\necho ide\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	realDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, name)
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\necho cli\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Even when ~/.gemini/bin precedes the real CLI dir in PATH, it must be skipped.
	t.Setenv("PATH", ideGeminiBinDir+string(os.PathListSeparator)+realDir)
	if got := FindRealAgyCLI(paths); got != realBin {
		t.Fatalf("FindRealAgyCLI() = %q, want %q (must skip ~/.gemini/bin)", got, realBin)
	}

	// Remove ~/.local/bin/agy so ~/.gemini/bin/agy is the only local candidate; it must never be selected.
	if err := os.Remove(realBin); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", ideGeminiBinDir)
	if got := FindRealAgyCLI(paths); isIDEGeminiBinPath(got) {
		t.Fatalf("FindRealAgyCLI() = %q, must never return ~/.gemini/bin/agy", got)
	}
	// Also verify explicit AGY_CLI_REAL_PATH pointing to ~/.gemini/bin/agy is rejected.
	ideBin := filepath.Join(ideGeminiBinDir, name)
	t.Setenv("AGY_CLI_REAL_PATH", ideBin)
	if got := FindRealAgyCLI(paths); isIDEGeminiBinPath(got) {
		t.Fatalf("FindRealAgyCLI() with AGY_CLI_REAL_PATH=%q returned %q, must skip ~/.gemini/bin", ideBin, got)
	}
}

func TestShimStatusDetectsPATHShadowing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGY_CLI_REAL_PATH", "")

	paths, err := config.ResolvePaths(filepath.Join(home, ".config", "agy-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.EnsureDir(paths.ShimsDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	name := "agy"
	if runtime.GOOS == "windows" {
		name = "agy.exe"
	}
	if err := os.WriteFile(filepath.Join(paths.ShimsDir(), name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shadowDir := filepath.Join(home, "other-bin")
	if err := os.MkdirAll(shadowDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shadowBin := filepath.Join(shadowDir, name)
	if err := os.WriteFile(shadowBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Shadowing dir before ShimsDir -> ShadowedBy set.
	t.Setenv("PATH", shadowDir+string(os.PathListSeparator)+paths.ShimsDir())
	st := ShimStatus(paths)
	if !st.Installed || st.InPath || st.ShadowedBy != shadowBin {
		t.Fatalf("expected ShadowedBy=%q and InPath=false, got %+v", shadowBin, st)
	}

	// ShimsDir before shadowDir -> no shadowing warning.
	t.Setenv("PATH", paths.ShimsDir()+string(os.PathListSeparator)+shadowDir)
	stOK := ShimStatus(paths)
	if !stOK.InPath || stOK.ShadowedBy != "" {
		t.Fatalf("expected InPath=true and empty ShadowedBy, got %+v", stOK)
	}

	// ~/.gemini/bin before ShimsDir shadows the shim in PATH and must be reported as ShadowedBy.
	ideGeminiBinDir := filepath.Join(home, ".gemini", "bin")
	if err := os.MkdirAll(ideGeminiBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ideGeminiBin := filepath.Join(ideGeminiBinDir, name)
	if err := os.WriteFile(ideGeminiBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", ideGeminiBinDir+string(os.PathListSeparator)+paths.ShimsDir())
	stIDE := ShimStatus(paths)
	if stIDE.ShadowedBy != ideGeminiBin {
		t.Fatalf("expected ~/.gemini/bin/agy to report ShadowedBy=%q, got %+v", ideGeminiBin, stIDE)
	}

	// Installed shim missing from PATH entirely must be flagged as SHIM_NOT_IN_PATH in diagnostics.
	t.Setenv("PATH", t.TempDir())
	checks := RunDiagnosticsWithPort(paths, 8899, 8899)
	foundShimDiag := false
	for _, c := range checks {
		if c.Name == "agy_shim_path" {
			foundShimDiag = true
			if c.OK || c.Code != "SHIM_NOT_IN_PATH" {
				t.Fatalf("expected SHIM_NOT_IN_PATH diagnostic when shim not in PATH, got %+v", c)
			}
		}
	}
	if !foundShimDiag {
		t.Fatal("agy_shim_path check missing from RunDiagnosticsWithPort")
	}

	// On Unix, an installed shim missing from a GUI process's minimal PATH should not fail
	// when the shim marker is already configured in the user's shell profile for this ShimsDir.
	if runtime.GOOS != "windows" {
		zshrc := filepath.Join(home, ".zshrc")
		// A block pointing to a different profile's shims directory must still report SHIM_NOT_IN_PATH.
		for _, wrong := range []string{
			shimMarkerStart + "\nexport PATH=\"$HOME/.config/other-profile/shims:$PATH\"\n" + shimMarkerEnd + "\n",
			shimMarkerStart + "\nexport PATH=\"/prefix" + paths.ShimsDir() + ":$PATH\"\n" + shimMarkerEnd + "\n",
		} {
			if err := os.WriteFile(zshrc, []byte(wrong), 0o644); err != nil {
				t.Fatal(err)
			}
			wrongChecks := RunDiagnosticsWithPort(paths, 8899, 8899)
			for _, c := range wrongChecks {
				if c.Name == "agy_shim_path" && (c.OK || c.Code != "SHIM_NOT_IN_PATH") {
					t.Fatalf("expected SHIM_NOT_IN_PATH for wrong rc %q, got %+v", wrong, c)
				}
			}
		}

		if err := os.WriteFile(zshrc, []byte(shimMarkerStart+"\nexport PATH=\"$HOME/.config/agy-proxy/shims:$PATH\"\n"+shimMarkerEnd+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rcChecks := RunDiagnosticsWithPort(paths, 8899, 8899)
		for _, c := range rcChecks {
			if c.Name == "agy_shim_path" {
				if !c.OK || c.Code != "" || !strings.Contains(strings.ToLower(c.Summary), "shell profile") {
					t.Fatalf("expected OK agy_shim_path with empty Code when configured in shell rc, got %+v", c)
				}
			}
		}
	}
}

func TestParseAndResolveExecWrapper(t *testing.T) {
	brew := "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"/opt/homebrew/Caskroom/antigravity-cli/1.6.1,5833254750781440/antigravity\"  \"$@\"\n"
	target, env, ok := ParseExecWrapper(brew)
	if !ok || target != "/opt/homebrew/Caskroom/antigravity-cli/1.6.1,5833254750781440/antigravity" || env["AGY_CLI_DISABLE_AUTO_UPDATE"] != "true" {
		t.Fatalf("ParseExecWrapper(brew) = (%q, %v, %v)", target, env, ok)
	}

	singleQuoted := "#!/bin/sh\n# wrapper comment\nexec '/usr/local/Caskroom/antigravity-cli/1.6.1/antigravity' \"$@\"\n"
	target, env, ok = ParseExecWrapper(singleQuoted)
	if !ok || target != "/usr/local/Caskroom/antigravity-cli/1.6.1/antigravity" || len(env) != 0 {
		t.Fatalf("ParseExecWrapper(singleQuoted) = (%q, %v, %v)", target, env, ok)
	}

	// Wrappers using -a (custom argv[0]), omitting $@, or setting empty env must not be unwrapped.
	for _, reject := range []string{
		"#!/bin/sh\nFOO=bar exec -a custom -- /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nexec /opt/agy/antigravity\n",
		"#!/bin/sh\nFOO=\"\" exec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nexec /opt/agy/antigravity --custom-flag \"$@\"\n",
		"#!/bin/sh\nFOO=1; exec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nexec /opt/agy/antigravity \"$@\" && echo ok\n",
		"#!/bin/sh\nexec /opt/agy/antigravity \"$@\" > /dev/null\n",
		"#!/bin/sh\n\"FOO=bar\" exec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nFOO=~/config exec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nexec /opt/agy/antigravity $@\n",
	} {
		if _, _, ok := ParseExecWrapper(reject); ok {
			t.Fatalf("expected wrapper not to unwrap: %q", reject)
		}
	}

	// Quoted shell metacharacters inside env values remain literal and safe.
	quotedMeta := "#!/bin/sh\nFOO=\"a;b\" exec /opt/agy/antigravity \"$@\"\n"
	if target, env, ok := ParseExecWrapper(quotedMeta); !ok || target != "/opt/agy/antigravity" || env["FOO"] != "a;b" {
		t.Fatalf("expected quoted semicolon env value to unwrap cleanly, got (%q, %v, %v)", target, env, ok)
	}
	// Literal backslashes before non-special characters inside double quotes are preserved.
	quotedBackslash := "#!/bin/sh\nFOO=\"a\\q\" BAR=\"~/lit\" exec /opt/agy/antigravity \"$@\"\n"
	if target, env, ok := ParseExecWrapper(quotedBackslash); !ok || target != "/opt/agy/antigravity" || env["FOO"] != `a\q` || env["BAR"] != "~/lit" {
		t.Fatalf("expected literal backslash and quoted tilde to be preserved, got (%q, %v, %v)", target, env, ok)
	}

	// Wrappers with setup commands or control flow before exec must not be unwrapped.
	for _, multi := range []string{
		"#!/bin/sh\nexport FOO=1\ncd /tmp\nexec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nif true; then\n  exec /opt/agy/antigravity \"$@\"\nfi\n",
		"#!/bin/sh\nFOO=\"$HOME/bar\" exec /opt/agy/antigravity \"$@\"\n",
		"#!/bin/sh\nFOO=`uname` exec /opt/agy/antigravity \"$@\"\n",
	} {
		if _, _, ok := ParseExecWrapper(multi); ok {
			t.Fatalf("expected multi-statement/dynamic wrapper not to unwrap: %q", multi)
		}
	}

	// A legitimate wrapper whose path merely contains "AgyConnect" should still unwrap.
	inAgyDir := "#!/bin/bash\nexec \"/Users/alice/AgyConnect/bin/antigravity\" \"$@\"\n"
	if got, _, ok := ParseExecWrapper(inAgyDir); !ok || got != "/Users/alice/AgyConnect/bin/antigravity" {
		t.Fatalf("expected wrapper referencing AgyConnect path to unwrap, got (%q, %v)", got, ok)
	}

	for _, skip := range []string{
		"#!/bin/sh\n# AI Unlocker PAID CLI\nexec '/opt/ag_unlocker' --paid-launch antigravity-cli -- \"$@\"\n",
		"#!/bin/sh\n" + shimMarkerStart + "\nexec '/opt/agyconnect' \"$@\"\n",
		"#!/bin/sh\nexec ./relative \"$@\"\n",
		"\x7fELFnot-a-script",
	} {
		if _, _, ok := ParseExecWrapper(skip); ok {
			t.Fatalf("ParseExecWrapper(%q) should return ok=false", skip)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	root := t.TempDir()
	caskDir := filepath.Join(root, "Caskroom", "antigravity-cli", "1.6.1")
	wrapperDir := filepath.Join(caskDir, ".homebrew-command-wrappers")
	if err := os.MkdirAll(wrapperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(caskDir, "antigravity")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	wrapperPath := filepath.Join(wrapperDir, "agy")
	script := "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"" + realBin + "\" \"$@\"\n"
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "agy")
	if err := os.Symlink(wrapperPath, linkPath); err != nil {
		t.Fatal(err)
	}
	resolved, wEnv := ResolveCLIWrapperWithEnv(linkPath)
	if resolved != realBin || wEnv["AGY_CLI_DISABLE_AUTO_UPDATE"] != "true" {
		t.Fatalf("ResolveCLIWrapperWithEnv() = (%q, %v), want (%q, map[AGY_CLI_DISABLE_AUTO_UPDATE:true])", resolved, wEnv, realBin)
	}

	// Plain symlinks (not wrappers) must preserve the original path so argv[0] basename stays intact.
	directLink := filepath.Join(root, "agy-link")
	if err := os.Symlink(realBin, directLink); err != nil {
		t.Fatal(err)
	}
	if got, gotEnv := ResolveCLIWrapperWithEnv(directLink); got != directLink || len(gotEnv) != 0 {
		t.Fatalf("ResolveCLIWrapperWithEnv(directLink) = (%q, %v), want (%q, nil)", got, gotEnv, directLink)
	}

	// Non-executable wrapper targets must not be unwrapped.
	nonExec := filepath.Join(caskDir, "not-exec")
	if err := os.WriteFile(nonExec, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	badWrap := filepath.Join(wrapperDir, "agy-nonexec")
	if err := os.WriteFile(badWrap, []byte("#!/bin/sh\nexec \""+nonExec+"\" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, gotEnv := ResolveCLIWrapperWithEnv(badWrap); got != badWrap || len(gotEnv) != 0 {
		t.Fatalf("ResolveCLIWrapperWithEnv(badWrap) = (%q, %v), want (%q, nil)", got, gotEnv, badWrap)
	}
}
