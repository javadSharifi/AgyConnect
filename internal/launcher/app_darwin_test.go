//go:build darwin

package launcher

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func fakeDarwinCommands(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bundle := filepath.Join(dir, "Custom App.app")
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "MacOS"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "Renamed.app")
	if err := os.Symlink(bundle, alias); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_APP_PATH", alias)
	t.Setenv("TEST_APP", real)
	t.Setenv("PATH", dir)
	for cmd, script := range map[string]string{
		"ps": `if [ -f "$TEST_APP/exited" ]; then exit 0; fi
echo "  900001 $TEST_APP/Contents/MacOS/Antigravity"
echo "  900002 $TEST_APP/Contents/Frameworks/Antigravity Helper"
echo "  900003 /bin/sh $TEST_APP/Contents/MacOS/Antigravity"
echo "  900004 /Other/Antigravity.app/Contents/MacOS/Antigravity"
echo "  900005 $TEST_APP/Contents/MacOS/Other"`,
		"osascript": `echo "automation error ($TEST_CODE)" >&2
exit 1`,
	} {
		if err := os.WriteFile(filepath.Join(dir, cmd), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return alias
}

func TestDarwinExactBundleMain(t *testing.T) {
	fakeDarwinCommands(t)
	if got := ListAntigravityPIDs(); !slices.Equal(got, []int{900001}) {
		t.Fatalf("main process = %v", got)
	}
}

func TestDarwinQuitFallbackOnlySignalsMainOnDeniedAutomation(t *testing.T) {
	for _, code := range []string{"-128", "-1743"} {
		t.Run(code, func(t *testing.T) {
			path := fakeDarwinCommands(t)
			t.Setenv("TEST_CODE", code)
			var signalled []int
			// Simulate orderly shutdown as a consequence of signalling the main
			// process, independent of how fast the fake commands start.
			quit := quitBundle(identifyBundle(path), 5*time.Second, func(pid int) {
				signalled = append(signalled, pid)
				if pid == 900001 {
					if err := os.WriteFile(filepath.Join(path, "exited"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
			})
			if code == "-1743" {
				if !quit || !slices.Equal(signalled, []int{900001}) {
					t.Fatalf("permission denied: quit=%v signals=%v", quit, signalled)
				}
			} else if quit || len(signalled) != 0 {
				t.Fatalf("cancelled quit: quit=%v signals=%v", quit, signalled)
			}
		})
	}
}

func TestDarwinQuitFailsWhileHelpersRemain(t *testing.T) {
	path := fakeDarwinCommands(t)
	dir := filepath.Dir(path)
	script := "#!/bin/sh\necho \"  900002 $TEST_APP/Contents/Frameworks/Antigravity Helper\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if quitBundle(identifyBundle(path), 300*time.Millisecond, func(int) { t.Error("signalled a helper") }) {
		t.Fatal("reported success while helper was still running")
	}
}

func TestDarwinLaunchPollsExplicitBundle(t *testing.T) {
	app := fakeDarwinCommands(t)
	dir := filepath.Dir(app)
	// Use only fake commands. The selected path differs from auto-discovery.
	t.Setenv("AGY_APP_PATH", dir)
	t.Setenv("TEST_STARTED", filepath.Join(dir, "started"))
	for name, script := range map[string]string{
		"open": `[ "$3" = "$TEST_EXPECTED" ] || exit 1
: > "$TEST_STARTED"`,
		"ps": `if [ -f "$TEST_STARTED" ]; then echo "900001 $TEST_APP/Contents/MacOS/Antigravity"; fi`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TEST_EXPECTED", app)
	if err := LaunchAntigravityWithArgs(app, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDarwinAccountGuardWaitsForHelpers(t *testing.T) {
	path := fakeDarwinCommands(t)
	script := "#!/bin/sh\necho \"  900002 $TEST_APP/Contents/Frameworks/Antigravity Helper\"\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "ps"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	controller := &AppControllerAdapter{}
	if !controller.IsRunning() && !quitBundle(identifyBundle(path), 300*time.Millisecond, func(int) { t.Fatal("unexpected signal") }) {
		t.Error("account guard considers desktop stopped while quit still reports busy")
	}
}

func TestDarwinCaseInsensitiveAndAppTranslocationAndDiscoveryFallback(t *testing.T) {
	app := fakeDarwinCommands(t)
	dir := filepath.Dir(app)
	realApp, err := filepath.EvalSymlinks(app)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(realApp)
	script := "#!/bin/sh\n" +
		"echo \"  900010 /private/var/folders/xx/AppTranslocation/ABC/" + base + "/Contents/MacOS/Antigravity\"\n" +
		"echo \"  900011 " + realApp + "/contents/macos/antigravity\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	pids, err := identifyBundle(app).processes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pids.main, []int{900010, 900011}) {
		t.Fatalf("expected translocation + case-insensitive main pids, got %v", pids.main)
	}

	// Discovery-failed fallback must include helpers in all while keeping main exact.
	fbScript := "#!/bin/sh\n" +
		"echo \"  900020 /Applications/Antigravity.app/Contents/MacOS/Antigravity\"\n" +
		"echo \"  900021 /Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(fbScript), 0o700); err != nil {
		t.Fatal(err)
	}
	fbPids, err := (darwinBundle{}).processes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fbPids.main, []int{900020}) || !slices.Equal(fbPids.all, []int{900020, 900021}) {
		t.Fatalf("unexpected fallback pids: %+v", fbPids)
	}
}

func TestDarwinQuitUsesArgvForBundlePath(t *testing.T) {
	path := fakeDarwinCommands(t)
	dir := filepath.Dir(path)
	argsLog := filepath.Join(dir, "osascript.args")
	t.Setenv("TEST_ARGS_LOG", argsLog)
	osaScript := `#!/bin/sh
printf '%s\n' "$@" > "$TEST_ARGS_LOG"
: > "$TEST_APP/exited"
`
	if err := os.WriteFile(filepath.Join(dir, "osascript"), []byte(osaScript), 0o700); err != nil {
		t.Fatal(err)
	}
	b := identifyBundle(path)
	if !quitBundle(b, 5*time.Second, func(int) { t.Fatal("unexpected SIGTERM") }) {
		t.Fatal("expected quitBundle to succeed")
	}
	got, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !containsLines(text, "on run argv", "--", b.resolved) {
		t.Fatalf("expected osascript to pass bundle path via argv, got:\n%s", text)
	}
}

func containsLines(haystack string, needles ...string) bool {
	for _, n := range needles {
		found := false
		start := 0
		for start <= len(haystack) {
			idx := len(haystack)
			for i := start; i < len(haystack); i++ {
				if haystack[i] == '\n' {
					idx = i
					break
				}
			}
			if haystack[start:idx] == n {
				found = true
				break
			}
			if idx == len(haystack) {
				break
			}
			start = idx + 1
		}
		if !found {
			return false
		}
	}
	return true
}

func TestDarwinLaunchFailsWhenNewPIDExitsEvenIfOldRunning(t *testing.T) {
	app := fakeDarwinCommands(t)
	dir := filepath.Dir(app)
	counter := filepath.Join(dir, "count")
	t.Setenv("TEST_COUNTER", counter)
	psScript := `#!/bin/sh
n=0
if [ -f "$TEST_COUNTER" ]; then read -r n < "$TEST_COUNTER"; fi
n=$((n + 1))
echo "$n" > "$TEST_COUNTER"
echo "  900001 $TEST_APP/Contents/MacOS/Antigravity"
if [ "$n" -eq 2 ]; then
  echo "  900099 $TEST_APP/Contents/MacOS/Antigravity"
fi
`
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(psScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "open"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := LaunchAntigravityWithArgs(app, nil, nil, nil); err == nil {
		t.Fatal("expected error when newly launched PID exited even though older PID remained")
	}
}
