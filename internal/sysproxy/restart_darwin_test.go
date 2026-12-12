package sysproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestSystemProxyRestoresAcrossFailedReplacement(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	failFile := filepath.Join(bin, "fail")
	callLog := filepath.Join(bin, "calls")
	t.Setenv("AGY_TEST_PROXY_FAIL", failFile)
	t.Setenv("AGY_TEST_PROXY_CALL_LOG", callLog)
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$AGY_TEST_PROXY_CALL_LOG"
case "$1" in
  -listallnetworkservices) printf '%s\n' 'Test Ethernet' ;;
  -setwebproxy) if [ -f "$AGY_TEST_PROXY_FAIL" ]; then exit 1; fi ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "networksetup"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}

	paths, _ := config.ResolvePaths(t.TempDir())
	wantPrior := State{Enabled: true, Host: "127.0.0.1", Port: 8899, Services: []string{"Test Ethernet"}}
	if err := SaveState(paths, wantPrior); err != nil {
		t.Fatal(err)
	}
	if err := SuspendForRestart(paths); err != nil {
		t.Fatal(err)
	}
	// A new process opening the same profile sees the disabled state and pending intent.
	reopened, _ := config.ResolvePaths(paths.BaseDir)
	st, err := LoadState(reopened)
	if err != nil || st.Enabled || !st.RestorePending {
		t.Fatalf("suspended state = %+v, %v", st, err)
	}
	if err := DisableIfActive(reopened); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreAfterRestart(reopened, "127.0.0.1", 8901); err == nil {
		t.Fatal("proxy restore did not report the failed OS command")
	}
	st, err = LoadState(reopened)
	if err != nil || st.Enabled || !st.RestorePending {
		t.Fatalf("failed restore state = %+v, %v", st, err)
	}
	if err := os.Remove(failFile); err != nil {
		t.Fatal(err)
	}
	if err := RestoreAfterRestart(reopened, "127.0.0.1", 8901); err != nil {
		t.Fatal(err)
	}
	st, err = LoadState(reopened)
	if err != nil || !st.Enabled || st.RestorePending || st.Port != 8901 {
		t.Fatalf("restored state = %+v, %v", st, err)
	}
	calls, err := os.ReadFile(callLog)
	if err != nil || !strings.Contains(string(calls), "-setwebproxystate Test Ethernet off") ||
		!strings.Contains(string(calls), "-setwebproxystate Test Ethernet on") {
		t.Fatalf("OS proxy was not disabled and restored: %q, %v", calls, err)
	}

	if err := SuspendForRestart(paths); err != nil {
		t.Fatal(err)
	}
	if err := Disable(paths); err != nil {
		t.Fatal(err)
	}
	if err := RestoreAfterRestart(paths, "127.0.0.1", 8902); err != nil {
		t.Fatal(err)
	}
	st, err = LoadState(paths)
	if err != nil || st.Enabled || st.RestorePending {
		t.Fatalf("explicitly disabled state was restored: %+v, %v", st, err)
	}
}
