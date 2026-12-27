package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolvePathsOverrideAndEnv(t *testing.T) {
	tmp := t.TempDir()
	override := filepath.Join(tmp, "custom")
	t.Setenv("AGY_PROXY_DIR", filepath.Join(tmp, "from-env"))

	p, err := ResolvePaths(override)
	if err != nil {
		t.Fatalf("ResolvePaths(override) error = %v", err)
	}
	if p.BaseDir != override {
		t.Fatalf("BaseDir = %q, want %q", p.BaseDir, override)
	}

	pEnv, err := ResolvePaths("")
	if err != nil {
		t.Fatalf("ResolvePaths(\"\") error = %v", err)
	}
	wantEnv := filepath.Join(tmp, "from-env")
	if pEnv.BaseDir != wantEnv {
		t.Fatalf("BaseDir from env = %q, want %q", pEnv.BaseDir, wantEnv)
	}

	// Verify derived paths stay rooted under BaseDir.
	derived := []string{
		p.CADir(), p.CACert(), p.CAKey(), p.CABundle(), p.LeafDir(),
		p.PortFile(), p.PIDFile(), p.TokenFile(), p.LogFile(),
		p.AccountsDir(), p.VPNStateFile(), p.VPNRuntimeFile(),
		p.XrayBinDir(), p.ConfigsFile(),
	}
	for _, d := range derived {
		if !strings.HasPrefix(d, p.BaseDir) {
			t.Errorf("derived path %q does not have prefix %q", d, p.BaseDir)
		}
	}
}

func TestAtomicWriteFile(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "nested", "token.txt")

	if err := AtomicWriteFile(target, []byte("first"), 0o600); err != nil {
		t.Fatalf("AtomicWriteFile first error = %v", err)
	}
	if err := AtomicWriteFile(target, []byte("second"), 0o600); err != nil {
		t.Fatalf("AtomicWriteFile second error = %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile error = %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("file content = %q, want %q", string(got), "second")
	}

	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatalf("ReadDir error = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 file after atomic write, got %d", len(entries))
	}

	// Overwrite a read-only destination cleanly without leaving .tmp-* or .old files.
	roTarget := filepath.Join(tmp, "nested", "xray.exe")
	if err := AtomicWriteFile(roTarget, []byte("old-bin"), 0o444); err != nil {
		t.Fatalf("AtomicWriteFile read-only seed error = %v", err)
	}
	if err := AtomicWriteFile(roTarget, []byte("new-bin"), 0o755); err != nil {
		t.Fatalf("AtomicWriteFile overwrite read-only error = %v", err)
	}
	gotRO, err := os.ReadFile(roTarget)
	if err != nil || string(gotRO) != "new-bin" {
		t.Fatalf("read-only overwrite content = %q, err=%v", string(gotRO), err)
	}
	entries2, _ := os.ReadDir(filepath.Dir(roTarget))
	if len(entries2) != 2 {
		t.Fatalf("expected 2 files (token.txt + xray.exe), got %d", len(entries2))
	}

	if err := AtomicWriteFile("", []byte("x"), 0o600); err == nil {
		t.Fatal("expected error for empty path")
	}
	if err := AtomicWriteFile(filepath.Join("..", "escape.txt"), []byte("x"), 0o600); err == nil {
		t.Fatal("expected error for path traversal")
	}
}

func TestIsHeadless(t *testing.T) {
	t.Setenv("AGY_HEADLESS", "1")
	if !IsHeadless() {
		t.Fatal("expected IsHeadless() == true when AGY_HEADLESS=1")
	}

	t.Setenv("AGY_HEADLESS", "")
	if runtime.GOOS == "windows" {
		if IsHeadless() {
			t.Fatal("expected IsHeadless() == false on Windows without AGY_HEADLESS=1")
		}
	}
}

func TestProxyDirTagAndDerivedPaths(t *testing.T) {
	tmp := t.TempDir()
	tag1 := ProxyDirTag(tmp)
	if len(tag1) != 12 {
		t.Fatalf("ProxyDirTag length = %d, want 12 (%q)", len(tag1), tag1)
	}
	if tag2 := ProxyDirTag(tmp + string(filepath.Separator)); tag1 != tag2 {
		t.Fatalf("ProxyDirTag not stable across trailing slash: %q vs %q", tag1, tag2)
	}
	if got := ProxyDirTag(""); got != "" {
		t.Fatalf("ProxyDirTag(\"\") = %q, want empty", got)
	}
	if got := ProxyDirTag("."); got != "" {
		t.Fatalf("ProxyDirTag(\".\") = %q, want empty", got)
	}

	p, err := ResolvePaths(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p.TrafficLogFile()) != p.BaseDir {
		t.Fatalf("TrafficLogFile not inside BaseDir: %s", p.TrafficLogFile())
	}
	if filepath.Dir(p.TrafficPausedFile()) != p.BaseDir {
		t.Fatalf("TrafficPausedFile not inside BaseDir: %s", p.TrafficPausedFile())
	}
	if filepath.Dir(p.ShimPath()) != p.ShimsDir() {
		t.Fatalf("ShimPath not inside ShimsDir: %s", p.ShimPath())
	}
	if filepath.Dir(p.ShimDisabledFile()) != p.BaseDir {
		t.Fatalf("ShimDisabledFile not inside BaseDir: %s", p.ShimDisabledFile())
	}
	if runtime.GOOS != "windows" {
		if err := AtomicWriteFile(filepath.Join(tmp, "secret.token"), []byte("tok"), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(tmp, "secret.token"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("secret.token perm = %o, want 0600", info.Mode().Perm())
		}
	}
}
