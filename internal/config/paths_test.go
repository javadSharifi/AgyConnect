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
