package checker

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestInstallXrayFromFileRejectsOversizeWithoutReplacingInstalledBinary(t *testing.T) {
	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(paths.XrayBinDir(), xrayTargetBinName())
	if err := config.AtomicWriteFile(dest, []byte("previous-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var header []byte
	switch runtime.GOOS {
	case "windows":
		header = []byte{'M', 'Z'}
	case "darwin":
		header = []byte{0xcf, 0xfa, 0xed, 0xfe}
	default:
		header = []byte{0x7f, 'E', 'L', 'F'}
	}
	upload := filepath.Join(t.TempDir(), "upload")
	if err := os.WriteFile(upload, header, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(upload, 105*1024*1024+1); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallXrayFromFile(paths, xrayTargetBinName(), upload); err == nil {
		t.Error("an oversized binary was silently truncated and accepted")
	}
	installed, err := os.ReadFile(dest)
	if err != nil || string(installed) != "previous-binary" {
		t.Fatalf("failed upload replaced the installed binary (err=%v)", err)
	}
}
