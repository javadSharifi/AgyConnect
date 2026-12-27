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

func TestPinnedXrayVersionAndHashes(t *testing.T) {
	if DefaultXrayVersion == "" || DefaultXrayVersion == "latest" {
		t.Fatalf("DefaultXrayVersion must be pinned, got %q", DefaultXrayVersion)
	}
	for _, target := range []struct{ goos, goarch string }{
		{"linux", "amd64"}, {"linux", "arm64"},
		{"darwin", "amd64"}, {"darwin", "arm64"},
		{"windows", "amd64"}, {"windows", "arm64"},
	} {
		asset := XrayReleaseAsset(target.goos, target.goarch)
		sum := PinnedXraySHA256[asset]
		if len(sum) != 64 {
			t.Fatalf("missing or invalid 64-hex pinned SHA-256 for %s: %q", asset, sum)
		}
		if got := DefaultXrayDownloadURL(asset); got != "https://github.com/XTLS/Xray-core/releases/download/"+DefaultXrayVersion+"/"+asset {
			t.Fatalf("unexpected pinned download URL for %s: %q", asset, got)
		}
	}
	for name, urls := range FreeSources {
		for _, u := range urls {
			if u == "" || len(FreeConfigRef) != 40 {
				t.Fatalf("FreeSources[%s] has unpinned or empty ref: %q", name, u)
			}
		}
	}
}
