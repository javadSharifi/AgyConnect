package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestParseVersionAndIsNewer(t *testing.T) {
	if !IsNewer("v2.0.0", "v1.9.9") {
		t.Fatal("expected v2.0.0 > v1.9.9")
	}
	if !IsNewer("v2.1.0", "v2.0.0-dev") {
		t.Fatal("expected v2.1.0 > v2.0.0-dev")
	}
	if !IsNewer("v2.0.0", "2.0.0-dev") {
		t.Fatal("expected v2.0.0 > 2.0.0-dev")
	}
	if IsNewer("v2.0.0", "2.0.0") {
		t.Fatal("expected equal versions not to be newer")
	}
}

func TestCheckForUpdatesAndCache(t *testing.T) {
	var hits atomic.Int32
	assetName := fmt.Sprintf("agyconnect-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":"v2.5.0","html_url":"https://example.com/rel","assets":[{"name":"%s","browser_download_url":"https://example.com/bin"},{"name":"checksums.txt","browser_download_url":"https://example.com/cs"}]}`, assetName)
	}))
	defer srv.Close()

	paths, _ := config.ResolvePaths(t.TempDir())
	ctx := context.Background()
	info := CheckForUpdates(ctx, CheckOptions{
		Paths:          paths,
		Repo:           "owner/repo",
		CurrentVersion: "2.0.0",
		BaseAPIURL:     srv.URL,
	})
	if info.Status != "ok" || !info.UpdateAvailable || info.Latest != "v2.5.0" || info.AssetName != assetName {
		t.Fatalf("unexpected CheckForUpdates: %+v", info)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 API hit, got %d", hits.Load())
	}

	// Second call hits 6h cache
	info2 := CheckForUpdates(ctx, CheckOptions{
		Paths:          paths,
		Repo:           "owner/repo",
		CurrentVersion: "2.0.0",
		BaseAPIURL:     srv.URL,
	})
	if !info2.UpdateAvailable || hits.Load() != 1 {
		t.Fatalf("expected cached hit, hits=%d", hits.Load())
	}

	// Force bypasses cache
	_ = CheckForUpdates(ctx, CheckOptions{
		Paths:          paths,
		Repo:           "owner/repo",
		CurrentVersion: "2.0.0",
		BaseAPIURL:     srv.URL,
		Force:          true,
	})
	if hits.Load() != 2 {
		t.Fatalf("expected 2 API hits after Force, got %d", hits.Load())
	}
}

func TestSafeExtractZipAndVerifySHA256(t *testing.T) {
	// Zip Slip rejection
	var badBuf bytes.Buffer
	zw := zip.NewWriter(&badBuf)
	fw, _ := zw.Create("../../evil.txt")
	_, _ = fw.Write([]byte("pwn"))
	_ = zw.Close()

	if err := SafeExtractZip(badBuf.Bytes(), t.TempDir()); err == nil {
		t.Fatal("expected SafeExtractZip to reject Zip Slip path")
	}

	// Valid ZIP extraction
	var okBuf bytes.Buffer
	zw2 := zip.NewWriter(&okBuf)
	fw2, _ := zw2.Create("sub/hello.txt")
	_, _ = fw2.Write([]byte("hello"))
	_ = zw2.Close()

	dest := t.TempDir()
	if err := SafeExtractZip(okBuf.Bytes(), dest); err != nil {
		t.Fatalf("SafeExtractZip valid error: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "sub", "hello.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("extracted file = %q, err=%v", got, err)
	}

	// VerifySHA256
	data := []byte("binary-payload")
	sum := sha256.Sum256(data)
	cs := fmt.Sprintf("%s  agyconnect.bin\n", hex.EncodeToString(sum[:]))
	if err := VerifySHA256(data, cs, "agyconnect.bin"); err != nil {
		t.Fatalf("VerifySHA256 valid error: %v", err)
	}
	if err := VerifySHA256([]byte("tampered"), cs, "agyconnect.bin"); err == nil {
		t.Fatal("expected VerifySHA256 to fail on tampered data")
	}
}

func TestApplyBinaryUpdate(t *testing.T) {
	newBytes := []byte("NEW_BINARY_V2")
	sum := sha256.Sum256(newBytes)
	csText := fmt.Sprintf("%s  agyconnect.exe\n", hex.EncodeToString(sum[:]))

	var tamper bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bin":
			if tamper {
				_, _ = io.WriteString(w, "TAMPERED")
				return
			}
			_, _ = w.Write(newBytes)
		case "/checksums.txt":
			_, _ = io.WriteString(w, csText)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "agyconnect.exe")
	if err := os.WriteFile(exePath, []byte("OLD_BINARY_V1"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Tampered binary fails and leaves original intact
	tamper = true
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		AssetURL:    srv.URL + "/bin",
		ChecksumURL: srv.URL + "/checksums.txt",
		AssetName:   "agyconnect.exe",
		CurrentExe:  exePath,
	}); err == nil {
		t.Fatal("expected tampered update to fail")
	}
	gotOld, _ := os.ReadFile(exePath)
	if string(gotOld) != "OLD_BINARY_V1" {
		t.Fatalf("expected original binary intact, got %q", gotOld)
	}

	// Valid binary replaces CurrentExe
	tamper = false
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		AssetURL:    srv.URL + "/bin",
		ChecksumURL: srv.URL + "/checksums.txt",
		AssetName:   "agyconnect.exe",
		CurrentExe:  exePath,
	}); err != nil {
		t.Fatalf("ApplyBinaryUpdate valid error: %v", err)
	}
	gotNew, _ := os.ReadFile(exePath)
	if string(gotNew) != "NEW_BINARY_V2" {
		t.Fatalf("expected NEW_BINARY_V2, got %q", gotNew)
	}

	CleanupOldBinary(exePath)
	if _, err := os.Stat(exePath + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old binary to be cleaned up, got err=%v", err)
	}
}

func TestCleanupOldBinary(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "agyconnect.exe")
	oldPath := exePath + ".old"
	tmpPath := filepath.Join(dir, ".agy-update-12345")

	for _, p := range []string{exePath, oldPath, tmpPath} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	CleanupOldBinary(exePath)

	if _, err := os.Stat(exePath); err != nil {
		t.Fatalf("expected main executable to remain: %v", err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected .old file to be removed, err=%v", err)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale .agy-update-* file to be removed, err=%v", err)
	}
}

func TestStageAndInstantInstall(t *testing.T) {
	newBytes := []byte("STAGED_BINARY_V3")
	sum := sha256.Sum256(newBytes)
	csText := fmt.Sprintf("%s  agyconnect.exe\n", hex.EncodeToString(sum[:]))

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/bin":
			_, _ = w.Write(newBytes)
		case "/checksums.txt":
			_, _ = io.WriteString(w, csText)
		}
	}))
	defer srv.Close()

	baseDir := t.TempDir()
	paths := &config.Paths{BaseDir: baseDir}
	info := UpdateInfo{
		Latest:          "v3.0.0",
		AssetURL:        srv.URL + "/bin",
		ChecksumURL:     srv.URL + "/checksums.txt",
		AssetName:       "agyconnect.exe",
		UpdateAvailable: true,
	}

	m, err := StageUpdate(context.Background(), paths, info, nil)
	if err != nil {
		t.Fatalf("StageUpdate error: %v", err)
	}
	if m.Version != "v3.0.0" {
		t.Fatalf("expected staged version v3.0.0, got %q", m.Version)
	}
	if _, ok := GetStagedUpdate(paths, "v3.0.0"); !ok {
		t.Fatal("expected GetStagedUpdate to return true")
	}

	hitsBeforeInstall := hits
	exePath := filepath.Join(t.TempDir(), "agyconnect.exe")
	if err := os.WriteFile(exePath, []byte("OLD_BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Instant install from staged binary should not hit the HTTP server again.
	if err := InstallStagedOrDownload(context.Background(), paths, ApplyOptions{
		AssetURL:   info.AssetURL,
		AssetName:  info.AssetName,
		CurrentExe: exePath,
	}, "v3.0.0"); err != nil {
		t.Fatalf("InstallStagedOrDownload error: %v", err)
	}
	if hits != hitsBeforeInstall {
		t.Fatalf("expected instant install without re-downloading, hits went from %d to %d", hitsBeforeInstall, hits)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "STAGED_BINARY_V3" {
		t.Fatalf("expected STAGED_BINARY_V3, got %q", got)
	}
	if _, ok := GetStagedUpdate(paths, "v3.0.0"); ok {
		t.Fatal("expected staged directory to be cleaned up after install")
	}
}
