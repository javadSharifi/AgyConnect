package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func testBinaryPayload(goos string, marker string) []byte {
	var hdr []byte
	switch goos {
	case "windows":
		hdr = []byte{'M', 'Z', 0x90, 0x00}
	case "linux":
		hdr = []byte{0x7f, 'E', 'L', 'F'}
	case "darwin":
		hdr = []byte{0xcf, 0xfa, 0xed, 0xfe}
	default:
		hdr = []byte{0x7f, 'E', 'L', 'F'}
	}
	return append(hdr, []byte(marker)...)
}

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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	assetName := fmt.Sprintf("agyconnect-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	targetKey := runtime.GOOS + "/" + runtime.GOARCH
	var srvURL string
	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v2.5.0",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			targetKey: {
				URL:       "https://github.com/owner/repo/releases/download/v2.5.0/" + assetName,
				SizeBytes: 123,
				SHA256:    strings.Repeat("a", 64),
				Format:    "bin",
			},
		},
	}
	rawManifest, sig := signManifestForTest(t, priv, m)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases/latest":
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"tag_name":"v2.5.0","html_url":"https://github.com/owner/repo/releases/tag/v2.5.0","assets":[{"name":"release-manifest.json","browser_download_url":"%s/release-manifest.json"},{"name":"release-manifest.json.sig","browser_download_url":"%s/release-manifest.json.sig"}]}`, srvURL, srvURL)
		case "/release-manifest.json":
			_, _ = w.Write(rawManifest)
		case "/release-manifest.json.sig":
			_, _ = io.WriteString(w, sig)
		}
	}))
	srvURL = srv.URL
	defer srv.Close()

	paths, _ := config.ResolvePaths(t.TempDir())
	ctx := context.Background()
	info := CheckForUpdates(ctx, CheckOptions{
		Paths:            paths,
		Repo:             "owner/repo",
		CurrentVersion:   "2.0.0",
		BaseAPIURL:       srv.URL,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	})
	if info.Status != "ok" || !info.UpdateAvailable || !info.SignatureVerified || info.Latest != "v2.5.0" || info.AssetName != assetName {
		t.Fatalf("unexpected CheckForUpdates: %+v", info)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 API hit, got %d", hits.Load())
	}

	// Second call hits 6h cache
	info2 := CheckForUpdates(ctx, CheckOptions{
		Paths:            paths,
		Repo:             "owner/repo",
		CurrentVersion:   "2.0.0",
		BaseAPIURL:       srv.URL,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	})
	if !info2.UpdateAvailable || hits.Load() != 1 {
		t.Fatalf("expected cached hit, hits=%d", hits.Load())
	}

	// Force bypasses cache
	_ = CheckForUpdates(ctx, CheckOptions{
		Paths:            paths,
		Repo:             "owner/repo",
		CurrentVersion:   "2.0.0",
		BaseAPIURL:       srv.URL,
		PublicKeys:       []ed25519.PublicKey{pub},
		Force:            true,
		allowHTTPForTest: true,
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newBytes := testBinaryPayload(runtime.GOOS, "NEW_BINARY_V2")
	sum := sha256.Sum256(newBytes)
	newHex := hex.EncodeToString(sum[:])

	var tamper bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bin" {
			if tamper {
				_, _ = io.WriteString(w, "TAMPERED")
				return
			}
			_, _ = w.Write(newBytes)
		}
	}))
	defer srv.Close()

	targetKey := runtime.GOOS + "/" + runtime.GOARCH
	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.0",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			targetKey: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(newBytes)),
				SHA256:    newHex,
				Format:    "bin",
			},
		},
	}
	rawManifest, sig := signManifestForTest(t, priv, m)

	exePath := filepath.Join(t.TempDir(), "agyconnect.exe")
	if err := os.WriteFile(exePath, []byte("OLD_BINARY_V1"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Tampered binary fails and leaves original intact
	tamper = true
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		AssetURL:         srv.URL + "/bin",
		AssetName:        "agyconnect.exe",
		CurrentExe:       exePath,
		ManifestRaw:      rawManifest,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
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
		AssetURL:         srv.URL + "/bin",
		AssetName:        "agyconnect.exe",
		CurrentExe:       exePath,
		ManifestRaw:      rawManifest,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	}); err != nil {
		t.Fatalf("ApplyBinaryUpdate valid error: %v", err)
	}
	gotNew, _ := os.ReadFile(exePath)
	if !bytes.Equal(gotNew, newBytes) {
		t.Fatalf("expected %q, got %q", newBytes, gotNew)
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newBytes := testBinaryPayload(runtime.GOOS, "STAGED_BINARY_V3")
	sum := sha256.Sum256(newBytes)
	newHex := hex.EncodeToString(sum[:])

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/bin" {
			_, _ = w.Write(newBytes)
		}
	}))
	defer srv.Close()

	targetKey := runtime.GOOS + "/" + runtime.GOARCH
	manifest := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v3.0.0",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			targetKey: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(newBytes)),
				SHA256:    newHex,
				Format:    "bin",
			},
		},
	}
	rawManifest, sig := signManifestForTest(t, priv, manifest)

	baseDir := t.TempDir()
	paths := &config.Paths{BaseDir: baseDir}
	info := UpdateInfo{
		Current:         "v2.0.0",
		Latest:          "v3.0.0",
		Channel:         ChannelStable,
		AssetURL:        srv.URL + "/bin",
		AssetName:       "agyconnect.exe",
		ManifestRaw:     rawManifest,
		ManifestSig:     sig,
		UpdateAvailable: true,
	}

	m, err := stageUpdateWithOptions(context.Background(), paths, info, nil, []ed25519.PublicKey{pub}, nil, true, nil)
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
		AssetURL:    info.AssetURL,
		AssetName:   info.AssetName,
		CurrentExe:  exePath,
		ManifestRaw: rawManifest,
		ManifestSig: sig,
		PublicKeys:  []ed25519.PublicKey{pub},
	}, "v3.0.0"); err != nil {
		t.Fatalf("InstallStagedOrDownload error: %v", err)
	}
	if hits != hitsBeforeInstall {
		t.Fatalf("expected instant install without re-downloading, hits went from %d to %d", hitsBeforeInstall, hits)
	}
	got, _ := os.ReadFile(exePath)
	if !bytes.Equal(got, newBytes) {
		t.Fatalf("expected %q, got %q", newBytes, got)
	}
	if _, ok := GetStagedUpdate(paths, "v3.0.0"); ok {
		t.Fatal("expected staged directory to be cleaned up after install")
	}
}

func TestCheckForUpdates_RejectsMissingSignedManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{
			"tag_name": "v9.9.9",
			"html_url": "https://github.com/test/repo/releases/tag/v9.9.9",
			"assets": [
				{"name": "agyconnect-windows-amd64.exe", "browser_download_url": "https://github.com/test/repo/releases/download/v9.9.9/win.exe"},
				{"name": "checksums.txt", "browser_download_url": "https://github.com/test/repo/releases/download/v9.9.9/checksums.txt"}
			]
		}`)
	}))
	defer srv.Close()

	info := CheckForUpdates(context.Background(), CheckOptions{
		CurrentVersion:   "v1.0.0",
		BaseAPIURL:       srv.URL,
		Repo:             "test/repo",
		Force:            true,
		allowHTTPForTest: true,
	})
	if info.Status != "error" || info.UpdateAvailable || info.SignatureVerified {
		t.Fatalf("expected unsigned release to fail closed, got %+v", info)
	}
}

func TestFindExtractedBinary_SkipsDocs(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "agyconnect-README.txt"), []byte("docs"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "agyconnect.sha256"), []byte("sum"), 0o644)
	want := filepath.Join(dir, "agyconnect.exe")
	_ = os.WriteFile(want, []byte("MZbin"), 0o755)

	got, err := findExtractedBinary(dir, "agyconnect.exe")
	if err != nil {
		t.Fatalf("findExtractedBinary: %v", err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSelectArtifact_ARM32DoesNotMatchARM64(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v2.5.0",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			"linux/arm64": {
				URL:    "https://github.com/test/repo/releases/download/v2.5.0/agyconnect-linux-arm64.tar.gz",
				SHA256: strings.Repeat("a", 64),
				Format: "tar_gz",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, m)
	_ = raw
	_ = sig
	if _, err := SelectArtifact(&m, "v2.0.0", ChannelStable, "linux", "arm", false); err == nil {
		t.Fatal("expected linux/arm64 NOT to match linux/arm")
	}
	if _, err := SelectArtifact(&m, "v2.0.0", ChannelStable, "linux", "arm64", false); err != nil {
		t.Fatalf("expected linux/arm64 to match: %v", err)
	}
}

func TestInstallStagedOrDownload_RejectsTamperedSHA256(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	dir := stageDir(paths)
	_ = os.MkdirAll(dir, 0o755)
	stagedBin := filepath.Join(dir, "agyconnect")
	_ = os.WriteFile(stagedBin, []byte("tampered-binary"), 0o755)
	manifest := StageManifest{
		Version:      "v9.9.9",
		AssetURL:     "http://127.0.0.1:1/missing",
		BinarySHA256: strings.Repeat("0", 64),
		StagedPath:   stagedBin,
	}
	raw, _ := json.Marshal(manifest)
	_ = os.WriteFile(filepath.Join(dir, "staged_update.json"), raw, 0o600)

	targetExe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(targetExe, []byte("original-binary"), 0o755)

	err := InstallStagedOrDownload(context.Background(), paths, ApplyOptions{
		CurrentExe: targetExe,
		AssetURL:   "http://127.0.0.1:1/missing",
	}, "v9.9.9")
	if err == nil {
		t.Fatal("expected tampered staged binary to be rejected")
	}
	got, _ := os.ReadFile(targetExe)
	if string(got) != "original-binary" {
		t.Fatalf("original binary was overwritten despite SHA-256 mismatch: %q", string(got))
	}
}

func TestApplyBinaryUpdate_RequiresChecksumURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("UNVERIFIED_BIN"))
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(exePath, []byte("ORIG"), 0o755)

	err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		AssetURL:   srv.URL + "/bin",
		CurrentExe: exePath,
	})
	if err == nil {
		t.Fatal("expected ApplyBinaryUpdate without ChecksumURL to fail")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "ORIG" {
		t.Fatalf("original binary was modified: %q", got)
	}
}

func TestGetStagedUpdate_RejectsPathOutsideStageDir(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	dir := stageDir(paths)
	_ = os.MkdirAll(dir, 0o755)

	outsideFile := filepath.Join(t.TempDir(), "outside-bin")
	_ = os.WriteFile(outsideFile, []byte("evil"), 0o755)

	manifest := StageManifest{
		Version:      "v9.9.9",
		AssetURL:     "https://example.com/bin",
		BinarySHA256: strings.Repeat("a", 64),
		StagedPath:   outsideFile,
	}
	raw, _ := json.Marshal(manifest)
	_ = os.WriteFile(filepath.Join(dir, "staged_update.json"), raw, 0o600)

	if _, ok := GetStagedUpdate(paths, "v9.9.9"); ok {
		t.Fatal("expected GetStagedUpdate to reject StagedPath outside stageDir")
	}
}

func TestApplyVerifiedBinary_PreservesPOSIXPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission test")
	}
	exePath := filepath.Join(t.TempDir(), "agyconnect")
	if err := os.WriteFile(exePath, []byte("OLD"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applyVerifiedBinaryLocked(context.Background(), ApplyOptions{
		CurrentExe: exePath,
	}, "v2.1.0", testBinaryPayload(runtime.GOOS, "NEW"), ""); err != nil {
		t.Fatalf("applyVerifiedBinaryLocked error: %v", err)
	}
	st, err := os.Stat(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("expected mode 0700 to be preserved, got %#o", st.Mode().Perm())
	}
}
