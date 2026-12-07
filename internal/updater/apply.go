package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

func safeArchiveTargetPath(cleanDest, prefix, entryName string) (string, error) {
	if strings.Contains(entryName, "..") || filepath.IsAbs(entryName) {
		return "", fmt.Errorf("archive path traversal blocked: %q", entryName)
	}
	cleanName := filepath.Clean(entryName)
	if filepath.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive path traversal blocked: %q", entryName)
	}
	target := filepath.Join(cleanDest, cleanName)
	rel, err := filepath.Rel(cleanDest, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive path traversal blocked: %q", entryName)
	}
	if target != cleanDest && !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("archive path traversal blocked: %q", entryName)
	}
	return target, nil
}

// SafeExtractZip extracts zipBytes into destDir while strictly blocking Zip Slip path traversal.
func SafeExtractZip(zipBytes []byte, destDir string) error {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cleanDest, 0o755); err != nil {
		return err
	}
	prefix := cleanDest + string(filepath.Separator)

	for _, f := range zr.File {
		target, err := safeArchiveTargetPath(cleanDest, prefix, f.Name)
		if err != nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("zip symlink blocked: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if target == cleanDest {
			return fmt.Errorf("invalid zip file entry: %q", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, rErr := readAllLimit(rc, 200*1024*1024)
		_ = rc.Close()
		if rErr != nil {
			return rErr
		}
		if err := config.AtomicWriteFile(target, data, f.Mode()|0o644); err != nil {
			return err
		}
	}
	return nil
}

// VerifySHA256 verifies data against a checksums.txt file for filename.
func VerifySHA256(data []byte, checksumContent string, filename string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])

	var want string
	for _, line := range strings.Split(checksumContent, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			name := strings.TrimPrefix(fields[1], "*")
			if filename == "" || filepath.Base(name) == filepath.Base(filename) {
				want = strings.ToLower(fields[0])
				break
			}
		} else if len(fields) == 1 && len(fields[0]) == 64 && filename == "" {
			want = strings.ToLower(fields[0])
			break
		}
	}
	if want == "" {
		return fmt.Errorf("checksum entry for %q not found", filename)
	}
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("sha256 mismatch for %q: got %s, want %s", filename, got, want)
	}
	return nil
}

// CleanupOldBinary removes any leftover .old binary (from Windows in-place updates)
// and stale .agy-update-* temp files in the executable's directory.
func CleanupOldBinary(exePath string) {
	if exePath == "" {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	_ = os.Remove(exePath + ".old")
	dir := filepath.Dir(exePath)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), ".agy-update-") {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// StageManifest records a background-downloaded, verified update ready for instant install.
type StageManifest struct {
	Version      string `json:"version"`
	AssetURL     string `json:"asset_url"`
	AssetName    string `json:"asset_name,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	StagedPath   string `json:"staged_path"`
	StagedAt     string `json:"staged_at"`
}

func stageDir(paths *config.Paths) string {
	if paths == nil || paths.BaseDir == "" {
		return ""
	}
	return filepath.Join(paths.BaseDir, "staged_update")
}

// GetStagedUpdate returns the staged manifest if a ready-to-install binary exists for version.
func GetStagedUpdate(paths *config.Paths, version string) (*StageManifest, bool) {
	dir := stageDir(paths)
	if dir == "" {
		return nil, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "staged_update.json"))
	if err != nil {
		return nil, false
	}
	var m StageManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.StagedPath == "" {
		return nil, false
	}
	if version != "" && m.Version != version {
		return nil, false
	}
	if st, err := os.Stat(m.StagedPath); err != nil || st.IsDir() || st.Size() == 0 {
		return nil, false
	}
	return &m, true
}

// StageUpdate downloads, verifies, and extracts an update into BaseDir/staged_update
// so it can be installed immediately when the user clicks Install.
func StageUpdate(ctx context.Context, paths *config.Paths, info UpdateInfo, proxy *netutil.ProxyConfig) (StageManifest, error) {
	if paths == nil || paths.BaseDir == "" {
		return StageManifest{}, fmt.Errorf("paths not configured for staging")
	}
	if info.AssetURL == "" {
		return StageManifest{}, fmt.Errorf("StageUpdate requires AssetURL")
	}
	if existing, ok := GetStagedUpdate(paths, info.Latest); ok && existing.AssetURL == info.AssetURL {
		return *existing, nil
	}

	binName := "agyconnect"
	if runtime.GOOS == "windows" {
		binName = "agyconnect.exe"
	}
	newBin, err := downloadAndVerifyAsset(ctx, ApplyOptions{
		AssetURL:    info.AssetURL,
		ChecksumURL: info.ChecksumURL,
		AssetName:   info.AssetName,
		CurrentExe:  binName,
		Proxy:       proxy,
	})
	if err != nil {
		return StageManifest{}, err
	}

	dir := stageDir(paths)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return StageManifest{}, err
	}
	stagedBin := filepath.Join(dir, binName)
	if err := config.AtomicWriteFile(stagedBin, newBin, 0o755); err != nil {
		return StageManifest{}, err
	}
	sum := sha256.Sum256(newBin)
	manifest := StageManifest{
		Version:      info.Latest,
		AssetURL:     info.AssetURL,
		AssetName:    info.AssetName,
		BinarySHA256: hex.EncodeToString(sum[:]),
		StagedPath:   stagedBin,
		StagedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return StageManifest{}, err
	}
	if err := config.AtomicWriteFile(filepath.Join(dir, "staged_update.json"), data, 0o600); err != nil {
		return StageManifest{}, err
	}
	return manifest, nil
}

// InstallStagedOrDownload installs a previously staged binary if available for version,
// or falls back to downloading and installing directly.
func InstallStagedOrDownload(ctx context.Context, paths *config.Paths, opts ApplyOptions, version string) error {
	if opts.CurrentExe == "" {
		return fmt.Errorf("InstallStagedOrDownload requires CurrentExe")
	}
	if m, ok := GetStagedUpdate(paths, version); ok && (opts.AssetURL == "" || m.AssetURL == opts.AssetURL) && m.BinarySHA256 != "" {
		newBin, err := os.ReadFile(m.StagedPath)
		if err == nil && len(newBin) > 0 {
			sum := sha256.Sum256(newBin)
			if strings.EqualFold(hex.EncodeToString(sum[:]), m.BinarySHA256) {
				targetExe := opts.CurrentExe
				if resolved, rErr := filepath.EvalSymlinks(targetExe); rErr == nil {
					targetExe = resolved
				}
				if err := replaceExecutable(targetExe, newBin); err != nil {
					return err
				}
				if dir := stageDir(paths); dir != "" {
					_ = os.RemoveAll(dir)
				}
				return nil
			}
		}
	}
	if err := ApplyBinaryUpdate(ctx, opts); err != nil {
		return err
	}
	if dir := stageDir(paths); dir != "" {
		_ = os.RemoveAll(dir)
	}
	return nil
}

// SafeExtractTarGz extracts a .tar.gz archive into destDir while blocking path traversal and symlinks.
func SafeExtractTarGz(targzBytes []byte, destDir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(targzBytes))
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cleanDest, 0o755); err != nil {
		return err
	}
	prefix := cleanDest + string(filepath.Separator)

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		target, err := safeArchiveTargetPath(cleanDest, prefix, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if target == cleanDest {
				return fmt.Errorf("invalid tar file entry: %q", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			data, err := readAllLimit(tr, 200*1024*1024)
			if err != nil {
				return err
			}
			if err := config.AtomicWriteFile(target, data, os.FileMode(hdr.Mode)|0o644); err != nil {
				return err
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("tar symlink/hardlink blocked: %q", hdr.Name)
		}
	}
	return nil
}

func downloadAndVerifyAsset(ctx context.Context, opts ApplyOptions) ([]byte, error) {
	client := netutil.NewHTTPClient(opts.Proxy, 120*time.Second, nil)
	defer client.CloseIdleConnections()

	assetBytes, err := fetchURLBytes(ctx, client, opts.AssetURL, 200*1024*1024)
	if err != nil {
		return nil, fmt.Errorf("download update asset: %w", err)
	}

	if opts.ChecksumURL != "" {
		csBytes, err := fetchURLBytes(ctx, client, opts.ChecksumURL, 1024*1024)
		if err != nil {
			return nil, fmt.Errorf("download checksums: %w", err)
		}
		name := opts.AssetName
		if name == "" {
			name = filepath.Base(opts.AssetURL)
		}
		if err := VerifySHA256(assetBytes, string(csBytes), name); err != nil {
			return nil, err
		}
	}

	newBin := assetBytes
	lowerName := strings.ToLower(opts.AssetName)
	lowerURL := strings.ToLower(opts.AssetURL)
	isZip := strings.HasSuffix(lowerName, ".zip") || strings.HasSuffix(lowerURL, ".zip")
	isTarGz := strings.HasSuffix(lowerName, ".tar.gz") || strings.HasSuffix(lowerURL, ".tar.gz") || strings.HasSuffix(lowerName, ".tgz") || strings.HasSuffix(lowerURL, ".tgz")
	if isZip || isTarGz {
		tmpDir, err := os.MkdirTemp("", "agy-upd-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmpDir)
		if isZip {
			if err := SafeExtractZip(assetBytes, tmpDir); err != nil {
				return nil, err
			}
		} else {
			if err := SafeExtractTarGz(assetBytes, tmpDir); err != nil {
				return nil, err
			}
		}
		binName := filepath.Base(opts.CurrentExe)
		extracted, err := findExtractedBinary(tmpDir, binName)
		if err != nil {
			return nil, err
		}
		newBin, err = os.ReadFile(extracted)
		if err != nil {
			return nil, err
		}
	}
	return newBin, nil
}

func replaceExecutable(targetExe string, newBin []byte) error {
	dir := filepath.Dir(targetExe)
	tmpFile, err := os.CreateTemp(dir, ".agy-update-*")
	if err != nil {
		return fmt.Errorf("create temp update file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(newBin); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Chmod(0o755); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if runtime.GOOS == "windows" {
		oldPath := targetExe + ".old"
		_ = os.Remove(oldPath)
		if _, err := os.Stat(targetExe); err == nil {
			if err := os.Rename(targetExe, oldPath); err != nil {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("rename current exe to .old: %w", err)
			}
		}
		if err := os.Rename(tmpPath, targetExe); err != nil {
			_ = os.Rename(oldPath, targetExe)
			_ = os.Remove(tmpPath)
			return fmt.Errorf("move new exe into place: %w", err)
		}
		return nil
	}

	if err := os.Rename(tmpPath, targetExe); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace binary: %w", err)
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("xattr", "-d", "com.apple.quarantine", targetExe).Run()
		_ = exec.Command("codesign", "--force", "--sign", "-", targetExe).Run()
	}
	return nil
}

// ApplyBinaryUpdate downloads, verifies SHA-256, extracts if zipped, and replaces CurrentExe.
func ApplyBinaryUpdate(ctx context.Context, opts ApplyOptions) error {
	if opts.AssetURL == "" || opts.CurrentExe == "" {
		return fmt.Errorf("ApplyBinaryUpdate requires AssetURL and CurrentExe")
	}
	targetExe := opts.CurrentExe
	if resolved, err := filepath.EvalSymlinks(targetExe); err == nil {
		targetExe = resolved
	}
	newBin, err := downloadAndVerifyAsset(ctx, ApplyOptions{
		AssetURL:    opts.AssetURL,
		ChecksumURL: opts.ChecksumURL,
		AssetName:   opts.AssetName,
		CurrentExe:  targetExe,
		Proxy:       opts.Proxy,
	})
	if err != nil {
		return err
	}
	return replaceExecutable(targetExe, newBin)
}

func readAllLimit(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("payload exceeds %d bytes", limit)
	}
	return b, nil
}

func fetchURLBytes(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return readAllLimit(resp.Body, limit)
}

func isNonExecutableExt(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".txt", ".md", ".sha256", ".json", ".sig", ".pem", ".log", ".yml", ".yaml"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func findExtractedBinary(dir, wantName string) (string, error) {
	var exactMatch, fallbackMatch string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		if isNonExecutableExt(name) {
			return nil
		}
		if strings.EqualFold(name, wantName) {
			exactMatch = path
			return io.EOF
		}
		if fallbackMatch == "" && strings.HasPrefix(strings.ToLower(name), "agyconnect") {
			fallbackMatch = path
		}
		return nil
	})
	if exactMatch != "" {
		return exactMatch, nil
	}
	if fallbackMatch != "" {
		return fallbackMatch, nil
	}
	return "", fmt.Errorf("binary %q not found in archive", wantName)
}
