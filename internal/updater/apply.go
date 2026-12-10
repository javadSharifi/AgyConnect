package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

func safeArchiveTargetPath(cleanDest, prefix, entryName string) (string, error) {
	if strings.Contains(entryName, "..") || strings.Contains(entryName, "\\") || filepath.IsAbs(entryName) || filepath.VolumeName(entryName) != "" || strings.HasPrefix(entryName, "/") {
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

// SafeExtractZip extracts zipBytes into destDir while strictly blocking Zip Slip path traversal and symlinks.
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

	var totalExtracted int64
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
		totalExtracted += int64(len(data))
		if totalExtracted > MaxExtractedArchiveSize {
			return fmt.Errorf("extracted zip exceeds %d bytes", MaxExtractedArchiveSize)
		}
		perm := f.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		if err := config.AtomicWriteFile(target, data, perm|0o600); err != nil {
			return err
		}
	}
	return nil
}

// VerifySHA256 verifies data against a checksums.txt file for filename.
func VerifySHA256(data []byte, checksumContent string, filename string) error {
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
	if err := VerifyBytesSHA256(data, want); err != nil {
		return fmt.Errorf("sha256 mismatch for %q: %w", filename, err)
	}
	return nil
}

// CleanupOldBinary removes any leftover .old binary/bundle and stale .agy-update-* temp files.
func CleanupOldBinary(exePath string) {
	if exePath == "" {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	_ = os.Remove(exePath + ".old")
	if bundleDir, ok := DetectMacAppBundle(exePath); ok {
		_ = os.RemoveAll(bundleDir + ".old")
	}
	dir := filepath.Dir(exePath)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), ".agy-update-") {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// StageManifest records a background-downloaded, cryptographically verified update ready for install.
type StageManifest struct {
	Version      string `json:"version"`
	AssetURL     string `json:"asset_url"`
	AssetName    string `json:"asset_name,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	StagedPath   string `json:"staged_path"`
	StagedAt     string `json:"staged_at"`
	ManifestRaw  []byte `json:"manifest_raw,omitempty"`
	ManifestSig  string `json:"manifest_sig,omitempty"`
}

func stageDir(paths *config.Paths) string {
	if paths == nil || paths.BaseDir == "" {
		return ""
	}
	return filepath.Join(paths.BaseDir, "staged_update")
}

// GetStagedUpdate returns the staged manifest if a valid, contained binary exists for version.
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
	safePath, err := SafeStagedPath(paths, m.StagedPath)
	if err != nil {
		return nil, false
	}
	m.StagedPath = safePath
	if st, err := os.Stat(m.StagedPath); err != nil || st.IsDir() || st.Size() == 0 {
		return nil, false
	}
	return &m, true
}

// StageUpdate downloads, verifies Ed25519 signature, SHA-256, and magic header, and stages into BaseDir/staged_update.
func StageUpdate(ctx context.Context, paths *config.Paths, info UpdateInfo, proxy *netutil.ProxyConfig) (StageManifest, error) {
	return stageUpdateWithOptions(ctx, paths, info, proxy, nil, nil, false, nil)
}

// StageUpdateWithKeys is like StageUpdate but verifies the manifest against the supplied Ed25519 public keys.
func StageUpdateWithKeys(ctx context.Context, paths *config.Paths, info UpdateInfo, proxy *netutil.ProxyConfig, pubKeys []ed25519.PublicKey) (StageManifest, error) {
	return stageUpdateWithOptions(ctx, paths, info, proxy, pubKeys, nil, false, nil)
}

// StageUpdateWithProgress is like StageUpdateWithKeys and reports stage/byte progress via progressFn.
func StageUpdateWithProgress(
	ctx context.Context,
	paths *config.Paths,
	info UpdateInfo,
	proxy *netutil.ProxyConfig,
	pubKeys []ed25519.PublicKey,
	progressFn func(stage string, downloaded, total int64),
) (StageManifest, error) {
	return stageUpdateWithOptions(ctx, paths, info, proxy, pubKeys, nil, false, progressFn)
}

func stageUpdateWithOptions(
	ctx context.Context,
	paths *config.Paths,
	info UpdateInfo,
	proxy *netutil.ProxyConfig,
	pubKeys []ed25519.PublicKey,
	allowedHosts map[string]bool,
	allowHTTPForTest bool,
	progressFn func(stage string, downloaded, total int64),
) (StageManifest, error) {
	if paths == nil || paths.BaseDir == "" {
		return StageManifest{}, fmt.Errorf("paths not configured for staging")
	}
	unlock, err := AcquireUpdateLock(ctx, paths.BaseDir, true)
	if err != nil {
		return StageManifest{}, err
	}
	defer unlock()

	if len(pubKeys) == 0 {
		pubKeys = DefaultReleasePublicKeys()
	}
	if len(info.ManifestRaw) == 0 || info.ManifestSig == "" {
		return StageManifest{}, ErrInvalidSignature
	}
	manifest, err := VerifyManifest(info.ManifestRaw, info.ManifestSig, pubKeys...)
	if err != nil {
		return StageManifest{}, err
	}
	channel := info.Channel
	if channel == "" {
		channel = ChannelStable
	}
	cur := info.Current
	if cur == "" {
		cur = config.Version
	}
	art, err := SelectArtifact(manifest, cur, channel, runtime.GOOS, runtime.GOARCH, false)
	if err != nil {
		return StageManifest{}, err
	}
	if info.AssetURL != "" && info.AssetURL != art.URL {
		return StageManifest{}, fmt.Errorf("asset_url does not match signed manifest")
	}

	if existing, ok := GetStagedUpdate(paths, manifest.Version); ok && existing.AssetURL == art.URL {
		if _, _, vErr := readVerifiedStagedBinary(paths, manifest.Version, art.URL, pubKeys); vErr == nil {
			return *existing, nil
		}
	}

	binName := "agyconnect"
	if runtime.GOOS == "windows" {
		binName = "agyconnect.exe"
	}
	newBin, _, err := downloadAndVerifyAsset(ctx, ApplyOptions{
		AssetURL:          art.URL,
		AssetName:         filepath.Base(art.URL),
		CurrentExe:        binName,
		ExpectedSHA256:    art.SHA256,
		ExpectedSizeBytes: art.SizeBytes,
		Format:            art.Format,
		Proxy:             proxy,
		AllowedHosts:      allowedHosts,
		ProgressFn:        progressFn,
		allowHTTPForTest:  allowHTTPForTest,
	})
	if err != nil {
		return StageManifest{}, err
	}
	if progressFn != nil {
		progressFn("staging", int64(len(newBin)), int64(len(newBin)))
	}
	if err := VerifyMagicHeader(newBin, runtime.GOOS); err != nil {
		return StageManifest{}, fmt.Errorf("staged binary header check failed: %w", err)
	}

	dir := stageDir(paths)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return StageManifest{}, err
	}
	stagedBin := filepath.Join(dir, binName)
	if err := config.AtomicWriteFile(stagedBin, newBin, 0o700); err != nil {
		return StageManifest{}, err
	}
	sum := sha256.Sum256(newBin)
	sm := StageManifest{
		Version:      manifest.Version,
		AssetURL:     art.URL,
		AssetName:    filepath.Base(art.URL),
		BinarySHA256: hex.EncodeToString(sum[:]),
		StagedPath:   stagedBin,
		StagedAt:     time.Now().UTC().Format(time.RFC3339),
		ManifestRaw:  info.ManifestRaw,
		ManifestSig:  info.ManifestSig,
	}
	data, err := json.MarshalIndent(sm, "", "  ")
	if err != nil {
		return StageManifest{}, err
	}
	if err := config.AtomicWriteFile(filepath.Join(dir, "staged_update.json"), data, 0o600); err != nil {
		return StageManifest{}, err
	}
	return sm, nil
}

// InstallStagedOrDownload installs a previously staged, signed, and verified binary for version,
// or downloads and verifies from the signed manifest.
func InstallStagedOrDownload(ctx context.Context, paths *config.Paths, opts ApplyOptions, version string) error {
	if opts.CurrentExe == "" {
		return fmt.Errorf("InstallStagedOrDownload requires CurrentExe")
	}
	opts.Paths = paths
	if opts.TargetVersion == "" {
		opts.TargetVersion = version
	}
	var baseDir string
	if paths != nil {
		baseDir = paths.BaseDir
	}
	unlock, err := AcquireUpdateLock(ctx, baseDir, true)
	if err != nil {
		return err
	}
	defer unlock()

	pubKeys := opts.PublicKeys
	if len(pubKeys) == 0 {
		pubKeys = DefaultReleasePublicKeys()
	}

	if paths != nil {
		if newBin, sm, err := readVerifiedStagedBinary(paths, opts.TargetVersion, opts.AssetURL, pubKeys); err == nil {
			if err := applyVerifiedBinaryLocked(ctx, opts, sm.Version, newBin, ""); err != nil {
				return err
			}
			if dir := stageDir(paths); dir != "" {
				_ = os.RemoveAll(dir)
			}
			return nil
		}
	}

	if err := applyBinaryUpdateLocked(ctx, opts, pubKeys); err != nil {
		return err
	}
	if dir := stageDir(paths); dir != "" {
		_ = os.RemoveAll(dir)
	}
	return nil
}

// ApplyBinaryUpdate acquires .update.lock, verifies the signed manifest, downloads and verifies
// the binary (SHA-256 + magic header), runs optional pre-swap self-test, and swaps atomically.
func ApplyBinaryUpdate(ctx context.Context, opts ApplyOptions) error {
	if opts.CurrentExe == "" {
		return fmt.Errorf("ApplyBinaryUpdate requires CurrentExe")
	}
	var baseDir string
	if opts.Paths != nil {
		baseDir = opts.Paths.BaseDir
	}
	unlock, err := AcquireUpdateLock(ctx, baseDir, true)
	if err != nil {
		return err
	}
	defer unlock()

	pubKeys := opts.PublicKeys
	if len(pubKeys) == 0 {
		pubKeys = DefaultReleasePublicKeys()
	}
	return applyBinaryUpdateLocked(ctx, opts, pubKeys)
}

func applyBinaryUpdateLocked(ctx context.Context, opts ApplyOptions, pubKeys []ed25519.PublicKey) error {
	if len(opts.ManifestRaw) == 0 || opts.ManifestSig == "" {
		return ErrInvalidSignature
	}
	manifest, err := VerifyManifest(opts.ManifestRaw, opts.ManifestSig, pubKeys...)
	if err != nil {
		return err
	}
	cur := config.Version
	channel := opts.Channel
	if channel == "" {
		channel = ChannelStable
	}
	art, err := SelectArtifact(manifest, cur, channel, runtime.GOOS, runtime.GOARCH, false)
	if err != nil {
		return err
	}
	if opts.AssetURL != "" && opts.AssetURL != art.URL {
		return fmt.Errorf("asset_url does not match signed manifest")
	}
	opts.AssetURL = art.URL
	opts.ExpectedSHA256 = art.SHA256
	if opts.ExpectedSizeBytes == 0 {
		opts.ExpectedSizeBytes = art.SizeBytes
	}
	if opts.Format == "" {
		opts.Format = art.Format
	}

	newBin, extractedDir, err := downloadAndVerifyAsset(ctx, opts)
	if extractedDir != "" {
		defer os.RemoveAll(extractedDir)
	}
	if err != nil {
		return err
	}
	return applyVerifiedBinaryLocked(ctx, opts, manifest.Version, newBin, extractedDir)
}

func applyVerifiedBinaryLocked(ctx context.Context, opts ApplyOptions, targetVersion string, newBin []byte, extractedDir string) error {
	if err := VerifyMagicHeader(newBin, runtime.GOOS); err != nil {
		return fmt.Errorf("binary magic header verification failed: %w", err)
	}

	targetExe := opts.CurrentExe
	if resolved, err := filepath.EvalSymlinks(targetExe); err == nil {
		targetExe = resolved
	}

	// Pre-swap self-test on a temporary copy in target directory (also checks directory writability)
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
	perm := os.FileMode(0o755)
	if st, statErr := os.Stat(targetExe); statErr == nil && st.Mode().Perm() != 0 {
		perm = st.Mode().Perm()
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if opts.SelfTestFn != nil {
		if err := opts.SelfTestFn(ctx, tmpPath, targetVersion); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
	} else if opts.RunSelfTest {
		if err := RunPreSwapSelfTest(ctx, tmpPath, targetVersion); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
	}

	if opts.ProgressFn != nil {
		opts.ProgressFn("applying", 0, 0)
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	// Handle macOS .app bundle update if running inside <Name>.app/Contents/MacOS/
	if bundleDir, isBundle := DetectMacAppBundle(targetExe); isBundle && extractedDir != "" {
		if appPath, err := findExtractedAppBundle(extractedDir); err == nil {
			_ = os.Remove(tmpPath)
			backupBundle := bundleDir + ".old"
			_ = writeTx(opts.Paths, UpdateTransaction{
				State:           txStateApplying,
				PreviousVersion: config.Version,
				TargetVersion:   targetVersion,
				TargetExe:       bundleDir,
				BackupPath:      backupBundle,
				StartedAt:       time.Now().UTC().Format(time.RFC3339),
			})
			if err := replaceMacAppBundle(bundleDir, appPath); err != nil {
				_ = writeTx(opts.Paths, UpdateTransaction{
					State:     txStateRolledBack,
					TargetExe: bundleDir,
					Error:     err.Error(),
				})
				return err
			}
			if opts.PostSwapFn != nil {
				if err := opts.PostSwapFn(ctx, bundleDir); err != nil {
					if rbErr := RollbackBinary(bundleDir, backupBundle); rbErr != nil {
						_ = writeTx(opts.Paths, UpdateTransaction{
							State:     txStateRolledBack,
							TargetExe: bundleDir,
							Error:     fmt.Sprintf("post-swap failed (%v) and rollback failed (%v)", err, rbErr),
						})
						return fmt.Errorf("post-swap failed (%v) and rollback failed (%w)", err, rbErr)
					}
					_ = writeTx(opts.Paths, UpdateTransaction{
						State:     txStateRolledBack,
						TargetExe: bundleDir,
						Error:     err.Error(),
					})
					return fmt.Errorf("post-swap verification failed; rolled back: %w", err)
				}
			}
			_ = writeTx(opts.Paths, UpdateTransaction{
				State:           txStatePendingCommit,
				PreviousVersion: config.Version,
				TargetVersion:   targetVersion,
				TargetExe:       bundleDir,
				BackupPath:      backupBundle,
				StartedAt:       time.Now().UTC().Format(time.RFC3339),
			})
			return nil
		}
	}

	backupPath := targetExe + ".old"
	_ = writeTx(opts.Paths, UpdateTransaction{
		State:           txStateApplying,
		PreviousVersion: config.Version,
		TargetVersion:   targetVersion,
		TargetExe:       targetExe,
		BackupPath:      backupPath,
		StartedAt:       time.Now().UTC().Format(time.RFC3339),
	})

	if err := swapExecutableWithBackup(targetExe, tmpPath, backupPath); err != nil {
		_ = writeTx(opts.Paths, UpdateTransaction{
			State:     txStateRolledBack,
			TargetExe: targetExe,
			Error:     err.Error(),
		})
		return err
	}

	if runtime.GOOS == "darwin" {
		if err := defaultMacXattrRemove(targetExe); err != nil {
			_ = RollbackBinary(targetExe, backupPath)
			_ = writeTx(opts.Paths, UpdateTransaction{State: txStateRolledBack, TargetExe: targetExe, Error: err.Error()})
			return err
		}
		signTarget, deep := targetExe, false
		if bundleDir, isBundle := DetectMacAppBundle(targetExe); isBundle {
			signTarget, deep = bundleDir, true
		}
		if err := defaultMacCodesign(signTarget, deep); err != nil {
			_ = RollbackBinary(targetExe, backupPath)
			_ = writeTx(opts.Paths, UpdateTransaction{State: txStateRolledBack, TargetExe: targetExe, Error: err.Error()})
			return err
		}
	}

	if opts.PostSwapFn != nil {
		if err := opts.PostSwapFn(ctx, targetExe); err != nil {
			if rbErr := RollbackBinary(targetExe, backupPath); rbErr != nil {
				_ = writeTx(opts.Paths, UpdateTransaction{
					State:     txStateRolledBack,
					TargetExe: targetExe,
					Error:     fmt.Sprintf("post-swap failed (%v) and rollback failed (%v)", err, rbErr),
				})
				return fmt.Errorf("post-swap failed (%v) and rollback failed (%w)", err, rbErr)
			}
			_ = writeTx(opts.Paths, UpdateTransaction{
				State:     txStateRolledBack,
				TargetExe: targetExe,
				Error:     err.Error(),
			})
			return fmt.Errorf("post-swap verification failed; rolled back: %w", err)
		}
	}

	_ = writeTx(opts.Paths, UpdateTransaction{
		State:           txStatePendingCommit,
		PreviousVersion: config.Version,
		TargetVersion:   targetVersion,
		TargetExe:       targetExe,
		BackupPath:      backupPath,
		StartedAt:       time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

func swapExecutableWithBackup(targetExe, tmpPath, backupPath string) error {
	_ = os.Remove(backupPath)
	if _, err := os.Stat(targetExe); err == nil {
		if err := os.Rename(targetExe, backupPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("backup current exe to .old: %w", err)
		}
	}
	if err := os.Rename(tmpPath, targetExe); err != nil {
		_ = os.Rename(backupPath, targetExe)
		_ = os.Remove(tmpPath)
		return fmt.Errorf("move new exe into place: %w", err)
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
	var totalExtracted int64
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
			totalExtracted += int64(len(data))
			if totalExtracted > MaxExtractedArchiveSize {
				return fmt.Errorf("extracted tar exceeds %d bytes", MaxExtractedArchiveSize)
			}
			perm := os.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o644
			}
			if err := config.AtomicWriteFile(target, data, perm|0o600); err != nil {
				return err
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("tar symlink/hardlink blocked: %q", hdr.Name)
		}
	}
	return nil
}

func downloadAndVerifyAsset(ctx context.Context, opts ApplyOptions) ([]byte, string, error) {
	if !opts.allowHTTPForTest {
		allowed := opts.AllowedHosts
		if len(allowed) == 0 {
			allowed = DefaultAllowedHosts()
		}
		if err := ValidateDownloadURL(opts.AssetURL, allowed); err != nil {
			return nil, "", err
		}
		if opts.ChecksumURL != "" {
			if err := ValidateDownloadURL(opts.ChecksumURL, allowed); err != nil {
				return nil, "", err
			}
		}
	}
	client := netutil.NewHTTPClient(opts.Proxy, 120*time.Second, nil)
	if !opts.allowHTTPForTest {
		allowed := opts.AllowedHosts
		if len(allowed) == 0 {
			allowed = DefaultAllowedHosts()
		}
		client.CheckRedirect = NewRedirectValidator(allowed)
	}
	defer client.CloseIdleConnections()

	limit := int64(MaxArtifactBytes)
	if opts.ExpectedSizeBytes > 0 && opts.ExpectedSizeBytes < limit {
		limit = opts.ExpectedSizeBytes
	}
	assetBytes, err := fetchURLBytesWithProgress(ctx, client, opts.AssetURL, limit, opts.ExpectedSizeBytes, opts.ProgressFn)
	if err != nil {
		return nil, "", fmt.Errorf("download update asset: %w", err)
	}
	if opts.ExpectedSizeBytes > 0 && int64(len(assetBytes)) != opts.ExpectedSizeBytes {
		return nil, "", fmt.Errorf("asset size mismatch: got %d, want %d", len(assetBytes), opts.ExpectedSizeBytes)
	}
	if opts.ExpectedSHA256 != "" {
		if err := VerifyBytesSHA256(assetBytes, opts.ExpectedSHA256); err != nil {
			return nil, "", err
		}
	} else if opts.ChecksumURL != "" {
		csBytes, err := fetchURLBytes(ctx, client, opts.ChecksumURL, 1024*1024)
		if err != nil {
			return nil, "", fmt.Errorf("download checksums: %w", err)
		}
		name := opts.AssetName
		if name == "" {
			name = filepath.Base(opts.AssetURL)
		}
		if err := VerifySHA256(assetBytes, string(csBytes), name); err != nil {
			return nil, "", err
		}
	} else {
		return nil, "", fmt.Errorf("%w: missing expected sha256", ErrChecksumMismatch)
	}

	newBin := assetBytes
	lowerName := strings.ToLower(opts.AssetName)
	lowerURL := strings.ToLower(opts.AssetURL)
	isZip := opts.Format == "app_zip" || strings.HasSuffix(lowerName, ".zip") || strings.HasSuffix(lowerURL, ".zip")
	isTarGz := opts.Format == "tar_gz" || strings.HasSuffix(lowerName, ".tar.gz") || strings.HasSuffix(lowerURL, ".tar.gz") || strings.HasSuffix(lowerName, ".tgz") || strings.HasSuffix(lowerURL, ".tgz")
	if isZip || isTarGz {
		tmpDir, err := os.MkdirTemp("", "agy-upd-*")
		if err != nil {
			return nil, "", err
		}
		if isZip {
			if err := SafeExtractZip(assetBytes, tmpDir); err != nil {
				_ = os.RemoveAll(tmpDir)
				return nil, "", err
			}
		} else {
			if err := SafeExtractTarGz(assetBytes, tmpDir); err != nil {
				_ = os.RemoveAll(tmpDir)
				return nil, "", err
			}
		}
		binName := filepath.Base(opts.CurrentExe)
		if binName == "" || binName == "." {
			binName = "agyconnect"
		}
		extracted, err := findExtractedBinary(tmpDir, binName)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, "", err
		}
		newBin, err = os.ReadFile(extracted)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, "", err
		}
		return newBin, tmpDir, nil
	}
	return newBin, "", nil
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
	return fetchURLBytesWithProgress(ctx, client, rawURL, limit, 0, nil)
}

func fetchURLBytesWithProgress(ctx context.Context, client *http.Client, rawURL string, limit, expectedTotal int64, progressFn func(stage string, downloaded, total int64)) ([]byte, error) {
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
	total := expectedTotal
	if total <= 0 && resp.ContentLength > 0 {
		total = resp.ContentLength
	}
	if progressFn == nil {
		return readAllLimit(resp.Body, limit)
	}
	progressFn("downloading", 0, total)
	pr := &progressReader{r: resp.Body, total: total, fn: progressFn}
	return readAllLimit(pr, limit)
}

type progressReader struct {
	r          io.Reader
	downloaded int64
	total      int64
	fn         func(stage string, downloaded, total int64)
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.downloaded += int64(n)
		p.fn("downloading", p.downloaded, p.total)
	}
	return n, err
}

func isNonExecutableExt(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".txt", ".md", ".sha256", ".json", ".sig", ".pem", ".log", ".yml", ".yaml", ".plist", ".icns", ".png"} {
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
		if strings.EqualFold(name, wantName) {
			exactMatch = path
			return filepath.SkipAll
		}
		if !isNonExecutableExt(name) && fallbackMatch == "" && (strings.HasPrefix(strings.ToLower(name), "agyconnect")) {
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
	return "", fmt.Errorf("extracted archive does not contain %s", wantName)
}
