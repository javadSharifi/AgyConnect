package checker

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

const (
	// DefaultXrayVersion is the pinned Xray-core release version downloaded automatically.
	DefaultXrayVersion = "v26.12.22"
	defaultXrayBaseURL = "https://github.com/XTLS/Xray-core/releases/download/" + DefaultXrayVersion
)

// PinnedXraySHA256 holds the verified SHA-256 digests for DefaultXrayVersion release archives.
var PinnedXraySHA256 = map[string]string{
	"Xray-linux-64.zip":          "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
	"Xray-linux-arm64-v8a.zip":   "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
	"Xray-macos-64.zip":          "feb840618e02b5df981a920f19b00222c5ff939dfde8e56ac2f7b2cf5a91e6da",
	"Xray-macos-arm64-v8a.zip":   "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d",
	"Xray-windows-64.zip":        "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
	"Xray-windows-arm64-v8a.zip": "7617ed02a0cbe8c1257d042b3adc0ce480df148fbd60dce72259341e606811db",
}

// DefaultXrayDownloadURL returns the pinned official download URL for asset.
func DefaultXrayDownloadURL(asset string) string {
	return defaultXrayBaseURL + "/" + asset
}

// InstalledXrayVersion reads the recorded Xray-core version installed in paths.XrayBinDir(), if any.
func InstalledXrayVersion(paths *config.Paths) string {
	if paths == nil {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(paths.XrayBinDir(), "xray.version"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

const (
	maxXrayUploadSize    = 105 * 1024 * 1024
	maxXrayZipBinarySize = 100 * 1024 * 1024
)

// FindXrayBinary searches AGY_XRAY_PATH, paths.XrayBinDir(), executable-relative bin/xray dirs, PATH, and common OS locations.
func FindXrayBinary(paths *config.Paths) string {
	if env := strings.TrimSpace(os.Getenv("AGY_XRAY_PATH")); env != "" {
		if isUsableXrayFile(env) {
			return env
		}
	}
	binName := xrayTargetBinName()
	var localCandidates []string
	if paths != nil {
		localCandidates = append(localCandidates, filepath.Join(paths.XrayBinDir(), binName))
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		localCandidates = append(localCandidates,
			filepath.Join(exeDir, "bin", binName),
			filepath.Join(exeDir, "xray", binName),
			filepath.Join(exeDir, binName),
		)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		localCandidates = append(localCandidates,
			filepath.Join(cwd, "bin", binName),
			filepath.Join(cwd, "xray", binName),
		)
	}
	for _, cand := range localCandidates {
		if isUsableXrayFile(cand) {
			return cand
		}
	}
	for _, name := range []string{"xray", "v2ray"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	for _, p := range osXrayFallbackPaths() {
		if isUsableXrayFile(p) {
			return p
		}
	}
	return ""
}

func xrayTargetBinName() string {
	if runtime.GOOS == "windows" {
		return "xray.exe"
	}
	return "xray"
}

func isUsableXrayFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		_ = os.Chmod(path, 0o755)
	}
	return true
}

func osXrayFallbackPaths() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/opt/homebrew/bin/xray", "/usr/local/bin/xray", "/Applications/V2rayU.app/Contents/Resources/xray"}
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			return nil
		}
		return []string{filepath.Join(local, "v2rayN", "bin", "xray", "xray.exe")}
	default:
		return []string{"/usr/local/bin/xray", "/usr/bin/xray"}
	}
}

// XrayReleaseAsset returns the official Xray-core ZIP asset filename for goos/goarch.
func XrayReleaseAsset(goos, goarch string) string {
	switch goos {
	case "windows":
		if goarch == "arm64" {
			return "Xray-windows-arm64-v8a.zip"
		}
		return "Xray-windows-64.zip"
	case "darwin":
		if goarch == "arm64" {
			return "Xray-macos-arm64-v8a.zip"
		}
		return "Xray-macos-64.zip"
	default:
		if goarch == "arm64" {
			return "Xray-linux-arm64-v8a.zip"
		}
		return "Xray-linux-64.zip"
	}
}

// XrayProgressFunc reports download/install progress for Xray-core.
type XrayProgressFunc func(stage string, downloaded, total int64)

// InstallXray downloads, verifies SHA-256 against .dgst, and atomically installs xray into paths.XrayBinDir().
func InstallXray(ctx context.Context, paths *config.Paths, proxy *netutil.ProxyConfig, baseURL string) (string, error) {
	return InstallXrayWithProgress(ctx, paths, proxy, baseURL, nil)
}

// InstallXrayWithProgress downloads, verifies SHA-256 against .dgst, and atomically installs xray while reporting progress.
func InstallXrayWithProgress(ctx context.Context, paths *config.Paths, proxy *netutil.ProxyConfig, baseURL string, onProgress XrayProgressFunc) (string, error) {
	if paths == nil {
		return "", fmt.Errorf("InstallXray requires non-nil paths")
	}
	if err := ensureXrayDirWritable(paths.XrayBinDir()); err != nil {
		return "", err
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = strings.TrimSpace(os.Getenv("AGY_XRAY_BASE_URL"))
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultXrayBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")

	asset := XrayReleaseAsset(runtime.GOOS, runtime.GOARCH)
	zipURL := baseURL + "/" + asset
	dgstURL := zipURL + ".dgst"
	config.LogInfo("xray", "downloading %s", zipURL)

	usedProxy := proxy
	client := netutil.NewHTTPClient(usedProxy, 120*time.Second, nil)
	zipBytes, err := downloadBytesWithProgress(ctx, client, zipURL, 100*1024*1024, onProgress)
	if err != nil && proxy == nil {
		if sysURL := netutil.DetectSystemProxy(nil); sysURL != "" {
			if parsed, pErr := netutil.ParseProxyURL(sysURL); pErr == nil {
				config.LogInfo("xray", "retrying %s via system proxy %s", asset, parsed.RedactedString())
				usedProxy = parsed
				client = netutil.NewHTTPClient(usedProxy, 120*time.Second, nil)
				zipBytes, err = downloadBytesWithProgress(ctx, client, zipURL, 100*1024*1024, onProgress)
			}
		}
	}
	if err != nil {
		config.LogError("xray", "download %s failed: %v", zipURL, err)
		return "", fmt.Errorf("download xray zip (%s): %w", zipURL, err)
	}
	if len(zipBytes) < 4 || zipBytes[0] != 'P' || zipBytes[1] != 'K' {
		config.LogError("xray", "downloaded %s is not a ZIP (%d bytes)", asset, len(zipBytes))
		return "", fmt.Errorf("downloaded xray asset %s is not a valid ZIP archive", asset)
	}

	if onProgress != nil {
		onProgress("verifying", int64(len(zipBytes)), int64(len(zipBytes)))
	}
	var wantSHA string
	isPinnedDefault := baseURL == defaultXrayBaseURL
	if isPinnedDefault {
		wantSHA = PinnedXraySHA256[asset]
		if wantSHA == "" {
			config.LogError("xray", "no pinned SHA-256 digest configured for %s (%s)", asset, DefaultXrayVersion)
			return "", fmt.Errorf("no pinned SHA-256 digest configured for %s (%s)", asset, DefaultXrayVersion)
		}
	} else {
		dgstBytes, err := downloadBytes(ctx, client, dgstURL, 64*1024)
		if err != nil {
			config.LogError("xray", "download %s failed: %v", dgstURL, err)
			return "", fmt.Errorf("download xray dgst (%s): %w", dgstURL, err)
		}
		wantSHA = parseSHA256Dgst(string(dgstBytes))
		if wantSHA == "" {
			config.LogError("xray", "missing SHA2-256 in %s", dgstURL)
			return "", fmt.Errorf("missing SHA2-256 checksum in %s.dgst", asset)
		}
	}
	sum := sha256.Sum256(zipBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSHA, wantSHA) {
		config.LogError("xray", "SHA-256 mismatch for %s: got %s want %s", asset, gotSHA, wantSHA)
		return "", fmt.Errorf("xray SHA-256 mismatch: got %s, want %s", gotSHA, wantSHA)
	}

	if onProgress != nil {
		onProgress("extracting", int64(len(zipBytes)), int64(len(zipBytes)))
	}
	binData, err := extractXrayFromZip(zipBytes, asset)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(paths.XrayBinDir(), xrayTargetBinName())
	if err := config.AtomicWriteFile(dest, binData, 0o755); err != nil {
		return "", err
	}
	recordedVer := "custom"
	if isPinnedDefault {
		recordedVer = DefaultXrayVersion
	}
	writeXrayVersionFile(paths, recordedVer)
	return dest, nil
}

func writeXrayVersionFile(paths *config.Paths, ver string) {
	if paths == nil {
		return
	}
	verPath := filepath.Join(paths.XrayBinDir(), "xray.version")
	if err := config.AtomicWriteFile(verPath, []byte(ver+"\n"), 0o644); err != nil {
		config.LogError("xray", "failed to write xray.version (%s): %v", ver, err)
		// Remove any stale pinned version record so status never misreports the new binary.
		_ = os.Remove(verPath)
	}
}

// InstallXrayFromBytes installs xray from an uploaded/local .zip archive or raw xray binary.
func InstallXrayFromBytes(paths *config.Paths, filename string, data []byte) (string, error) {
	if paths == nil {
		return "", fmt.Errorf("InstallXrayFromBytes requires non-nil paths")
	}
	if len(data) == 0 {
		return "", fmt.Errorf("uploaded xray file is empty")
	}
	if err := ensureXrayDirWritable(paths.XrayBinDir()); err != nil {
		return "", err
	}
	var binData []byte
	isZip := (len(data) >= 4 && data[0] == 'P' && data[1] == 'K') || strings.HasSuffix(strings.ToLower(filename), ".zip")
	if isZip {
		var err error
		binData, err = extractXrayFromZip(data, filename)
		if err != nil {
			return "", err
		}
	} else {
		binData = data
	}
	dest := filepath.Join(paths.XrayBinDir(), xrayTargetBinName())
	if err := config.AtomicWriteFile(dest, binData, 0o755); err != nil {
		return "", err
	}
	writeXrayVersionFile(paths, "manual-upload")
	return dest, nil
}

// InstallXrayFromFile installs xray from an uploaded temporary file, streaming zip archives
// without loading the entire archive into memory and validating the target platform binary header.
func InstallXrayFromFile(paths *config.Paths, filename, filePath string) (string, error) {
	if paths == nil {
		return "", fmt.Errorf("InstallXrayFromFile requires non-nil paths")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() == 0 {
		return "", fmt.Errorf("uploaded xray file is empty")
	}
	if info.Size() > maxXrayUploadSize {
		return "", fmt.Errorf("uploaded xray file exceeds 105 MB")
	}
	if err := ensureXrayDirWritable(paths.XrayBinDir()); err != nil {
		return "", err
	}

	var head [4]byte
	n, _ := io.ReadFull(f, head[:])
	isZip := (n >= 2 && head[0] == 'P' && head[1] == 'K') || strings.HasSuffix(strings.ToLower(filename), ".zip")

	var binData []byte
	if isZip {
		binData, err = readXrayZipBinary(f, info.Size(), filename)
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		binData, err = readXrayBinary(f, maxXrayUploadSize)
	}
	if err != nil {
		return "", err
	}
	if err := verifyXrayMagicHeader(binData, runtime.GOOS); err != nil {
		return "", err
	}
	dest := filepath.Join(paths.XrayBinDir(), xrayTargetBinName())
	if err := config.AtomicWriteFile(dest, binData, 0o755); err != nil {
		return "", err
	}
	writeXrayVersionFile(paths, "manual-upload")
	return dest, nil
}

func verifyXrayMagicHeader(data []byte, goos string) error {
	switch goos {
	case "windows":
		if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
			return fmt.Errorf("invalid Windows PE xray executable header")
		}
	case "linux":
		if len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return fmt.Errorf("invalid Linux ELF xray executable header")
		}
	case "darwin":
		if len(data) < 4 {
			return fmt.Errorf("truncated macOS Mach-O xray executable header")
		}
		m := data[:4]
		valid := bytes.Equal(m, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(m, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(m, []byte{0xca, 0xfe, 0xba, 0xbe})
		if !valid {
			return fmt.Errorf("invalid macOS Mach-O xray executable header")
		}
	}
	return nil
}

func ensureXrayDirWritable(dir string) error {
	if err := config.EnsureDir(dir, 0o755); err != nil {
		return fmt.Errorf("cannot create xray directory %s: %w", dir, err)
	}
	probe, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return fmt.Errorf("xray directory %s is not writable: %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

func extractXrayFromZip(zipBytes []byte, label string) ([]byte, error) {
	return readXrayZipBinary(bytes.NewReader(zipBytes), int64(len(zipBytes)), label)
}

func readXrayZipBinary(archive io.ReaderAt, size int64, label string) ([]byte, error) {
	zr, err := zip.NewReader(archive, size)
	if err != nil {
		return nil, fmt.Errorf("open xray zip: %w", err)
	}
	targetName := xrayTargetBinName()
	for _, f := range zr.File {
		if strings.EqualFold(filepath.Base(f.Name), targetName) && !f.FileInfo().IsDir() {
			if f.UncompressedSize64 > maxXrayZipBinarySize {
				return nil, fmt.Errorf("xray binary in %s exceeds 100 MB", label)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			binData, err := readXrayBinary(rc, maxXrayZipBinarySize)
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			if len(binData) > 0 {
				return binData, nil
			}
		}
	}
	return nil, fmt.Errorf("%s not found in %s", targetName, label)
}

func readXrayBinary(src io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("xray binary exceeds %d MB", limit/(1024*1024))
	}
	return data, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	return downloadBytesWithProgress(ctx, client, rawURL, limit, nil)
}

func downloadBytesWithProgress(ctx context.Context, client *http.Client, rawURL string, limit int64, onProgress XrayProgressFunc) ([]byte, error) {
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
	total := resp.ContentLength
	if onProgress != nil {
		onProgress("downloading", 0, total)
	}
	lr := io.LimitReader(resp.Body, limit)
	if onProgress == nil {
		return io.ReadAll(lr)
	}
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	var downloaded int64
	var lastReported int64
	for {
		n, readErr := lr.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
			downloaded += int64(n)
			if downloaded-lastReported >= 64*1024 || readErr == io.EOF {
				onProgress("downloading", downloaded, total)
				lastReported = downloaded
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	onProgress("downloading", downloaded, total)
	return buf.Bytes(), nil
}

var dgstSHA256Re = regexp.MustCompile(`(?i)SHA2?-256\s*=\s*([0-9a-f]{64})`)

func parseSHA256Dgst(dgst string) string {
	m := dgstSHA256Re.FindStringSubmatch(dgst)
	if len(m) == 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

// XrayInstance manages a running local xray subprocess with a SOCKS5 inbound.
type XrayInstance struct {
	cmd       *exec.Cmd
	port      int
	cfgFile   string
	stderrLog string
	closeOnce sync.Once
}

// StartXrayInstance launches xrayBin with outbounds and waits for its loopback SOCKS5 port.
func StartXrayInstance(ctx context.Context, xrayBin string, outbounds []map[string]any, startupTimeout time.Duration) (*XrayInstance, error) {
	if xrayBin == "" {
		return nil, fmt.Errorf("xray binary path is empty")
	}
	if startupTimeout <= 0 {
		startupTimeout = 5 * time.Second
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := pickFreeLoopbackPort()
		if err != nil {
			lastErr = err
			continue
		}
		inst, err := startOnce(ctx, xrayBin, outbounds, port, startupTimeout)
		if err == nil {
			return inst, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("start xray instance: %w", lastErr)
}

func startOnce(ctx context.Context, xrayBin string, outbounds []map[string]any, port int, timeout time.Duration) (*XrayInstance, error) {
	stderrFile, err := os.CreateTemp("", "agy-xray-stderr-*.log")
	if err != nil {
		return nil, err
	}
	stderrPath := stderrFile.Name()

	cfgFile, err := os.CreateTemp("", "agy-xray-cfg-*.json")
	if err != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		return nil, err
	}
	cfgPath := cfgFile.Name()

	cfg := BuildManagedXrayConfig(outbounds, port, "")
	data, _ := json.Marshal(cfg)
	_, wErr := cfgFile.Write(data)
	_ = cfgFile.Close()
	if wErr != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		_ = os.Remove(cfgPath)
		return nil, wErr
	}

	cmd := exec.Command(xrayBin, "run", "-c", cfgPath)
	hideConsoleWindow(cmd)
	cmd.Env = cleanProxyEnv(os.Environ())
	cmd.Stderr = stderrFile

	if err := cmd.Start(); err != nil {
		_ = stderrFile.Close()
		_ = os.Remove(stderrPath)
		_ = os.Remove(cfgPath)
		return nil, err
	}
	// Child has inherited the fd; close parent handle safely.
	_ = stderrFile.Close()

	inst := &XrayInstance{
		cmd:       cmd,
		port:      port,
		cfgFile:   cfgPath,
		stderrLog: stderrPath,
	}

	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			_ = inst.Close()
			return nil, ctx.Err()
		}
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return inst, nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	errSnippet, _ := os.ReadFile(stderrPath)
	_ = inst.Close()
	return nil, fmt.Errorf("xray failed to bind %s within %s (%s)", addr, timeout, strings.TrimSpace(string(errSnippet)))
}

// SocksURL returns the local SOCKS5 proxy URL for this XrayInstance.
func (x *XrayInstance) SocksURL() string {
	return fmt.Sprintf("socks5://127.0.0.1:%d", x.port)
}

// Close terminates the xray process and removes temporary files.
func (x *XrayInstance) Close() error {
	x.closeOnce.Do(func() {
		if x.cmd != nil && x.cmd.Process != nil {
			_ = x.cmd.Process.Kill()
			_, _ = x.cmd.Process.Wait()
		}
		if x.cfgFile != "" {
			_ = os.Remove(x.cfgFile)
		}
		if x.stderrLog != "" {
			_ = os.Remove(x.stderrLog)
		}
	})
	return nil
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func cleanProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}
