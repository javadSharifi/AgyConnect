package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func signManifestForTest(t *testing.T, priv ed25519.PrivateKey, m ReleaseManifest) ([]byte, string) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)
	return raw, base64.StdEncoding.EncodeToString(sig)
}

func TestStrictSemVerAndDowngradeProtection(t *testing.T) {
	validCases := []string{"v2.0.0", "2.0.0", "v2.1.3-beta.1", "v2.1.3+build.42"}
	for _, tc := range validCases {
		if _, err := ParseSemVer(tc); err != nil {
			t.Fatalf("ParseSemVer(%q) unexpected error: %v", tc, err)
		}
	}

	invalidCases := []string{"", "v2.0", "2.0.0-", "v01.0.0", "v2.x.0", "not-semver"}
	for _, tc := range invalidCases {
		if _, err := ParseSemVer(tc); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("ParseSemVer(%q) got %v, want ErrInvalidVersion", tc, err)
		}
		if IsNewer(tc, "v1.0.0") {
			t.Fatalf("IsNewer(%q, v1.0.0) should be false for invalid version", tc)
		}
	}

	// Prerelease precedence: 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-1 < 1.0.0-beta < 1.0.0
	a1, _ := ParseSemVer("v1.0.0-1")
	ab, _ := ParseSemVer("v1.0.0-beta")
	if CompareSemVer(a1, ab) >= 0 {
		t.Fatalf("expected numeric prerelease 1.0.0-1 < 1.0.0-beta")
	}

	// Downgrade blocked by default, allowed when explicit flag is set
	if err := ValidateVersionTransition("v2.3.0", "v2.2.0", ChannelStable, false); !errors.Is(err, ErrDowngradeBlocked) {
		t.Fatalf("downgrade got %v, want ErrDowngradeBlocked", err)
	}
	if err := ValidateVersionTransition("v2.3.0", "v2.2.0", ChannelStable, true); err != nil {
		t.Fatalf("explicit downgrade failed: %v", err)
	}

	// Prerelease blocked on stable channel, allowed on beta channel
	if err := ValidateVersionTransition("v2.2.0", "v2.3.0-beta.1", ChannelStable, false); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("beta on stable got %v, want ErrNoUpdate", err)
	}
	if err := ValidateVersionTransition("v2.2.0", "v2.3.0-beta.1", ChannelBeta, false); err != nil {
		t.Fatalf("beta on beta channel failed: %v", err)
	}
}

func TestVerifyManifestAndSelectArtifact(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	targetKey := runtime.GOOS + "/" + runtime.GOARCH
	m := ReleaseManifest{
		SchemaVersion:       1,
		Channel:             ChannelStable,
		Version:             "v2.4.0",
		MinSupportedVersion: "v2.0.0",
		PublishedAt:         time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			targetKey: {
				URL:       "https://github.com/javadSharifi/AgyConnect/releases/download/v2.4.0/agyconnect",
				SizeBytes: 1024,
				SHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv1, m)

	// Valid signature with keyring (key rotation support)
	verified, err := VerifyManifest(raw, sig, pub2, pub1)
	if err != nil || verified.Version != "v2.4.0" {
		t.Fatalf("VerifyManifest valid failed: %v", err)
	}

	// Wrong public key
	if _, err := VerifyManifest(raw, sig, pub2); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong key got %v, want ErrInvalidSignature", err)
	}

	// Tampered manifest bytes
	tampered := bytes.Replace(raw, []byte("v2.4.0"), []byte("v9.9.9"), 1)
	if _, err := VerifyManifest(tampered, sig, pub1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered manifest got %v, want ErrInvalidSignature", err)
	}

	// Malformed base64 signature
	if _, err := VerifyManifest(raw, "not-valid-base64!!!", pub1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("malformed sig got %v, want ErrInvalidSignature", err)
	}

	// MinSupportedVersion enforcement
	if _, err := SelectArtifact(verified, "v1.9.0", ChannelStable, runtime.GOOS, runtime.GOARCH, false); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("below min_supported_version got %v, want ErrUnsupportedVersion", err)
	}

	// Missing OS/arch
	if _, err := SelectArtifact(verified, "v2.2.0", ChannelStable, "plan9", "mips", false); !errors.Is(err, ErrUnsupportedTarget) {
		t.Fatalf("unsupported target got %v, want ErrUnsupportedTarget", err)
	}

	// Happy path
	art, err := SelectArtifact(verified, "v2.2.0", ChannelStable, runtime.GOOS, runtime.GOARCH, false)
	if err != nil || art.Format != "bin" {
		t.Fatalf("SelectArtifact valid failed: art=%+v err=%v", art, err)
	}
}

func TestValidateDownloadURLAndRedirects(t *testing.T) {
	allowed := DefaultAllowedHosts()

	validURLs := []string{
		"https://github.com/javadSharifi/AgyConnect/releases/download/v2.4.0/agyconnect-linux-amd64",
		"https://objects.githubusercontent.com/github-production-release-asset-123/bin",
		"https://release-assets.githubusercontent.com/github-production-release-asset-123/bin",
	}
	for _, u := range validURLs {
		if err := ValidateDownloadURL(u, allowed); err != nil {
			t.Fatalf("ValidateDownloadURL(%q) unexpected error: %v", u, err)
		}
	}

	rejectedURLs := []string{
		"http://github.com/javadSharifi/AgyConnect/releases/download/v2.4.0/bin",
		"https://github.com:8443/javadSharifi/AgyConnect/releases/download/v2.4.0/bin",
		"https://user:pass@github.com/javadSharifi/AgyConnect/releases/download/v2.4.0/bin",
		"https://raw.githubusercontent.com/attacker/repo/main/evil.bin",
		"https://gist.githubusercontent.com/attacker/123/raw/evil.bin",
		"https://evil.example/agyconnect",
		"file:///etc/passwd",
	}
	for _, u := range rejectedURLs {
		if err := ValidateDownloadURL(u, allowed); !errors.Is(err, ErrUntrustedURL) {
			t.Fatalf("ValidateDownloadURL(%q) got %v, want ErrUntrustedURL", u, err)
		}
	}

	// Default production behavior (AllowedHosts == nil) must still enforce DefaultAllowedHosts and HTTPS
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evilManifest := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.9",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       "https://raw.githubusercontent.com/attacker/evil.bin",
				SizeBytes: 100,
				SHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				Format:    "bin",
			},
		},
	}
	rawEvil, sigEvil := signManifestForTest(t, priv, evilManifest)
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:  filepath.Join(t.TempDir(), "agyconnect"),
		ManifestRaw: rawEvil,
		ManifestSig: sigEvil,
		PublicKeys:  []ed25519.PublicKey{pub},
	}); !errors.Is(err, ErrUntrustedURL) {
		t.Fatalf("ApplyBinaryUpdate default allowlist got %v, want ErrUntrustedURL", err)
	}
	httpManifest := evilManifest
	httpManifest.Artifacts = map[string]ArtifactMeta{
		runtime.GOOS + "/" + runtime.GOARCH: {
			URL:       "http://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/bin",
			SizeBytes: 100,
			SHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Format:    "bin",
		},
	}
	rawHTTP, sigHTTP := signManifestForTest(t, priv, httpManifest)
	if _, err := stageUpdateWithOptions(context.Background(), &config.Paths{BaseDir: t.TempDir()}, UpdateInfo{
		Current:     "v2.0.0",
		Latest:      "v9.9.9",
		ManifestRaw: rawHTTP,
		ManifestSig: sigHTTP,
	}, nil, []ed25519.PublicKey{pub}, nil, false, nil); !errors.Is(err, ErrUntrustedURL) {
		t.Fatalf("StageUpdate default HTTPS/allowlist got %v, want ErrUntrustedURL", err)
	}

	// Redirect to untrusted host must be blocked
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://raw.githubusercontent.com/attacker/evil.bin", http.StatusFound)
	}))
	defer redirSrv.Close()

	client := redirSrv.Client()
	client.CheckRedirect = NewRedirectValidator(allowed)
	if _, err := client.Get(redirSrv.URL + "/asset"); err == nil {
		t.Fatal("expected redirect to raw.githubusercontent.com to be blocked")
	}
}

func TestStagedPathContainment(t *testing.T) {
	baseDir := t.TempDir()
	paths := &config.Paths{BaseDir: baseDir}
	stagedDir := filepath.Join(baseDir, "staged_update")
	if err := os.MkdirAll(stagedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create an outside file that an attacker tries to reference via staged_update.json
	outsideFile := filepath.Join(baseDir, "evil_bin")
	if err := os.WriteFile(outsideFile, []byte("EVIL"), 0o755); err != nil {
		t.Fatal(err)
	}

	manifest := StageManifest{
		Version:    "v9.9.9",
		AssetURL:   "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/bin",
		StagedPath: filepath.Join(stagedDir, "..", "evil_bin"),
	}
	raw, _ := json.Marshal(manifest)
	if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, ok := GetStagedUpdate(paths, "v9.9.9"); ok {
		t.Fatal("expected GetStagedUpdate to reject staged_path escaping staged_update directory")
	}

	// Intermediate symlink directory inside staged_update escaping outside must be rejected
	outsideDir := t.TempDir()
	outsideSubBin := filepath.Join(outsideDir, "agyconnect")
	if err := os.WriteFile(outsideSubBin, []byte("SYMLINK_EVIL"), 0o755); err != nil {
		t.Fatal(err)
	}
	symSub := filepath.Join(stagedDir, "sub")
	if err := os.Symlink(outsideDir, symSub); err == nil {
		symManifest := StageManifest{
			Version:    "v9.9.9",
			AssetURL:   "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.9/bin",
			StagedPath: filepath.Join(symSub, "agyconnect"),
		}
		rawSym, _ := json.Marshal(symManifest)
		if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), rawSym, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := GetStagedUpdate(paths, "v9.9.9"); ok {
			t.Fatal("expected GetStagedUpdate to reject intermediate symlink escape")
		}
		_ = os.Remove(symSub)
	}

	// Valid path inside staged_update succeeds
	validFile := filepath.Join(stagedDir, "agyconnect")
	if err := os.WriteFile(validFile, []byte("OK_BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest.StagedPath = validFile
	rawValid, _ := json.Marshal(manifest)
	if err := config.AtomicWriteFile(filepath.Join(stagedDir, "staged_update.json"), rawValid, 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := GetStagedUpdate(paths, "v9.9.9")
	if !ok || got.StagedPath == "" {
		t.Fatal("expected GetStagedUpdate to accept contained staged_path")
	}
}

func TestVerifyMagicHeaderAndTarSlipAndBytesSHA256(t *testing.T) {
	if err := VerifyMagicHeader([]byte{'M', 'Z', 0x90, 0x00}, "windows"); err != nil {
		t.Fatalf("valid PE header failed: %v", err)
	}
	if err := VerifyMagicHeader([]byte{0x7f, 'E', 'L', 'F', 0x02}, "linux"); err != nil {
		t.Fatalf("valid ELF header failed: %v", err)
	}
	if err := VerifyMagicHeader([]byte{0xcf, 0xfa, 0xed, 0xfe}, "darwin"); err != nil {
		t.Fatalf("valid Mach-O header failed: %v", err)
	}
	if err := VerifyMagicHeader([]byte("not-a-binary"), "linux"); err == nil {
		t.Fatal("expected invalid ELF header to fail")
	}

	payload := []byte("hello-sha256")
	sum := sha256.Sum256(payload)
	if err := VerifyBytesSHA256(payload, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("VerifyBytesSHA256 valid failed: %v", err)
	}
	if err := VerifyBytesSHA256([]byte("corrupted"), hex.EncodeToString(sum[:])); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("VerifyBytesSHA256 corrupted got %v, want ErrChecksumMismatch", err)
	}

	// Tar Slip rejection
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "../../evil", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("pwn"))
	_ = tw.Close()
	_ = gw.Close()
	if err := SafeExtractTarGz(buf.Bytes(), t.TempDir()); err == nil {
		t.Fatal("expected SafeExtractTarGz to reject path traversal")
	}
}

func TestConcurrentUpdateLockBlocked(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := testBinaryPayload(runtime.GOOS, "CONCURRENT_BIN")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.1",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(payload)),
				SHA256:    hex.EncodeToString(sum[:]),
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, m)

	paths := &config.Paths{BaseDir: t.TempDir()}
	exe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(exe, []byte("OLD"), 0o755)

	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	var firstErr error
	go func() {
		defer wg.Done()
		firstErr = ApplyBinaryUpdate(context.Background(), ApplyOptions{
			Paths:            paths,
			CurrentExe:       exe,
			ManifestRaw:      raw,
			ManifestSig:      sig,
			PublicKeys:       []ed25519.PublicKey{pub},
			allowHTTPForTest: true,
			SelfTestFn: func(context.Context, string, string) error {
				close(started)
				<-release
				return nil
			},
		})
	}()

	<-started
	err2 := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		Paths:            paths,
		CurrentExe:       exe,
		ManifestRaw:      raw,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	})
	if !errors.Is(err2, ErrUpdateInProgress) {
		t.Fatalf("concurrent update got %v, want ErrUpdateInProgress", err2)
	}
	close(release)
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("first update failed: %v", firstErr)
	}
}

func TestReadVerifiedStagedBinary_TOCTOUAndSymlink(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := testBinaryPayload(runtime.GOOS, "STAGED_OK")
	sum := sha256.Sum256(payload)
	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.2",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       "https://github.com/javadSharifi/AgyConnect/releases/download/v9.9.2/bin",
				SizeBytes: int64(len(payload)),
				SHA256:    hex.EncodeToString(sum[:]),
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, m)

	paths := &config.Paths{BaseDir: t.TempDir()}
	dir := filepath.Join(paths.BaseDir, "staged_update")
	_ = os.MkdirAll(dir, 0o700)

	// Symlink staged file must be rejected
	outside := filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(outside, payload, 0o755)
	symPath := filepath.Join(dir, "agyconnect")
	if err := os.Symlink(outside, symPath); err == nil {
		sm, _ := json.Marshal(StageManifest{
			Version:      "v9.9.2",
			AssetURL:     m.Artifacts[runtime.GOOS+"/"+runtime.GOARCH].URL,
			BinarySHA256: hex.EncodeToString(sum[:]),
			StagedPath:   symPath,
			ManifestRaw:  raw,
			ManifestSig:  sig,
		})
		_ = config.AtomicWriteFile(filepath.Join(dir, "staged_update.json"), sm, 0o600)
		if _, _, err := readVerifiedStagedBinary(paths, "v9.9.2", "", []ed25519.PublicKey{pub}); !errors.Is(err, ErrUnsafeStagedPath) {
			t.Fatalf("symlink staged binary got %v, want ErrUnsafeStagedPath", err)
		}
	}
}

func TestApplyBinaryUpdate_RejectsMissingOrTamperedSignatureAndBadFormat(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badFormatPayload := []byte("NOT_AN_EXECUTABLE_HEADER_TEXT")
	badSum := sha256.Sum256(badFormatPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(badFormatPayload)
	}))
	defer srv.Close()

	exe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(exe, []byte("OLD_SAFE"), 0o755)

	// Missing signature
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:       exe,
		AssetURL:         srv.URL + "/bin",
		allowHTTPForTest: true,
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("missing sig got %v, want ErrInvalidSignature", err)
	}

	// Valid signature, invalid binary magic header
	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.3",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(badFormatPayload)),
				SHA256:    hex.EncodeToString(badSum[:]),
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, m)

	// Tampered signature
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:       exe,
		ManifestRaw:      raw,
		ManifestSig:      base64.StdEncoding.EncodeToString(make([]byte, 64)),
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered sig got %v, want ErrInvalidSignature", err)
	}

	// Invalid magic header must fail before replacing exe
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:       exe,
		ManifestRaw:      raw,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	}); err == nil {
		t.Fatal("expected invalid magic header to fail")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "OLD_SAFE" {
		t.Fatalf("exe modified despite invalid magic header: %q", string(got))
	}
}

func TestPostSwapRollbackAndInterruptedTxRecovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := testBinaryPayload(runtime.GOOS, "CRASHING_V9")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	m := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelStable,
		Version:       "v9.9.4",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(payload)),
				SHA256:    hex.EncodeToString(sum[:]),
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, m)

	paths := &config.Paths{BaseDir: t.TempDir()}
	exe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(exe, []byte("OLD_WORKING"), 0o755)

	// PostSwapFn failure triggers automatic rollback to OLD_WORKING
	err = ApplyBinaryUpdate(context.Background(), ApplyOptions{
		Paths:            paths,
		CurrentExe:       exe,
		ManifestRaw:      raw,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
		PostSwapFn: func(context.Context, string) error {
			return errors.New("simulated boot crash")
		},
	})
	if err == nil {
		t.Fatal("expected post-swap failure error")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "OLD_WORKING" {
		t.Fatalf("expected rollback to OLD_WORKING, got %q", string(got))
	}

	// Interrupted txStateApplying recovers from .old backup on startup
	backup := exe + ".old"
	_ = os.WriteFile(backup, []byte("BACKUP_GOOD"), 0o755)
	_ = os.WriteFile(exe, []byte("HALF_WRITTEN"), 0o755)
	_ = writeTx(paths, UpdateTransaction{
		State:      txStateApplying,
		TargetExe:  exe,
		BackupPath: backup,
	})
	state, err := RecoverInterruptedUpdate(paths, exe)
	if err != nil || state != txStateRolledBack {
		t.Fatalf("RecoverInterruptedUpdate got state=%q err=%v", state, err)
	}
	gotRec, _ := os.ReadFile(exe)
	if string(gotRec) != "BACKUP_GOOD" {
		t.Fatalf("expected BACKUP_GOOD after recovery, got %q", string(gotRec))
	}

	// RecoverInterruptedUpdate must fail if backup is missing for applying tx
	_ = writeTx(paths, UpdateTransaction{
		State:      txStateApplying,
		TargetExe:  exe,
		BackupPath: filepath.Join(t.TempDir(), "missing.old"),
	})
	if _, err := RecoverInterruptedUpdate(paths, exe); err == nil {
		t.Fatal("expected RecoverInterruptedUpdate to fail when backup is missing")
	}

	// pending_commit must NOT be committed or have .old deleted by RecoverInterruptedUpdate
	_ = os.WriteFile(backup, []byte("BACKUP_STILL_NEEDED"), 0o755)
	_ = writeTx(paths, UpdateTransaction{
		State:         txStatePendingCommit,
		TargetVersion: "v9.9.4",
		TargetExe:     exe,
		BackupPath:    backup,
	})
	if state, err := RecoverInterruptedUpdate(paths, exe); err != nil || state != "" {
		t.Fatalf("RecoverInterruptedUpdate on pending_commit got (%q, %v)", state, err)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("expected .old backup to be preserved during RecoverInterruptedUpdate: %v", err)
	}
	if !HasPendingUpdateTx(paths) {
		t.Fatal("expected HasPendingUpdateTx to be true")
	}

	// CommitUpdate must reject mismatched versions including "2.0.0-dev" wildcard
	for _, badVer := range []string{"", "2.0.0-dev", "v9.9.3"} {
		if committed, err := CommitUpdate(paths, exe, badVer); err == nil || committed {
			t.Fatalf("CommitUpdate(%q) should fail without committing", badVer)
		}
		if _, err := os.Stat(backup); err != nil {
			t.Fatalf("expected .old backup to remain after refused commit(%q): %v", badVer, err)
		}
	}

	// CommitUpdate succeeds on exact TargetVersion match and cleans up .old
	if committed, err := CommitUpdate(paths, exe, "v9.9.4"); err != nil || !committed {
		t.Fatalf("CommitUpdate exact match failed: committed=%v err=%v", committed, err)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatalf("expected .old backup to be removed after CommitUpdate, err=%v", err)
	}
	if HasPendingUpdateTx(paths) {
		t.Fatal("expected HasPendingUpdateTx to be false after CommitUpdate")
	}

	// RollbackBinary fails cleanly when backup is missing
	if err := RollbackBinary(exe, filepath.Join(t.TempDir(), "missing.old")); err == nil {
		t.Fatal("expected RollbackBinary to fail when backup is missing")
	}
}

func TestMacAppBundleDetectionAndSwapFailures(t *testing.T) {
	root := t.TempDir()
	existingApp := filepath.Join(root, "AgyConnect.app")
	existingExe := filepath.Join(existingApp, "Contents", "MacOS", "agyconnect")
	_ = os.MkdirAll(filepath.Dir(existingExe), 0o755)
	_ = os.WriteFile(existingExe, testBinaryPayload("darwin", "OLD_MAC"), 0o755)
	_ = os.WriteFile(filepath.Join(existingApp, "Contents", "Info.plist"), []byte("<plist/>"), 0o644)

	bundle, ok := DetectMacAppBundle(existingExe)
	if !ok || bundle != existingApp {
		t.Fatalf("DetectMacAppBundle got (%q, %v), want (%q, true)", bundle, ok, existingApp)
	}
	if _, ok := DetectMacAppBundle("/usr/local/bin/agyconnect"); ok {
		t.Fatal("expected standalone binary not to be detected as .app bundle")
	}

	// Missing Info.plist in extracted bundle must fail without modifying existingApp
	badApp := filepath.Join(root, "bad", "AgyConnect.app")
	_ = os.MkdirAll(filepath.Join(badApp, "Contents", "MacOS"), 0o755)
	_ = os.WriteFile(filepath.Join(badApp, "Contents", "MacOS", "agyconnect"), testBinaryPayload("darwin", "NEW_MAC"), 0o755)
	if err := replaceMacAppBundle(existingApp, badApp); err == nil {
		t.Fatal("expected missing Info.plist to fail")
	}

	// Invalid Mach-O header in extracted bundle must fail
	_ = os.WriteFile(filepath.Join(badApp, "Contents", "Info.plist"), []byte("<plist/>"), 0o644)
	_ = os.WriteFile(filepath.Join(badApp, "Contents", "MacOS", "agyconnect"), []byte("NOT_MACHO"), 0o755)
	if err := replaceMacAppBundle(existingApp, badApp); err == nil {
		t.Fatal("expected invalid Mach-O binary in bundle to fail")
	}

	// Valid bundle swap succeeds and preserves .old backup
	goodApp := filepath.Join(root, "good", "AgyConnect.app")
	_ = os.MkdirAll(filepath.Join(goodApp, "Contents", "MacOS"), 0o755)
	_ = os.WriteFile(filepath.Join(goodApp, "Contents", "MacOS", "agyconnect"), testBinaryPayload("darwin", "NEW_MAC_V2"), 0o755)
	_ = os.WriteFile(filepath.Join(goodApp, "Contents", "Info.plist"), []byte("<plist>v2</plist>"), 0o644)

	// codesign failure must abort before modifying existingApp
	if err := replaceMacAppBundleWithHooks(existingApp, goodApp, nil, func(string, bool) error {
		return errors.New("codesign failed")
	}); err == nil {
		t.Fatal("expected codesign failure to abort bundle update")
	}
	// xattr failure must abort before modifying existingApp
	if err := replaceMacAppBundleWithHooks(existingApp, goodApp, func(string) error {
		return errors.New("xattr failed")
	}, nil); err == nil {
		t.Fatal("expected xattr failure to abort bundle update")
	}

	if err := replaceMacAppBundle(existingApp, goodApp); err != nil {
		t.Fatalf("replaceMacAppBundle valid failed: %v", err)
	}
	got, _ := os.ReadFile(existingExe)
	if !bytes.Equal(got, testBinaryPayload("darwin", "NEW_MAC_V2")) {
		t.Fatalf("unexpected bundle binary after swap: %q", got)
	}
	if _, err := os.Stat(existingApp + ".old"); err != nil {
		t.Fatalf("expected .old bundle backup to be preserved until commit: %v", err)
	}
}

func TestUpdateLockRejectsSymlinkAndChannelHandling(t *testing.T) {
	baseDir := t.TempDir()
	outsideTarget := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outsideTarget, []byte("x"), 0o600)
	lockPath := filepath.Join(baseDir, ".update.lock")
	if err := os.Symlink(outsideTarget, lockPath); err == nil {
		if _, err := AcquireUpdateLock(context.Background(), baseDir, true); err == nil {
			t.Fatal("expected AcquireUpdateLock to reject symlinked .update.lock")
		}
	}

	// Channel handling: beta manifest rejected on default/stable channel, accepted on ChannelBeta
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := testBinaryPayload(runtime.GOOS, "BETA_BIN")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	betaManifest := ReleaseManifest{
		SchemaVersion: 1,
		Channel:       ChannelBeta,
		Version:       "v9.9.5-beta.1",
		PublishedAt:   time.Now().UTC().Format(time.RFC3339),
		Artifacts: map[string]ArtifactMeta{
			runtime.GOOS + "/" + runtime.GOARCH: {
				URL:       srv.URL + "/bin",
				SizeBytes: int64(len(payload)),
				SHA256:    hex.EncodeToString(sum[:]),
				Format:    "bin",
			},
		},
	}
	raw, sig := signManifestForTest(t, priv, betaManifest)
	exe := filepath.Join(t.TempDir(), "agyconnect")
	_ = os.WriteFile(exe, []byte("OLD"), 0o755)

	// Default (stable) rejects beta
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:       exe,
		ManifestRaw:      raw,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	}); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("stable channel on beta manifest got %v, want ErrNoUpdate", err)
	}
	// ChannelBeta accepts beta
	if err := ApplyBinaryUpdate(context.Background(), ApplyOptions{
		CurrentExe:       exe,
		Channel:          ChannelBeta,
		ManifestRaw:      raw,
		ManifestSig:      sig,
		PublicKeys:       []ed25519.PublicKey{pub},
		allowHTTPForTest: true,
	}); err != nil {
		t.Fatalf("ChannelBeta apply failed: %v", err)
	}
}

func TestMacAppBundle_PostSwapFailureRollsBack(t *testing.T) {
	root := t.TempDir()
	paths := &config.Paths{BaseDir: t.TempDir()}

	existingApp := filepath.Join(root, "AgyConnect.app")
	existingExe := filepath.Join(existingApp, "Contents", "MacOS", "agyconnect")
	_ = os.MkdirAll(filepath.Dir(existingExe), 0o755)
	oldBin := testBinaryPayload("darwin", "OLD_BUNDLE_BIN")
	_ = os.WriteFile(existingExe, oldBin, 0o755)
	_ = os.WriteFile(filepath.Join(existingApp, "Contents", "Info.plist"), []byte("<plist>v1</plist>"), 0o644)

	extractedDir := t.TempDir()
	newApp := filepath.Join(extractedDir, "AgyConnect.app")
	_ = os.MkdirAll(filepath.Join(newApp, "Contents", "MacOS"), 0o755)
	newBin := testBinaryPayload(runtime.GOOS, "NEW_BUNDLE_BIN")
	_ = os.WriteFile(filepath.Join(newApp, "Contents", "MacOS", "agyconnect"), newBin, 0o755)
	_ = os.WriteFile(filepath.Join(newApp, "Contents", "Info.plist"), []byte("<plist>v2</plist>"), 0o644)

	if runtime.GOOS != "darwin" {
		// On non-darwin hosts, replaceMacAppBundle still validates "darwin" Mach-O header on bundle binary.
		_ = os.WriteFile(filepath.Join(newApp, "Contents", "MacOS", "agyconnect"), testBinaryPayload("darwin", "NEW_BUNDLE_BIN"), 0o755)
	}

	err := applyVerifiedBinaryLocked(context.Background(), ApplyOptions{
		Paths:      paths,
		CurrentExe: existingExe,
		PostSwapFn: func(context.Context, string) error {
			return errors.New("bundle failed post-swap health check")
		},
	}, "v2.5.0", newBin, extractedDir)
	if err == nil {
		t.Fatal("expected PostSwapFn failure for macOS bundle")
	}
	got, err := os.ReadFile(existingExe)
	if err != nil || !bytes.Equal(got, oldBin) {
		t.Fatalf("expected original .app bundle binary restored, got %q (err=%v)", got, err)
	}
	if _, err := os.Stat(existingApp + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .app.old to be moved back on rollback, stat err=%v", err)
	}
	tx, ok, txErr := readTxStrict(paths)
	if txErr != nil || !ok || tx.State != txStateRolledBack {
		t.Fatalf("expected rolled_back tx state, got ok=%v state=%q err=%v", ok, tx.State, txErr)
	}
}

func TestCorruptedAndUnreadableTxPreservesBackup(t *testing.T) {
	paths := &config.Paths{BaseDir: t.TempDir()}
	exe := filepath.Join(t.TempDir(), "agyconnect")
	backup := exe + ".old"
	_ = os.WriteFile(exe, []byte("NEW"), 0o755)
	_ = os.WriteFile(backup, []byte("OLD_BACKUP"), 0o755)

	// 1. Corrupted JSON update_tx.json
	txPath := txFilePath(paths)
	_ = config.AtomicWriteFile(txPath, []byte("{corrupted-json"), 0o600)

	if !HasPendingUpdateTx(paths) {
		t.Fatal("expected HasPendingUpdateTx to return true for corrupted update_tx.json")
	}
	if _, err := RecoverInterruptedUpdate(paths, exe); err == nil {
		t.Fatal("expected RecoverInterruptedUpdate to fail on corrupted update_tx.json")
	}
	if committed, err := CommitUpdate(paths, exe, "v2.5.0"); err == nil || committed {
		t.Fatal("expected CommitUpdate to fail on corrupted update_tx.json")
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("expected .old backup preserved on corrupted tx: %v", err)
	}

	// 2. Unreadable update_tx.json (non-root Unix)
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		_ = os.Chmod(txPath, 0o000)
		defer func() { _ = os.Chmod(txPath, 0o600) }()
		if !HasPendingUpdateTx(paths) {
			t.Fatal("expected HasPendingUpdateTx to return true for unreadable update_tx.json")
		}
		if _, err := RecoverInterruptedUpdate(paths, exe); err == nil {
			t.Fatal("expected RecoverInterruptedUpdate to fail on unreadable update_tx.json")
		}
		if _, err := os.Stat(backup); err != nil {
			t.Fatalf("expected .old backup preserved on unreadable tx: %v", err)
		}
	}
}
