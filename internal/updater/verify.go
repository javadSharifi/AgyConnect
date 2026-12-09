package updater

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	MaxArtifactBytes        = 128 << 20 // 128 MiB
	MaxExtractedArchiveSize = 256 << 20 // 256 MiB aggregate across all archive entries
)

var (
	ErrChecksumMismatch = errors.New("artifact SHA-256 checksum mismatch")
	ErrUntrustedURL     = errors.New("untrusted download URL or redirect")
	ErrUnsafeStagedPath = errors.New("staged path escapes staging directory")
)

// DefaultAllowedHosts returns the explicit GitHub host allowlist (no wildcard *.githubusercontent.com).
func DefaultAllowedHosts() map[string]bool {
	return map[string]bool{
		"github.com":                           true,
		"api.github.com":                       true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
	}
}

// ValidateDownloadURL enforces HTTPS (default port 443 only), no userinfo, and an explicit host allowlist.
func ValidateDownloadURL(raw string, allowedHosts map[string]bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%w: %q", ErrUntrustedURL, raw)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo not allowed in %q", ErrUntrustedURL, raw)
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("%w: unexpected port %q", ErrUntrustedURL, port)
	}
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultAllowedHosts()
	}
	host := strings.ToLower(u.Hostname())
	if !allowedHosts[host] {
		return fmt.Errorf("%w: host %q not allowed", ErrUntrustedURL, host)
	}
	return nil
}

// NewRedirectValidator returns an http.Client CheckRedirect hook that enforces ValidateDownloadURL on every hop.
func NewRedirectValidator(allowedHosts map[string]bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return ValidateDownloadURL(req.URL.String(), allowedHosts)
	}
}

// VerifyBytesSHA256 performs a constant-time SHA-256 comparison against a hex digest.
func VerifyBytesSHA256(data []byte, wantHex string) error {
	want := strings.ToLower(strings.TrimSpace(wantHex))
	if len(want) != 64 {
		return fmt.Errorf("%w: invalid sha256 length", ErrChecksumMismatch)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, got, want)
	}
	return nil
}

// VerifyMagicHeader ensures the binary header matches the expected target OS format.
func VerifyMagicHeader(data []byte, goos string) error {
	switch goos {
	case "windows":
		if len(data) < 2 || !bytes.Equal(data[:2], []byte{'M', 'Z'}) {
			return errors.New("invalid PE executable header")
		}
	case "linux":
		if len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return errors.New("invalid ELF executable header")
		}
	case "darwin":
		if len(data) < 4 {
			return errors.New("truncated Mach-O header")
		}
		m := data[:4]
		valid := bytes.Equal(m, []byte{0xcf, 0xfa, 0xed, 0xfe}) || // 64-bit little-endian
			bytes.Equal(m, []byte{0xce, 0xfa, 0xed, 0xfe}) || // 32-bit little-endian
			bytes.Equal(m, []byte{0xca, 0xfe, 0xba, 0xbe}) // universal fat
		if !valid {
			return errors.New("invalid Mach-O executable header")
		}
	}
	return nil
}

// SafeStagedPath verifies that candidate is a regular path strictly contained inside <BaseDir>/staged_update
// and neither the target nor any intermediate component is a symlink escaping the staging directory.
func SafeStagedPath(paths *config.Paths, candidate string) (string, error) {
	dir := stageDir(paths)
	if dir == "" || strings.TrimSpace(candidate) == "" {
		return "", ErrUnsafeStagedPath
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	if !isStrictlyInside(absDir, absCand) {
		return "", fmt.Errorf("%w: %q", ErrUnsafeStagedPath, candidate)
	}
	if info, err := os.Lstat(absCand); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink not allowed %q", ErrUnsafeStagedPath, candidate)
		}
		evalDir, err := filepath.EvalSymlinks(absDir)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsafeStagedPath, err)
		}
		evalCand, err := filepath.EvalSymlinks(absCand)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsafeStagedPath, err)
		}
		if !isStrictlyInside(evalDir, evalCand) {
			return "", fmt.Errorf("%w: symlink escape %q", ErrUnsafeStagedPath, candidate)
		}
		return evalCand, nil
	}
	return absCand, nil
}

func isStrictlyInside(baseDir, target string) bool {
	rel, err := filepath.Rel(baseDir, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}
