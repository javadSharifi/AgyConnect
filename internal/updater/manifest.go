package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	MaxManifestBytes      = 1 << 20 // 1 MiB
	ManifestSchemaVersion = 1
)

var (
	ErrInvalidSignature  = errors.New("manifest Ed25519 signature verification failed")
	ErrUnsupportedTarget = errors.New("no compatible release artifact for OS/arch")
)

// ArtifactMeta describes a single platform release artifact inside a signed manifest.
type ArtifactMeta struct {
	URL          string `json:"url"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256       string `json:"sha256"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	Format       string `json:"format"` // "bin", "exe", "tar_gz", "app_zip"
}

// ReleaseManifest is the canonical signed release metadata fetched for updates.
type ReleaseManifest struct {
	SchemaVersion       int                     `json:"schema_version"`
	Channel             string                  `json:"channel"`
	Version             string                  `json:"version"`
	MinSupportedVersion string                  `json:"min_supported_version,omitempty"`
	PublishedAt         string                  `json:"published_at"`
	ReleaseNotes        string                  `json:"release_notes,omitempty"`
	Artifacts           map[string]ArtifactMeta `json:"artifacts"` // key: "<goos>/<goarch>"
}

// DefaultReleasePublicKeys decodes the compiled-in comma-separated base64 Ed25519 public keys
// from config.ReleasePublicKeys. If none are configured, an empty slice is returned and
// VerifyManifest will fail closed.
func DefaultReleasePublicKeys() []ed25519.PublicKey {
	raw := strings.TrimSpace(config.ReleasePublicKeys)
	if raw == "" {
		return nil
	}
	var keys []ed25519.PublicKey
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(part)
		if err == nil && len(b) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(b))
		}
	}
	return keys
}

// VerifyManifest verifies the detached base64 Ed25519 signature over rawManifest
// against one or more trusted public keys, then validates schema, timestamp, and SemVer.
func VerifyManifest(rawManifest []byte, sigB64 string, pubKeys ...ed25519.PublicKey) (*ReleaseManifest, error) {
	if int64(len(rawManifest)) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", MaxManifestBytes)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}
	verified := false
	for _, pk := range pubKeys {
		if len(pk) == ed25519.PublicKeySize && ed25519.Verify(pk, rawManifest, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrInvalidSignature
	}

	var m ReleaseManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return nil, fmt.Errorf("parse signed manifest: %w", err)
	}
	if m.SchemaVersion != ManifestSchemaVersion {
		return nil, fmt.Errorf("unsupported manifest schema_version %d", m.SchemaVersion)
	}
	if m.Channel != ChannelStable && m.Channel != ChannelBeta {
		return nil, fmt.Errorf("unsupported manifest channel %q", m.Channel)
	}
	if _, err := ParseSemVer(m.Version); err != nil {
		return nil, fmt.Errorf("manifest version: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, m.PublishedAt); err != nil {
		return nil, fmt.Errorf("invalid manifest published_at: %w", err)
	}
	return &m, nil
}

// SelectArtifact enforces channel rules, downgrade prevention, min_supported_version, and OS/arch matching.
func SelectArtifact(m *ReleaseManifest, currentVersion, channel, goos, goarch string, allowDowngrade bool) (ArtifactMeta, error) {
	if m == nil {
		return ArtifactMeta{}, errors.New("nil release manifest")
	}
	if channel == "" {
		channel = ChannelStable
	}
	if channel == ChannelStable && m.Channel != ChannelStable {
		return ArtifactMeta{}, ErrNoUpdate
	}
	if err := ValidateVersionTransition(currentVersion, m.Version, channel, allowDowngrade); err != nil {
		return ArtifactMeta{}, err
	}
	if m.MinSupportedVersion != "" {
		cur, err := ParseSemVer(currentVersion)
		if err != nil {
			return ArtifactMeta{}, err
		}
		minVer, err := ParseSemVer(m.MinSupportedVersion)
		if err != nil {
			return ArtifactMeta{}, fmt.Errorf("manifest min_supported_version: %w", err)
		}
		if CompareSemVer(cur, minVer) < 0 {
			return ArtifactMeta{}, fmt.Errorf("%w: current %s < minimum %s", ErrUnsupportedVersion, currentVersion, m.MinSupportedVersion)
		}
	}
	key := goos + "/" + goarch
	art, ok := m.Artifacts[key]
	if !ok || art.URL == "" || art.SHA256 == "" {
		return ArtifactMeta{}, fmt.Errorf("%w: %s", ErrUnsupportedTarget, key)
	}
	return art, nil
}
