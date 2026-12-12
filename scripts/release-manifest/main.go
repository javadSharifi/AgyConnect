// Command release-manifest signs the updater metadata for the packaged release binaries.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
)

const signingKeyEnv = "AGY_RELEASE_SIGNING_KEY"

func main() {
	dir := flag.String("dir", "dist", "directory containing the release binaries")
	repo := flag.String("repo", "", "GitHub owner/repository")
	version := flag.String("version", "", "release tag")
	prefix := flag.String("prefix", "agyconnect", "release binary filename prefix")
	published := flag.String("published-at", "", "release timestamp in RFC3339 (defaults to now)")
	flag.Parse()

	now := time.Now()
	if *published != "" {
		var err error
		now, err = time.Parse(time.RFC3339, *published)
		if err != nil {
			fail(err)
		}
	}
	if err := writeManifest(*dir, *repo, *version, *prefix, now, os.Getenv(signingKeyEnv), updater.DefaultReleasePublicKeys()); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

var (
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	namePattern = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
)

func writeManifest(dir, repo, version, prefix string, published time.Time, keyPEM string, trustedKeys []ed25519.PublicKey) error {
	if !repoPattern.MatchString(repo) || !namePattern.MatchString(version) || !namePattern.MatchString(prefix) {
		return errors.New("invalid release repository, tag, or binary prefix")
	}
	parsed, err := updater.ParseSemVer(version)
	if err != nil {
		return err
	}
	channel := updater.ChannelStable
	if parsed.Pre != "" {
		channel = updater.ChannelBeta
	}

	key, err := signingKey(keyPEM, trustedKeys)
	if err != nil {
		return err
	}

	manifest := updater.ReleaseManifest{
		SchemaVersion: updater.ManifestSchemaVersion,
		Channel:       channel,
		Version:       version,
		PublishedAt:   published.UTC().Format(time.RFC3339),
		Artifacts:     make(map[string]updater.ArtifactMeta, 6),
	}
	downloadBase := "https://github.com/" + repo + "/releases/download/" + version + "/"
	for _, platform := range []string{"darwin", "linux", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			name := prefix + "-" + platform + "-" + arch
			format := "bin"
			if platform == "windows" {
				name += ".exe"
				format = "exe"
			}
			artifact, err := describeArtifact(filepath.Join(dir, name), downloadBase+name, format)
			if err != nil {
				return err
			}
			manifest.Artifacts[platform+"/"+arch] = artifact
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	if _, err := updater.VerifyManifest(raw, sig, trustedKeys...); err != nil {
		return fmt.Errorf("verify generated release manifest: %w", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "release-manifest.json"), raw, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "release-manifest.json.sig"), []byte(sig+"\n"), 0o644)
}

func signingKey(keyPEM string, trustedKeys []ed25519.PublicKey) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(keyPEM)))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s must contain a PKCS#8 Ed25519 PEM private key", signingKeyEnv)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s contains an invalid PKCS#8 key", signingKeyEnv)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s must contain an Ed25519 key", signingKeyEnv)
	}
	pub := key.Public().(ed25519.PublicKey)
	for _, trusted := range trustedKeys {
		if pub.Equal(trusted) {
			return key, nil
		}
	}
	return nil, errors.New("release signing key does not match a trusted public key")
}

func describeArtifact(path, url, format string) (updater.ArtifactMeta, error) {
	file, err := os.Open(path)
	if err != nil {
		return updater.ArtifactMeta{}, err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return updater.ArtifactMeta{}, fmt.Errorf("hash %s: %w", path, err)
	}
	if size == 0 {
		return updater.ArtifactMeta{}, fmt.Errorf("empty update artifact: %s", path)
	}
	return updater.ArtifactMeta{URL: url, SizeBytes: size, SHA256: hex.EncodeToString(hash.Sum(nil)), Format: format}, nil
}
