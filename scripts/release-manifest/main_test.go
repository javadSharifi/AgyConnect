package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
)

func TestWriteManifestSignsAllUpdaterBinaries(t *testing.T) {
	dir := t.TempDir()
	pub, key := newSigningKey(t)
	files := map[string]string{
		"darwin/amd64":  "agyconnect-update-darwin-amd64",
		"darwin/arm64":  "agyconnect-update-darwin-arm64",
		"linux/amd64":   "agyconnect-update-linux-amd64",
		"linux/arm64":   "agyconnect-update-linux-arm64",
		"windows/amd64": "agyconnect-update-windows-amd64.exe",
		"windows/arm64": "agyconnect-update-windows-arm64.exe",
	}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 12, 7, 23, 12, 0, time.UTC)
	if err := writeManifest(dir, "owner/repo", "v2.3.2", "agyconnect-update", now, key, []ed25519.PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
	raw := readFile(t, filepath.Join(dir, "release-manifest.json"))
	sig := readFile(t, filepath.Join(dir, "release-manifest.json.sig"))
	m, err := updater.VerifyManifest(raw, string(sig), pub)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v2.3.2" || m.Channel != "stable" || m.PublishedAt != "2026-12-12T07:23:12Z" || len(m.Artifacts) != 6 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	for platform, name := range files {
		hash := sha256.Sum256([]byte(name))
		art := m.Artifacts[platform]
		if art.URL != "https://github.com/owner/repo/releases/download/v2.3.2/"+name ||
			art.SizeBytes != int64(len(name)) || art.SHA256 != hex.EncodeToString(hash[:]) {
			t.Errorf("%s: unexpected artifact %+v", platform, art)
		}
	}
}

func TestWriteManifestRejectsUntrustedSigningKey(t *testing.T) {
	pub, _ := newSigningKey(t)
	_, key := newSigningKey(t)
	err := writeManifest(t.TempDir(), "owner/repo", "v2.3.2", "agyconnect", time.Now(), key, []ed25519.PublicKey{pub})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("trusted public key")) {
		t.Fatalf("expected a signing key mismatch, got %v", err)
	}
}

func newSigningKey(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pub, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
