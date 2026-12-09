package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

const (
	defaultGitHubAPI = "https://api.github.com"
	updateCacheTTL   = 6 * time.Hour
)

// UpdateInfo describes the result of CheckForUpdates.
type UpdateInfo struct {
	Status            string `json:"status"`
	Current           string `json:"current"`
	Latest            string `json:"latest,omitempty"`
	Channel           string `json:"channel,omitempty"`
	Repo              string `json:"repo"`
	ReleaseURL        string `json:"release_url,omitempty"`
	AssetURL          string `json:"asset_url,omitempty"`
	AssetName         string `json:"asset_name,omitempty"`
	ChecksumURL       string `json:"checksum_url,omitempty"`
	ExpectedSHA256    string `json:"expected_sha256,omitempty"`
	SizeBytes         int64  `json:"size_bytes,omitempty"`
	Format            string `json:"format,omitempty"`
	ManifestRaw       []byte `json:"manifest_raw,omitempty"`
	ManifestSig       string `json:"manifest_sig,omitempty"`
	SignatureVerified bool   `json:"signature_verified,omitempty"`
	UpdateAvailable   bool   `json:"update_available"`
	Staged            bool   `json:"staged,omitempty"`
	Error             string `json:"error,omitempty"`
	CheckedAt         string `json:"checked_at,omitempty"`
}

// CheckOptions configures CheckForUpdates.
type CheckOptions struct {
	Paths            *config.Paths
	Repo             string
	CurrentVersion   string
	Channel          string
	AllowDowngrade   bool
	Proxy            *netutil.ProxyConfig
	Force            bool
	BaseAPIURL       string
	PublicKeys       []ed25519.PublicKey
	AllowedHosts     map[string]bool
	allowHTTPForTest bool
}

// ApplyOptions configures ApplyBinaryUpdate and InstallStagedOrDownload.
type ApplyOptions struct {
	Paths             *config.Paths
	AssetURL          string
	ChecksumURL       string
	AssetName         string
	CurrentExe        string
	TargetVersion     string
	Channel           string
	ExpectedSHA256    string
	ExpectedSizeBytes int64
	Format            string
	ManifestRaw       []byte
	ManifestSig       string
	PublicKeys        []ed25519.PublicKey
	Proxy             *netutil.ProxyConfig
	AllowedHosts      map[string]bool
	RunSelfTest       bool
	SelfTestFn        func(ctx context.Context, binaryPath, expectedVersion string) error
	PostSwapFn        func(ctx context.Context, targetExe string) error
	ProgressFn        func(stage string, downloaded, total int64)
	allowHTTPForTest  bool
}

// ParseVersion extracts numeric major.minor.patch components from a tag string.
func ParseVersion(tag string) []int {
	s := strings.TrimSpace(tag)
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}

// IsNewer reports whether latest represents a strictly newer valid SemVer than current.
func IsNewer(latest, current string) bool {
	a, err := ParseSemVer(latest)
	if err != nil {
		return false
	}
	b, err := ParseSemVer(current)
	if err != nil {
		return false
	}
	return CompareSemVer(a, b) > 0
}

// CheckForUpdates checks GitHub releases and verifies the signed release-manifest.json + .sig
// against trusted Ed25519 public keys.
func CheckForUpdates(ctx context.Context, opts CheckOptions) UpdateInfo {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = config.DefaultRepo
	}
	cur := strings.TrimSpace(opts.CurrentVersion)
	if cur == "" {
		cur = config.Version
	}
	channel := strings.TrimSpace(opts.Channel)
	if channel == "" {
		channel = ChannelStable
	}
	info := UpdateInfo{
		Status:  "ok",
		Current: cur,
		Channel: channel,
		Repo:    repo,
	}

	var cachePath string
	if opts.Paths != nil {
		cachePath = filepath.Join(opts.Paths.BaseDir, "update_check.json")
		if !opts.Force {
			if cached, ok := readCachedUpdate(cachePath, cur, repo); ok {
				return cached
			}
		}
	}

	apiBase := strings.TrimRight(strings.TrimSpace(opts.BaseAPIURL), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPI
	}

	allowedHosts := opts.AllowedHosts
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultAllowedHosts()
	}

	client := netutil.NewHTTPClient(opts.Proxy, 15*time.Second, nil)
	if !opts.allowHTTPForTest {
		client.CheckRedirect = NewRedirectValidator(allowedHosts)
	}
	defer client.CloseIdleConnections()

	tag, relURL, assets, err := fetchLatestRelease(ctx, client, apiBase, repo)
	if err != nil {
		info.Status = "error"
		info.Error = err.Error()
		info.CheckedAt = time.Now().UTC().Format(time.RFC3339)
		return info
	}

	info.Latest = tag
	info.ReleaseURL = relURL
	info.CheckedAt = time.Now().UTC().Format(time.RFC3339)

	var manifestURL, sigURL string
	for _, a := range assets {
		switch strings.ToLower(a.Name) {
		case "release-manifest.json":
			manifestURL = a.BrowserDownloadURL
		case "release-manifest.json.sig":
			sigURL = a.BrowserDownloadURL
		}
	}
	if manifestURL == "" || sigURL == "" {
		info.Status = "error"
		info.Error = "release missing signed release-manifest.json or release-manifest.json.sig"
		return info
	}

	if !opts.allowHTTPForTest {
		if err := ValidateDownloadURL(manifestURL, allowedHosts); err != nil {
			info.Status = "error"
			info.Error = err.Error()
			return info
		}
		if err := ValidateDownloadURL(sigURL, allowedHosts); err != nil {
			info.Status = "error"
			info.Error = err.Error()
			return info
		}
	}

	rawManifest, err := fetchURLBytes(ctx, client, manifestURL, MaxManifestBytes)
	if err != nil {
		info.Status = "error"
		info.Error = fmt.Sprintf("fetch release-manifest.json: %v", err)
		return info
	}
	sigBytes, err := fetchURLBytes(ctx, client, sigURL, 8192)
	if err != nil {
		info.Status = "error"
		info.Error = fmt.Sprintf("fetch release-manifest.json.sig: %v", err)
		return info
	}

	pubKeys := opts.PublicKeys
	if len(pubKeys) == 0 {
		pubKeys = DefaultReleasePublicKeys()
	}
	manifest, err := VerifyManifest(rawManifest, string(sigBytes), pubKeys...)
	if err != nil {
		info.Status = "error"
		info.Error = err.Error()
		return info
	}

	info.Latest = manifest.Version
	info.SignatureVerified = true

	art, err := SelectArtifact(manifest, cur, channel, runtime.GOOS, runtime.GOARCH, opts.AllowDowngrade)
	if err != nil {
		if errors.Is(err, ErrNoUpdate) {
			info.UpdateAvailable = false
		} else {
			info.Status = "error"
			info.Error = err.Error()
		}
		return info
	}

	info.UpdateAvailable = true
	info.AssetURL = art.URL
	info.AssetName = filepath.Base(art.URL)
	info.ExpectedSHA256 = art.SHA256
	info.SizeBytes = art.SizeBytes
	info.Format = art.Format
	info.ManifestRaw = rawManifest
	info.ManifestSig = strings.TrimSpace(string(sigBytes))

	if cachePath != "" {
		if b, mErr := json.MarshalIndent(info, "", "  "); mErr == nil {
			_ = config.AtomicWriteFile(cachePath, b, 0o600)
		}
	}
	return info
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func fetchLatestRelease(ctx context.Context, client *http.Client, apiBase, repo string) (tag, htmlURL string, assets []ghAsset, err error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", nil, err
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if rErr != nil {
		return "", "", nil, rErr
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", nil, fmt.Errorf("github release HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName string    `json:"tag_name"`
		HTMLURL string    `json:"html_url"`
		Assets  []ghAsset `json:"assets"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return "", "", nil, err
	}
	return rel.TagName, rel.HTMLURL, rel.Assets, nil
}

func readCachedUpdate(path, cur, repo string) (UpdateInfo, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return UpdateInfo{}, false
	}
	var info UpdateInfo
	if json.Unmarshal(raw, &info) != nil || info.CheckedAt == "" {
		return UpdateInfo{}, false
	}
	if info.Current != cur || info.Repo != repo || !info.SignatureVerified {
		return UpdateInfo{}, false
	}
	ts, err := time.Parse(time.RFC3339, info.CheckedAt)
	if err != nil || time.Since(ts) > updateCacheTTL {
		return UpdateInfo{}, false
	}
	return info, true
}
