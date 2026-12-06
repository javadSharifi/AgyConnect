package updater

import (
	"context"
	"encoding/json"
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
	Status          string `json:"status"`
	Current         string `json:"current"`
	Latest          string `json:"latest,omitempty"`
	Repo            string `json:"repo"`
	ReleaseURL      string `json:"release_url,omitempty"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	ChecksumURL     string `json:"checksum_url,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Staged          bool   `json:"staged,omitempty"`
	Error           string `json:"error,omitempty"`
	CheckedAt       string `json:"checked_at,omitempty"`
}

// CheckOptions configures CheckForUpdates.
type CheckOptions struct {
	Paths          *config.Paths
	Repo           string
	CurrentVersion string
	Proxy          *netutil.ProxyConfig
	Force          bool
	BaseAPIURL     string
}

// ApplyOptions configures ApplyBinaryUpdate.
type ApplyOptions struct {
	AssetURL    string
	ChecksumURL string
	AssetName   string
	CurrentExe  string
	Proxy       *netutil.ProxyConfig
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

// IsNewer reports whether latest represents a strictly newer version than current.
func IsNewer(latest, current string) bool {
	a := ParseVersion(latest)
	b := ParseVersion(current)
	if len(a) == 0 {
		return false
	}
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(a) {
			va = a[i]
		}
		if i < len(b) {
			vb = b[i]
		}
		if va != vb {
			return va > vb
		}
	}
	// If numeric parts are equal, a stable tag is newer than a -dev pre-release.
	return strings.Contains(current, "-") && !strings.Contains(latest, "-")
}

// CheckForUpdates checks GitHub releases (with 6h cache unless Force is true).
func CheckForUpdates(ctx context.Context, opts CheckOptions) UpdateInfo {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = config.DefaultRepo
	}
	cur := strings.TrimSpace(opts.CurrentVersion)
	if cur == "" {
		cur = config.Version
	}
	info := UpdateInfo{
		Status:  "ok",
		Current: cur,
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

	client := netutil.NewHTTPClient(opts.Proxy, 15*time.Second, nil)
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
	info.UpdateAvailable = IsNewer(tag, cur)
	info.CheckedAt = time.Now().UTC().Format(time.RFC3339)

	wantPrefix := fmt.Sprintf("agyconnect-%s-%s", runtime.GOOS, runtime.GOARCH)
	var checksumsTxtURL, exactSha256URL string
	for _, a := range assets {
		lower := strings.ToLower(a.Name)
		if lower == "checksums.txt" {
			checksumsTxtURL = a.BrowserDownloadURL
		}
		if matchesPlatformAsset(lower, wantPrefix) {
			info.AssetURL = a.BrowserDownloadURL
			info.AssetName = a.Name
		}
	}
	if info.AssetName != "" {
		wantSha := strings.ToLower(info.AssetName) + ".sha256"
		for _, a := range assets {
			if strings.ToLower(a.Name) == wantSha {
				exactSha256URL = a.BrowserDownloadURL
				break
			}
		}
	}
	if checksumsTxtURL != "" {
		info.ChecksumURL = checksumsTxtURL
	} else if exactSha256URL != "" {
		info.ChecksumURL = exactSha256URL
	}

	if cachePath != "" {
		if b, mErr := json.MarshalIndent(info, "", "  "); mErr == nil {
			_ = config.AtomicWriteFile(cachePath, b, 0o644)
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

	if resp.StatusCode == http.StatusNotFound {
		// Fallback to /tags?per_page=1
		tURL := fmt.Sprintf("%s/repos/%s/tags?per_page=1", apiBase, repo)
		tReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, tURL, nil)
		tResp, tErr := client.Do(tReq)
		if tErr != nil {
			return "", "", nil, tErr
		}
		tBody, _ := io.ReadAll(io.LimitReader(tResp.Body, 512*1024))
		_ = tResp.Body.Close()
		if tResp.StatusCode != http.StatusOK {
			return "", "", nil, fmt.Errorf("github tags HTTP %d", tResp.StatusCode)
		}
		var tags []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(tBody, &tags) != nil || len(tags) == 0 {
			return "", "", nil, fmt.Errorf("no releases or tags found")
		}
		return tags[0].Name, fmt.Sprintf("https://github.com/%s/releases/tag/%s", repo, tags[0].Name), nil, nil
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

func matchesPlatformAsset(lower, wantPrefix string) bool {
	switch lower {
	case wantPrefix, wantPrefix + ".exe", wantPrefix + ".zip", wantPrefix + ".tar.gz", wantPrefix + ".tgz":
		return true
	}
	return strings.HasPrefix(lower, wantPrefix+"-") && (strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar.gz"))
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
	if info.Current != cur || info.Repo != repo {
		return UpdateInfo{}, false
	}
	ts, err := time.Parse(time.RFC3339, info.CheckedAt)
	if err != nil || time.Since(ts) > updateCacheTTL {
		return UpdateInfo{}, false
	}
	return info, true
}
