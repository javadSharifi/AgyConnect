package bypass

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

const (
	// RegionNone disables regional bypass routing.
	RegionNone = ""
	// RegionIR bypasses Iranian domains and IP ranges directly.
	RegionIR = "ir"
	// RegionRU bypasses Russian domains and IP ranges directly.
	RegionRU = "ru"
	// RegionCN bypasses Chinese domains and IP ranges directly.
	RegionCN = "cn"

	maxGeoFileBytes       = 64 * 1024 * 1024
	minGeoFileBytes       = 1024
	maxChecksumBytes      = 4096
	responseHeaderTimeout = 30 * time.Second
	perReadIdleTimeout    = 60 * time.Second
	checksumTimeout       = 30 * time.Second
	staleStagingAge       = 10 * time.Minute
	clearLockTimeout      = 30 * time.Second
)

// Profile describes an on-demand regional Xray geo-asset bypass list.
// No .dat files are bundled in the repository; assets are downloaded fresh when selected.
type Profile struct {
	ID              string   `json:"id"`
	Label           string   `json:"label"`
	SourceRepo      string   `json:"source_repo"`
	GeoIPFile       string   `json:"geoip_file"`
	GeoSiteFile     string   `json:"geosite_file"`
	GeoIPURLs       []string `json:"-"`
	GeoSiteURLs     []string `json:"-"`
	DomainRules     []string `json:"-"`
	IPRules         []string `json:"-"`
	RequireChecksum bool     `json:"-"`
}

// Snapshot captures a consistent view of the active regional bypass rules and asset metadata.
type Snapshot struct {
	Signature string
	AssetDir  string
	Domains   []string
	IPRules   []string
}

// Config is the persisted selection stored in bypass.json.
type Config struct {
	Region      string `json:"region"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	GeoIPSize   int64  `json:"geoip_size,omitempty"`
	GeoSiteSize int64  `json:"geosite_size,omitempty"`
}

// RegionOption describes a selectable bypass region for the API and UI.
type RegionOption struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	SourceRepo string `json:"source_repo"`
	Installed  bool   `json:"installed"`
	TotalSize  int64  `json:"total_size,omitempty"`
}

// Status summarizes the active regional bypass configuration and installed files.
type Status struct {
	Region      string         `json:"region"`
	Active      bool           `json:"active"`
	Installed   bool           `json:"installed"`
	GeoDir      string         `json:"geo_dir,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	GeoIPSize   int64          `json:"geoip_size,omitempty"`
	GeoSiteSize int64          `json:"geosite_size,omitempty"`
	TotalSize   int64          `json:"total_size,omitempty"`
	Regions     []RegionOption `json:"regions"`
}

// ProgressFunc reports download progress across the region's geoip/geosite assets.
type ProgressFunc func(stage string, downloaded, total int64)

// DownloadOptions configures optional proxy, validation, and progress behavior for DownloadWithOptions.
type DownloadOptions struct {
	Proxy               *netutil.ProxyConfig
	XrayBin             string
	ValidateFn          func(ctx context.Context, assetDir string, prof Profile) error
	AllowUnvalidated    bool
	AllowDirectFallback bool
	OnProgress          ProgressFunc
}

var defaultProfiles = []Profile{
	{
		ID:          RegionIR,
		Label:       "Iran",
		SourceRepo:  "Chocolate4U/Iran-v2ray-rules",
		GeoIPFile:   "ir-geoip.dat",
		GeoSiteFile: "ir-geosite.dat",
		GeoIPURLs: []string{
			"https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip-lite.dat",
			"https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-v2ray-rules@release/geoip-lite.dat",
		},
		GeoSiteURLs: []string{
			"https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite-lite.dat",
			"https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-v2ray-rules@release/geosite-lite.dat",
		},
		DomainRules:     []string{"ext:ir-geosite.dat:ir"},
		IPRules:         []string{"ext:ir-geoip.dat:ir"},
		RequireChecksum: true,
	},
	{
		ID:          RegionRU,
		Label:       "Russia",
		SourceRepo:  "MetaCubeX/meta-rules-dat",
		GeoIPFile:   "ru-geoip.dat",
		GeoSiteFile: "ru-geosite.dat",
		GeoIPURLs: []string{
			"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
			"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat",
		},
		GeoSiteURLs: []string{
			"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
			"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat",
		},
		DomainRules:     []string{"ext:ru-geosite.dat:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"},
		IPRules:         []string{"ext:ru-geoip.dat:ru"},
		RequireChecksum: true,
	},
	{
		ID:          RegionCN,
		Label:       "China",
		SourceRepo:  "MetaCubeX/meta-rules-dat",
		GeoIPFile:   "cn-geoip.dat",
		GeoSiteFile: "cn-geosite.dat",
		GeoIPURLs: []string{
			"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip-lite.dat",
			"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip-lite.dat",
		},
		GeoSiteURLs: []string{
			"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
			"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat",
		},
		DomainRules:     []string{"ext:cn-geosite.dat:cn"},
		IPRules:         []string{"ext:cn-geoip.dat:cn"},
		RequireChecksum: true,
	},
}

// Profiles returns a copy of all supported regional bypass profiles.
func Profiles() []Profile {
	out := make([]Profile, len(defaultProfiles))
	copy(out, defaultProfiles)
	return out
}

// NormalizeRegion lowercases and trims a region ID.
func NormalizeRegion(region string) string {
	r := strings.ToLower(strings.TrimSpace(region))
	if r == "none" {
		return RegionNone
	}
	return r
}

// FindProfile returns the Profile for id, if supported.
func FindProfile(id string) (Profile, bool) {
	norm := NormalizeRegion(id)
	for _, p := range defaultProfiles {
		if p.ID == norm {
			return p, true
		}
	}
	return Profile{}, false
}

// LoadConfig reads bypass.json, returning an empty Config if missing or invalid.
func LoadConfig(paths *config.Paths) Config {
	if paths == nil {
		return Config{}
	}
	raw, err := os.ReadFile(paths.BypassConfigFile())
	if err != nil {
		return Config{}
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}
	}
	cfg.Region = NormalizeRegion(cfg.Region)
	if cfg.Region != RegionNone {
		if _, ok := FindProfile(cfg.Region); !ok {
			cfg.Region = RegionNone
		}
	}
	return cfg
}

// SaveConfig atomically writes bypass.json.
func SaveConfig(paths *config.Paths, cfg Config) error {
	if paths == nil {
		return fmt.Errorf("nil paths")
	}
	cfg.Region = NormalizeRegion(cfg.Region)
	if cfg.Region != RegionNone {
		if _, ok := FindProfile(cfg.Region); !ok {
			return fmt.Errorf("unsupported bypass region %q", cfg.Region)
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(paths.BypassConfigFile(), data, 0o600)
}

// Clear disables regional bypass and removes downloaded regional .dat files so nothing stale lingers on disk.
func Clear(paths *config.Paths) error {
	if paths == nil {
		return fmt.Errorf("nil paths")
	}
	geoDir := paths.GeoDir()
	lockCtx, cancel := context.WithTimeout(context.Background(), clearLockTimeout)
	defer cancel()
	unlock, err := acquireBypassLock(lockCtx, geoDir)
	if err != nil {
		return err
	}
	defer unlock()

	if err := SaveConfig(paths, Config{Region: RegionNone}); err != nil {
		return err
	}
	for _, p := range defaultProfiles {
		_ = os.Remove(filepath.Join(geoDir, p.GeoIPFile))
		_ = os.Remove(filepath.Join(geoDir, p.GeoSiteFile))
	}
	if entries, err := os.ReadDir(geoDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), ".staging-") {
				continue
			}
			info, err := e.Info()
			if err != nil || time.Since(info.ModTime()) <= staleStagingAge {
				continue
			}
			_ = os.RemoveAll(filepath.Join(geoDir, e.Name()))
		}
	}
	return nil
}

func profileAssetInfo(geoDir string, p Profile) (ipSize, siteSize, ipMod, siteMod int64, ok bool) {
	if geoDir == "" {
		return 0, 0, 0, 0, false
	}
	ipInfo, ipErr := os.Stat(filepath.Join(geoDir, p.GeoIPFile))
	siteInfo, siteErr := os.Stat(filepath.Join(geoDir, p.GeoSiteFile))
	if ipErr != nil || siteErr != nil || ipInfo.IsDir() || siteInfo.IsDir() {
		return 0, 0, 0, 0, false
	}
	if ipInfo.Size() <= 0 || siteInfo.Size() <= 0 {
		return 0, 0, 0, 0, false
	}
	return ipInfo.Size(), siteInfo.Size(), ipInfo.ModTime().UnixNano(), siteInfo.ModTime().UnixNano(), true
}

func profileAssetSizes(geoDir string, p Profile) (ipSize, siteSize int64, ok bool) {
	ipSize, siteSize, _, _, ok = profileAssetInfo(geoDir, p)
	return ipSize, siteSize, ok
}

// Inspect returns the current bypass status and metadata for all supported regions.
func Inspect(paths *config.Paths) Status {
	cfg := LoadConfig(paths)
	geoDir := ""
	if paths != nil {
		geoDir = paths.GeoDir()
	}
	opts := make([]RegionOption, 0, len(defaultProfiles))
	var selectedInstalled bool
	var ipSize, siteSize int64
	for _, p := range defaultProfiles {
		iSz, sSz, ok := profileAssetSizes(geoDir, p)
		opts = append(opts, RegionOption{
			ID:         p.ID,
			Label:      p.Label,
			SourceRepo: p.SourceRepo,
			Installed:  ok,
			TotalSize:  iSz + sSz,
		})
		if p.ID == cfg.Region {
			selectedInstalled = ok
			ipSize = iSz
			siteSize = sSz
		}
	}
	return Status{
		Region:      cfg.Region,
		Active:      cfg.Region != RegionNone && selectedInstalled,
		Installed:   selectedInstalled,
		GeoDir:      geoDir,
		UpdatedAt:   cfg.UpdatedAt,
		GeoIPSize:   ipSize,
		GeoSiteSize: siteSize,
		TotalSize:   ipSize + siteSize,
		Regions:     opts,
	}
}

// ActiveSnapshot returns a consistent snapshot of the active, installed bypass configuration,
// including asset sizes and modification times in Signature so any .dat update triggers a reload.
func ActiveSnapshot(paths *config.Paths) Snapshot {
	if paths == nil {
		return Snapshot{}
	}
	cfg := LoadConfig(paths)
	if cfg.Region == RegionNone {
		return Snapshot{}
	}
	prof, ok := FindProfile(cfg.Region)
	if !ok {
		return Snapshot{}
	}
	geoDir := paths.GeoDir()
	ipSize, siteSize, ipMod, siteMod, ready := profileAssetInfo(geoDir, prof)
	if !ready {
		return Snapshot{}
	}
	return Snapshot{
		Signature: fmt.Sprintf("%s@%s#%d:%d:%d:%d", cfg.Region, cfg.UpdatedAt, ipSize, ipMod, siteSize, siteMod),
		AssetDir:  geoDir,
		Domains:   append([]string(nil), prof.DomainRules...),
		IPRules:   append([]string(nil), prof.IPRules...),
	}
}

// ActiveRules returns the Xray asset directory, direct domain rules, and direct IP rules
// when a regional bypass is enabled and both of its downloaded .dat files exist.
func ActiveRules(paths *config.Paths) (assetDir string, domains, ips []string) {
	snap := ActiveSnapshot(paths)
	return snap.AssetDir, snap.Domains, snap.IPRules
}

// ActiveSignature returns a string identifying the currently active, installed bypass selection
// so Supervisor can reload Xray immediately when changed, refreshed, or deleted.
func ActiveSignature(paths *config.Paths) string {
	return ActiveSnapshot(paths).Signature
}

// Download fetches fresh geoip and geosite .dat files for region into paths.GeoDir()
// and persists bypass.json. Nothing is bundled beforehand.
func Download(ctx context.Context, paths *config.Paths, region string, proxy *netutil.ProxyConfig, onProgress ProgressFunc) (Status, error) {
	return DownloadWithOptions(ctx, paths, region, DownloadOptions{
		Proxy:      proxy,
		OnProgress: onProgress,
	})
}

// DownloadWithOptions fetches fresh geo assets for region with optional Xray validation.
func DownloadWithOptions(ctx context.Context, paths *config.Paths, region string, opts DownloadOptions) (Status, error) {
	prof, ok := FindProfile(region)
	if !ok {
		return Status{}, fmt.Errorf("unsupported bypass region %q", region)
	}
	return DownloadProfileWithOptions(ctx, paths, prof, opts)
}

// DownloadProfile downloads fresh assets for an explicit Profile (useful for testing).
func DownloadProfile(ctx context.Context, paths *config.Paths, prof Profile, proxy *netutil.ProxyConfig, onProgress ProgressFunc) (Status, error) {
	return DownloadProfileWithOptions(ctx, paths, prof, DownloadOptions{
		Proxy:      proxy,
		OnProgress: onProgress,
	})
}

func isSafeAssetFilename(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name && !strings.ContainsAny(name, `/\`)
}

// DownloadProfileWithOptions streams both .dat files into a staging directory, validates
// them (with Xray when configured), atomically swaps them into place with rollback on error,
// and updates bypass.json.
func DownloadProfileWithOptions(ctx context.Context, paths *config.Paths, prof Profile, opts DownloadOptions) (Status, error) {
	if paths == nil {
		return Status{}, fmt.Errorf("nil paths")
	}
	if !isSafeAssetFilename(prof.GeoIPFile) || !isSafeAssetFilename(prof.GeoSiteFile) {
		return Status{}, fmt.Errorf("invalid geo asset filename in profile %q", prof.ID)
	}
	if opts.ValidateFn == nil && strings.TrimSpace(opts.XrayBin) == "" && !opts.AllowUnvalidated {
		return Status{}, fmt.Errorf("xray binary is required to validate regional bypass assets")
	}

	geoDir := paths.GeoDir()
	if err := config.EnsureDir(geoDir, 0o755); err != nil {
		return Status{}, fmt.Errorf("create geo directory %s: %w", geoDir, err)
	}

	stageDir, err := os.MkdirTemp(geoDir, ".staging-*")
	if err != nil {
		return Status{}, fmt.Errorf("create geo staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	stagedIP := filepath.Join(stageDir, prof.GeoIPFile)
	stagedSite := filepath.Join(stageDir, prof.GeoSiteFile)

	if opts.OnProgress != nil {
		opts.OnProgress("geoip", 0, 0)
	}
	geoIPSize, err := fetchFirstValidToFile(ctx, prof.GeoIPURLs, stagedIP, opts.Proxy, prof.RequireChecksum, opts.AllowDirectFallback, func(downloaded, total int64) {
		if opts.OnProgress != nil {
			opts.OnProgress("geoip", downloaded, total)
		}
	})
	if err != nil {
		return Status{}, fmt.Errorf("download %s geoip: %w", prof.ID, err)
	}

	if opts.OnProgress != nil {
		opts.OnProgress("geosite", 0, 0)
	}
	geoSiteSize, err := fetchFirstValidToFile(ctx, prof.GeoSiteURLs, stagedSite, opts.Proxy, prof.RequireChecksum, opts.AllowDirectFallback, func(downloaded, total int64) {
		if opts.OnProgress != nil {
			opts.OnProgress("geosite", downloaded, total)
		}
	})
	if err != nil {
		return Status{}, fmt.Errorf("download %s geosite: %w", prof.ID, err)
	}

	if opts.ValidateFn != nil {
		if opts.OnProgress != nil {
			opts.OnProgress("validating", geoSiteSize, geoSiteSize)
		}
		if err := opts.ValidateFn(ctx, stageDir, prof); err != nil {
			return Status{}, fmt.Errorf("validate %s assets: %w", prof.ID, err)
		}
	} else if strings.TrimSpace(opts.XrayBin) != "" {
		if opts.OnProgress != nil {
			opts.OnProgress("validating", geoSiteSize, geoSiteSize)
		}
		if err := ValidateAssetsWithXray(ctx, opts.XrayBin, stageDir, prof); err != nil {
			return Status{}, fmt.Errorf("validate %s assets with xray: %w", prof.ID, err)
		}
	}

	unlock, err := acquireBypassLock(ctx, geoDir)
	if err != nil {
		return Status{}, err
	}
	defer unlock()

	if err := ctx.Err(); err != nil {
		return Status{}, err
	}

	rollback, err := commitAssetPair(geoDir, stageDir, prof)
	if err != nil {
		return Status{}, err
	}

	cfg := Config{
		Region:      prof.ID,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		GeoIPSize:   geoIPSize,
		GeoSiteSize: geoSiteSize,
	}
	if err := SaveConfig(paths, cfg); err != nil {
		rollback()
		return Status{}, err
	}
	return Inspect(paths), nil
}

func backupAsset(dest, bak string) (had bool, moved bool, err error) {
	if _, statErr := os.Stat(dest); os.IsNotExist(statErr) {
		return false, false, nil
	} else if statErr != nil {
		return false, false, statErr
	}
	_ = os.Remove(bak)
	if linkErr := os.Link(dest, bak); linkErr == nil {
		return true, false, nil
	}
	if renameErr := os.Rename(dest, bak); renameErr != nil {
		return false, false, renameErr
	}
	return true, true, nil
}

func commitAssetPair(geoDir, stageDir string, prof Profile) (func(), error) {
	destIP := filepath.Join(geoDir, prof.GeoIPFile)
	destSite := filepath.Join(geoDir, prof.GeoSiteFile)
	srcIP := filepath.Join(stageDir, prof.GeoIPFile)
	srcSite := filepath.Join(stageDir, prof.GeoSiteFile)
	bakIP := filepath.Join(stageDir, "bak-"+prof.GeoIPFile)
	bakSite := filepath.Join(stageDir, "bak-"+prof.GeoSiteFile)

	hadIP, movedIP, err := backupAsset(destIP, bakIP)
	if err != nil {
		return nil, fmt.Errorf("backup existing %s: %w", prof.GeoIPFile, err)
	}
	hadSite, movedSite, err := backupAsset(destSite, bakSite)
	if err != nil {
		if movedIP {
			_ = os.Rename(bakIP, destIP)
		}
		return nil, fmt.Errorf("backup existing %s: %w", prof.GeoSiteFile, err)
	}

	if err := os.Rename(srcIP, destIP); err != nil {
		if movedIP {
			_ = os.Rename(bakIP, destIP)
		}
		if movedSite {
			_ = os.Rename(bakSite, destSite)
		}
		return nil, fmt.Errorf("commit %s: %w", prof.GeoIPFile, err)
	}
	if err := os.Rename(srcSite, destSite); err != nil {
		if hadIP {
			_ = os.Rename(bakIP, destIP)
		} else {
			_ = os.Remove(destIP)
		}
		if movedSite {
			_ = os.Rename(bakSite, destSite)
		}
		return nil, fmt.Errorf("commit %s: %w", prof.GeoSiteFile, err)
	}

	rollback := func() {
		if hadIP {
			_ = os.Rename(bakIP, destIP)
		} else {
			_ = os.Remove(destIP)
		}
		if hadSite {
			_ = os.Rename(bakSite, destSite)
		} else {
			_ = os.Remove(destSite)
		}
	}
	return rollback, nil
}

func minimalXrayEnv(assetDir string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME":
			env = append(env, kv)
		}
	}
	return append(env, "XRAY_LOCATION_ASSET="+assetDir)
}

// ValidateAssetsWithXray checks that Xray can parse the staged geoip/geosite files and tags.
func ValidateAssetsWithXray(ctx context.Context, xrayBin, assetDir string, prof Profile) error {
	vCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": 10899, "protocol": "mixed"}},
		"outbounds": []any{map[string]any{"tag": "proxy", "protocol": "freedom"}, map[string]any{"tag": "direct", "protocol": "freedom"}},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				map[string]any{"type": "field", "domain": prof.DomainRules, "outboundTag": "direct"},
				map[string]any{"type": "field", "ip": prof.IPRules, "outboundTag": "direct"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(assetDir, "validate.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(cfgPath) }()

	cmd := exec.CommandContext(vCtx, xrayBin, "run", "-test", "-c", cfgPath)
	hideConsoleWindow(cmd)
	cmd.Env = minimalXrayEnv(assetDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if runes := []rune(msg); len(runes) > 240 {
			msg = string(runes[:240])
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func newGeoHTTPClient(proxy *netutil.ProxyConfig) *http.Client {
	client := netutil.NewHTTPClient(proxy, 0, nil)
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.ResponseHeaderTimeout = responseHeaderTimeout
	}
	return client
}

func fetchFirstValidToFile(ctx context.Context, urls []string, destPath string, proxy *netutil.ProxyConfig, requireChecksum, allowDirectFallback bool, onBytes func(downloaded, total int64)) (int64, error) {
	if len(urls) == 0 {
		return 0, fmt.Errorf("no download URLs configured")
	}

	clients := buildCandidateClients(proxy, allowDirectFallback)
	defer func() {
		for _, c := range clients {
			c.CloseIdleConnections()
		}
	}()
	var lastErr error
	for _, rawURL := range urls {
		for _, client := range clients {
			size, gotSum, err := downloadGeoAssetToFile(ctx, client, rawURL, destPath, onBytes)
			if err == nil && requireChecksum {
				err = verifyRemoteSHA256(ctx, client, rawURL+".sha256sum", gotSum)
			}
			if err == nil {
				return size, nil
			}
			_ = os.Remove(destPath)
			lastErr = err
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
		}
	}
	return 0, lastErr
}

func buildCandidateClients(proxy *netutil.ProxyConfig, allowDirectFallback bool) []*http.Client {
	clients := []*http.Client{newGeoHTTPClient(proxy)}
	if proxy != nil {
		if allowDirectFallback {
			clients = append(clients, newGeoHTTPClient(nil))
		}
	} else if sysURL := netutil.DetectSystemProxy(nil); sysURL != "" {
		if parsed, err := netutil.ParseProxyURL(sysURL); err == nil {
			clients = append(clients, newGeoHTTPClient(parsed))
		}
	}
	return clients
}

func verifyRemoteSHA256(ctx context.Context, client *http.Client, checksumURL string, actualSum []byte) error {
	cCtx, cancel := context.WithTimeout(ctx, checksumTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch checksum %s: %w", checksumURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("checksum HTTP %d from %s", resp.StatusCode, checksumURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBytes))
	if err != nil {
		return fmt.Errorf("read checksum %s: %w", checksumURL, err)
	}
	expectedSum, err := parseSHA256Sum(data)
	if err != nil {
		return fmt.Errorf("parse checksum %s: %w", checksumURL, err)
	}
	if subtle.ConstantTimeCompare(actualSum, expectedSum) != 1 {
		return fmt.Errorf("checksum mismatch for %s", checksumURL)
	}
	return nil
}

func parseSHA256Sum(data []byte) ([]byte, error) {
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		sum, err := hex.DecodeString(fields[0])
		if err == nil && len(sum) == sha256.Size {
			return sum, nil
		}
	}
	return nil, fmt.Errorf("no valid 64-hex SHA-256 digest found")
}

func downloadGeoAssetToFile(ctx context.Context, client *http.Client, rawURL, destPath string, onBytes func(downloaded, total int64)) (int64, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(destPath)
		}
	}()

	var timedOut atomic.Bool
	idleTimer := time.AfterFunc(perReadIdleTimeout, func() {
		timedOut.Store(true)
		_ = resp.Body.Close()
	})
	defer idleTimer.Stop()

	hasher := sha256.New()
	total := resp.ContentLength
	lr := io.LimitReader(resp.Body, maxGeoFileBytes+1)
	chunk := make([]byte, 32*1024)
	var head []byte
	var downloaded int64
	var lastReported int64
	for {
		n, readErr := lr.Read(chunk)
		if n > 0 {
			idleTimer.Reset(perReadIdleTimeout)
			downloaded += int64(n)
			if downloaded > maxGeoFileBytes {
				return 0, nil, fmt.Errorf("asset from %s exceeds %d MB limit", rawURL, maxGeoFileBytes/(1024*1024))
			}
			if len(head) < 128 {
				need := min(128-len(head), n)
				head = append(head, chunk[:need]...)
			}
			if _, wErr := f.Write(chunk[:n]); wErr != nil {
				return 0, nil, wErr
			}
			_, _ = hasher.Write(chunk[:n])
			if onBytes != nil && (downloaded-lastReported >= 64*1024 || readErr == io.EOF) {
				onBytes(downloaded, total)
				lastReported = downloaded
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if timedOut.Load() {
				return 0, nil, fmt.Errorf("asset download from %s stalled for %s", rawURL, perReadIdleTimeout)
			}
			return 0, nil, readErr
		}
	}
	if err := validateGeoHeader(head, downloaded, rawURL); err != nil {
		return 0, nil, err
	}
	if err := f.Close(); err != nil {
		return 0, nil, err
	}
	cleanup = false
	if onBytes != nil {
		onBytes(downloaded, total)
	}
	return downloaded, hasher.Sum(nil), nil
}

func validateGeoHeader(head []byte, size int64, rawURL string) error {
	if size < minGeoFileBytes {
		return fmt.Errorf("asset from %s is unexpectedly small (%d bytes)", rawURL, size)
	}
	trimmed := strings.TrimSpace(string(head))
	if strings.HasPrefix(trimmed, "<") || strings.HasPrefix(trimmed, "{") {
		return fmt.Errorf("asset from %s does not look like a binary .dat file", rawURL)
	}
	return nil
}
