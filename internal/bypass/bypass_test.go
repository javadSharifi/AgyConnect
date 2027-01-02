package bypass

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

func testPaths(t *testing.T) *config.Paths {
	t.Helper()
	return &config.Paths{BaseDir: t.TempDir()}
}

func TestBypassDefaultsEmpty(t *testing.T) {
	paths := testPaths(t)
	st := Inspect(paths)
	if st.Region != RegionNone {
		t.Fatalf("expected empty default region, got %q", st.Region)
	}
	if st.Active || st.Installed {
		t.Fatalf("expected inactive and not installed by default: %+v", st)
	}
	if len(st.Regions) != 3 {
		t.Fatalf("expected 3 selectable regions, got %d", len(st.Regions))
	}
	dir, doms, ips := ActiveRules(paths)
	if dir != "" || len(doms) != 0 || len(ips) != 0 {
		t.Fatalf("expected no active rules by default, got dir=%q doms=%v ips=%v", dir, doms, ips)
	}
	if ActiveSignature(paths) != "" {
		t.Fatalf("expected empty ActiveSignature by default")
	}
}

func TestDownloadProfileFreshAndMirrorFallback(t *testing.T) {
	paths := testPaths(t)
	fakeIP := bytes.Repeat([]byte{0x0a, 0x10, 0x20, 0x30}, 512)
	fakeSite := bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 768)

	var mirrorHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad/geoip.dat":
			http.Error(w, "upstream down", http.StatusBadGateway)
		case "/mirror/geoip.dat":
			mirrorHits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fakeIP)
		case "/html/geosite.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("<html>error</html>"), 100))
		case "/mirror/geosite.dat":
			mirrorHits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fakeSite)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prof := Profile{
		ID:          RegionIR,
		Label:       "Iran",
		SourceRepo:  "test/repo",
		GeoIPFile:   "ir-geoip.dat",
		GeoSiteFile: "ir-geosite.dat",
		GeoIPURLs:   []string{srv.URL + "/bad/geoip.dat", srv.URL + "/mirror/geoip.dat"},
		GeoSiteURLs: []string{srv.URL + "/html/geosite.dat", srv.URL + "/mirror/geosite.dat"},
		DomainRules: []string{"ext:ir-geosite.dat:ir"},
		IPRules:     []string{"ext:ir-geoip.dat:ir"},
	}

	st, err := DownloadProfileWithOptions(context.Background(), paths, prof, DownloadOptions{
		AllowUnvalidated: true,
	})
	if err != nil {
		t.Fatalf("DownloadProfile failed: %v", err)
	}
	if mirrorHits != 2 {
		t.Fatalf("expected 2 mirror fallback hits, got %d", mirrorHits)
	}
	if !st.Active || !st.Installed || st.Region != RegionIR {
		t.Fatalf("unexpected status after download: %+v", st)
	}
	if st.GeoIPSize != int64(len(fakeIP)) || st.GeoSiteSize != int64(len(fakeSite)) {
		t.Fatalf("unexpected sizes: ip=%d site=%d", st.GeoIPSize, st.GeoSiteSize)
	}

	dir, doms, ips := ActiveRules(paths)
	if dir != paths.GeoDir() {
		t.Fatalf("expected geo dir %q, got %q", paths.GeoDir(), dir)
	}
	if len(doms) != 1 || doms[0] != "ext:ir-geosite.dat:ir" {
		t.Fatalf("unexpected domain rules: %v", doms)
	}
	if len(ips) != 1 || ips[0] != "ext:ir-geoip.dat:ir" {
		t.Fatalf("unexpected ip rules: %v", ips)
	}
	if ActiveSignature(paths) == "" {
		t.Fatalf("expected non-empty ActiveSignature")
	}

	// Clearing disables active rules AND removes downloaded .dat files.
	if err := Clear(paths); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	dir, doms, ips = ActiveRules(paths)
	if dir != "" || len(doms) != 0 || len(ips) != 0 {
		t.Fatalf("expected no active rules after Clear, got %q %v %v", dir, doms, ips)
	}
	if ActiveSignature(paths) != "" {
		t.Fatalf("expected empty ActiveSignature after Clear")
	}
	if _, err := os.Stat(filepath.Join(paths.GeoDir(), prof.GeoIPFile)); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted on Clear", prof.GeoIPFile)
	}
	if _, err := os.Stat(filepath.Join(paths.GeoDir(), prof.GeoSiteFile)); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted on Clear", prof.GeoSiteFile)
	}
}

func TestValidationFailureDoesNotCommitAssets(t *testing.T) {
	paths := testPaths(t)
	payload := bytes.Repeat([]byte{0x0a, 0x20, 0x30, 0x40}, 512)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	prof := Profile{
		ID:          RegionIR,
		Label:       "Iran",
		GeoIPFile:   "ir-geoip.dat",
		GeoSiteFile: "ir-geosite.dat",
		GeoIPURLs:   []string{srv.URL + "/geoip.dat"},
		GeoSiteURLs: []string{srv.URL + "/geosite.dat"},
		DomainRules: []string{"ext:ir-geosite.dat:ir"},
		IPRules:     []string{"ext:ir-geoip.dat:ir"},
	}

	_, err := DownloadProfileWithOptions(context.Background(), paths, prof, DownloadOptions{
		ValidateFn: func(ctx context.Context, assetDir string, p Profile) error {
			return errors.New("corrupt protobuf")
		},
	})
	if err == nil {
		t.Fatalf("expected validation error")
	}
	if st := Inspect(paths); st.Active || st.Region != RegionNone {
		t.Fatalf("expected bypass to remain empty after failed validation, got %+v", st)
	}
	if _, err := os.Stat(filepath.Join(paths.GeoDir(), prof.GeoIPFile)); !os.IsNotExist(err) {
		t.Fatalf("expected invalid geoip file not to be committed")
	}
}

func TestActiveRulesAndSignatureReturnEmptyWhenAssetMissing(t *testing.T) {
	paths := testPaths(t)
	if err := SaveConfig(paths, Config{Region: RegionCN, UpdatedAt: "2027-01-02T00:00:00Z"}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	if err := os.MkdirAll(paths.GeoDir(), 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	// Only write one of the two required files.
	if err := os.WriteFile(filepath.Join(paths.GeoDir(), "cn-geoip.dat"), bytes.Repeat([]byte{1}, 2048), 0o644); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	dir, doms, ips := ActiveRules(paths)
	if dir != "" || len(doms) != 0 || len(ips) != 0 {
		t.Fatalf("expected empty rules when geosite file missing, got %q %v %v", dir, doms, ips)
	}
	if sig := ActiveSignature(paths); sig != "" {
		t.Fatalf("expected empty ActiveSignature when geosite file missing, got %q", sig)
	}
}

func TestDownloadRejectsUnknownRegion(t *testing.T) {
	paths := testPaths(t)
	if _, err := Download(context.Background(), paths, "mars", nil, nil); err == nil {
		t.Fatalf("expected error for unknown region")
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestDownloadProfileRequiresValidationByDefault(t *testing.T) {
	paths := testPaths(t)
	prof := Profile{
		ID:          RegionIR,
		GeoIPFile:   "ir-geoip.dat",
		GeoSiteFile: "ir-geosite.dat",
		GeoIPURLs:   []string{"https://example.invalid/geoip.dat"},
		GeoSiteURLs: []string{"https://example.invalid/geosite.dat"},
	}
	if _, err := DownloadProfileWithOptions(context.Background(), paths, prof, DownloadOptions{}); err == nil {
		t.Fatalf("expected error when neither ValidateFn, XrayBin, nor AllowUnvalidated is set")
	}
}

func TestDownloadProfileChecksumVerificationAndMirrorFallback(t *testing.T) {
	paths := testPaths(t)
	fakeIP := bytes.Repeat([]byte{0x0a, 0x10, 0x20, 0x30}, 512)
	fakeSite := bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 768)
	tampered := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 512)

	var goodMirrorHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/badsum/geoip.dat":
			_, _ = w.Write(tampered)
		case "/badsum/geoip.dat.sha256sum":
			_, _ = w.Write([]byte(sha256Hex(fakeIP) + "  geoip.dat\n"))
		case "/missing/geoip.dat":
			_, _ = w.Write(fakeIP)
		case "/good/geoip.dat":
			goodMirrorHits++
			_, _ = w.Write(fakeIP)
		case "/good/geoip.dat.sha256sum":
			_, _ = w.Write([]byte(sha256Hex(fakeIP) + "  geoip.dat\n"))
		case "/good/geosite.dat":
			goodMirrorHits++
			_, _ = w.Write(fakeSite)
		case "/good/geosite.dat.sha256sum":
			_, _ = w.Write([]byte(sha256Hex(fakeSite) + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prof := Profile{
		ID:              RegionIR,
		Label:           "Iran",
		GeoIPFile:       "ir-geoip.dat",
		GeoSiteFile:     "ir-geosite.dat",
		GeoIPURLs:       []string{srv.URL + "/badsum/geoip.dat", srv.URL + "/missing/geoip.dat", srv.URL + "/good/geoip.dat"},
		GeoSiteURLs:     []string{srv.URL + "/good/geosite.dat"},
		DomainRules:     []string{"ext:ir-geosite.dat:ir"},
		IPRules:         []string{"ext:ir-geoip.dat:ir"},
		RequireChecksum: true,
	}

	okValidate := func(context.Context, string, Profile) error { return nil }
	st, err := DownloadProfileWithOptions(context.Background(), paths, prof, DownloadOptions{ValidateFn: okValidate})
	if err != nil {
		t.Fatalf("expected mirror fallback to succeed with valid checksum, got: %v", err)
	}
	if goodMirrorHits != 2 || !st.Active {
		t.Fatalf("unexpected status/hits: hits=%d status=%+v", goodMirrorHits, st)
	}

	// Reject tampered payload when no valid mirror exists.
	badProf := prof
	badProf.GeoIPURLs = []string{srv.URL + "/badsum/geoip.dat"}
	if _, err := DownloadProfileWithOptions(context.Background(), paths, badProf, DownloadOptions{ValidateFn: okValidate}); err == nil {
		t.Fatalf("expected checksum mismatch error for tampered payload")
	}
}

func TestBuildCandidateClientsNoDirectLeakByDefault(t *testing.T) {
	proxyCfg := &netutil.ProxyConfig{Scheme: "socks5", Host: "127.0.0.1", Port: 10808}
	if got := len(buildCandidateClients(proxyCfg, false)); got != 1 {
		t.Fatalf("expected only proxy client when AllowDirectFallback is false, got %d", got)
	}
	if got := len(buildCandidateClients(proxyCfg, true)); got != 2 {
		t.Fatalf("expected proxy + direct clients when AllowDirectFallback is true, got %d", got)
	}
}

func TestClearPreservesFreshStagingDirAndRemovesStale(t *testing.T) {
	paths := testPaths(t)
	geoDir := paths.GeoDir()
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	freshDir := filepath.Join(geoDir, ".staging-fresh")
	staleDir := filepath.Join(geoDir, ".staging-stale")
	if err := os.MkdirAll(freshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-15 * time.Minute)
	if err := os.Chtimes(staleDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	if err := Clear(paths); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatalf("expected fresh staging dir to be preserved, got err=%v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale staging dir to be removed, got err=%v", err)
	}
}

func TestSaveConfigRejectsInvalidRegionAndDownloadRejectsTraversal(t *testing.T) {
	paths := testPaths(t)
	if err := SaveConfig(paths, Config{Region: "mars"}); err == nil {
		t.Fatalf("expected SaveConfig to reject unsupported region")
	}
	prof := Profile{
		ID:          RegionIR,
		GeoIPFile:   "../escape.dat",
		GeoSiteFile: "ir-geosite.dat",
	}
	if _, err := DownloadProfileWithOptions(context.Background(), paths, prof, DownloadOptions{AllowUnvalidated: true}); err == nil {
		t.Fatalf("expected traversal filename to be rejected")
	}
}

func TestActiveSignatureChangesOnDatRewrite(t *testing.T) {
	paths := testPaths(t)
	geoDir := paths.GeoDir()
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ipPath := filepath.Join(geoDir, "ir-geoip.dat")
	sitePath := filepath.Join(geoDir, "ir-geosite.dat")
	_ = os.WriteFile(ipPath, bytes.Repeat([]byte{1}, 2048), 0o644)
	_ = os.WriteFile(sitePath, bytes.Repeat([]byte{2}, 2048), 0o644)
	if err := SaveConfig(paths, Config{Region: RegionIR, UpdatedAt: "2027-01-02T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	sig1 := ActiveSignature(paths)
	if sig1 == "" {
		t.Fatal("expected non-empty signature")
	}
	// Rewrite .dat with different size while keeping bypass.json identical.
	_ = os.WriteFile(ipPath, bytes.Repeat([]byte{3}, 4096), 0o644)
	sig2 := ActiveSignature(paths)
	if sig2 == sig1 {
		t.Fatalf("expected signature to change after .dat rewrite, still %q", sig1)
	}
}
