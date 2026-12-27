package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestEnsureCAAndReuseAndRegenerate(t *testing.T) {
	tmp := t.TempDir()
	paths, err := config.ResolvePaths(tmp)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA first error: %v", err)
	}

	cert1 := mgr.CACert()
	if cert1 == nil || !cert1.IsCA {
		t.Fatal("expected valid CA certificate")
	}
	if _, err := os.Stat(paths.CABundle()); err != nil {
		t.Fatalf("ca-bundle.pem missing: %v", err)
	}

	// Reload into a fresh manager — should reuse existing serial.
	mgr2, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA reload error: %v", err)
	}
	if mgr2.CACert().SerialNumber.Cmp(cert1.SerialNumber) != 0 {
		t.Fatal("expected reloaded CA to reuse existing serial")
	}

	// Corrupt ca.pem — should auto-regenerate.
	if err := os.WriteFile(filepath.Join(paths.CADir(), "ca.pem"), []byte("corrupt-pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr2.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA after corruption error: %v", err)
	}
	if mgr2.CACert().SerialNumber.Cmp(cert1.SerialNumber) == 0 {
		t.Fatal("expected new CA serial after corrupt ca.pem")
	}
}

func TestLeafCertVerificationAndCache(t *testing.T) {
	tmp := t.TempDir()
	paths, err := config.ResolvePaths(tmp)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(mgr.CACert())

	// DNS leaf
	dnsCfg, err := mgr.LeafTLSConfig("Daily-CloudCode-PA.googleapis.com.")
	if err != nil {
		t.Fatalf("LeafTLSConfig DNS error: %v", err)
	}
	leafCert, err := x509.ParseCertificate(dnsCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leafCert.Verify(x509.VerifyOptions{
		DNSName: "daily-cloudcode-pa.googleapis.com",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("DNS leaf verification failed: %v", err)
	}

	// Cache reuse check (same DER bytes).
	dnsCfg2, err := mgr.LeafTLSConfig("daily-cloudcode-pa.googleapis.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(dnsCfg2.Certificates[0].Certificate[0]) != string(dnsCfg.Certificates[0].Certificate[0]) {
		t.Fatal("expected cached leaf certificate to be reused")
	}

	// IP leaf
	ipCfg, err := mgr.LeafTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatalf("LeafTLSConfig IP error: %v", err)
	}
	ipLeaf, err := x509.ParseCertificate(ipCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ipLeaf.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("IP leaf verification failed: %v", err)
	}

	// Unsafe host rejection
	for _, bad := range []string{"", "bad\nhost", "bad\rhost", "a,b", "a/b", "a\x00b"} {
		if _, err := mgr.LeafTLSConfig(bad); err == nil {
			t.Errorf("expected error for unsafe host %q", bad)
		}
	}
}

func TestLeafTLSConfig_SingleflightConcurrent(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	mgr, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	serials := make([]string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfg, err := mgr.LeafTLSConfig("daily-cloudcode-pa.googleapis.com")
			if err != nil {
				t.Errorf("LeafTLSConfig: %v", err)
				return
			}
			parsed, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
			if err != nil {
				t.Errorf("ParseCertificate: %v", err)
				return
			}
			serials[idx] = parsed.SerialNumber.String()
		}(i)
	}
	wg.Wait()
	for i := 1; i < workers; i++ {
		if serials[i] == "" || serials[i] != serials[0] {
			t.Fatalf("expected singleflight identical serials, got serials[0]=%q serials[%d]=%q", serials[0], i, serials[i])
		}
	}
}

func TestCANameConstraintsAndValidity(t *testing.T) {
	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	cert := mgr.CACert()
	if !cert.PermittedDNSDomainsCritical {
		t.Fatal("expected PermittedDNSDomainsCritical to be true")
	}
	if len(cert.PermittedDNSDomains) != len(PermittedInterceptDomains) {
		t.Fatalf("got %d permitted domains, want %d", len(cert.PermittedDNSDomains), len(PermittedInterceptDomains))
	}
	if dur := cert.NotAfter.Sub(cert.NotBefore); dur > 367*24*time.Hour {
		t.Fatalf("CA validity %v exceeds 1 year", dur)
	}

	roots := x509.NewCertPool()
	roots.AddCert(cert)

	for _, allowed := range PermittedInterceptDomains {
		cfg, err := mgr.LeafTLSConfig(allowed)
		if err != nil {
			t.Fatalf("LeafTLSConfig(%q): %v", allowed, err)
		}
		leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: allowed, Roots: roots}); err != nil {
			t.Fatalf("expected allowed domain %q to verify, got: %v", allowed, err)
		}
	}

	for _, disallowed := range []string{"evil.example.com", "accounts.google.com", "google.com"} {
		cfg, err := mgr.LeafTLSConfig(disallowed)
		if err != nil {
			t.Fatalf("LeafTLSConfig(%q): %v", disallowed, err)
		}
		leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: disallowed, Roots: roots}); err == nil {
			t.Fatalf("expected disallowed domain %q to be rejected by CA name constraints", disallowed)
		}
	}
}

func TestEnsureCARegeneratesUnconstrainedLegacyCA(t *testing.T) {
	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := config.EnsureDir(paths.CADir(), 0o700); err != nil {
		t.Fatal(err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "legacy CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = config.AtomicWriteFile(paths.CAKey(), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	_ = config.AtomicWriteFile(filepath.Join(paths.CADir(), "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)

	mgr, err := NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA on legacy CA: %v", err)
	}
	if mgr.CACert().SerialNumber.Cmp(big.NewInt(42)) == 0 {
		t.Fatal("expected legacy unconstrained 10-year CA to be regenerated")
	}
	if !mgr.CACert().PermittedDNSDomainsCritical {
		t.Fatal("expected regenerated CA to carry critical name constraints")
	}
}
