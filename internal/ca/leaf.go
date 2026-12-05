package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	leafCacheTTL    = 12 * time.Hour
	leafCertValid   = 48 * time.Hour
)

type cachedLeaf struct {
	cert      tls.Certificate
	expiresAt time.Time
}

// LeafTLSConfig returns a TLS configuration with a leaf certificate for host signed by the local CA.
func (m *Manager) LeafTLSConfig(host string) (*tls.Config, error) {
	norm, err := normalizeLeafHost(host)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	m.leafMu.Lock()
	if entry, ok := m.leaves[norm]; ok && now.Before(entry.expiresAt) {
		m.leafMu.Unlock()
		return &tls.Config{
			Certificates: []tls.Certificate{entry.cert},
			NextProtos:   []string{"http/1.1"},
		}, nil
	}
	m.leafMu.Unlock()

	m.mu.RLock()
	caCert := m.caCert
	caKey := m.caKey
	m.mu.RUnlock()
	if caCert == nil || caKey == nil {
		return nil, fmt.Errorf("CA not initialized; call EnsureCA first")
	}

	tlsCert, err := generateLeafCert(norm, caCert, caKey, now)
	if err != nil {
		return nil, err
	}

	m.leafMu.Lock()
	m.leaves[norm] = cachedLeaf{
		cert:      tlsCert,
		expiresAt: now.Add(leafCacheTTL),
	}
	m.leafMu.Unlock()

	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func normalizeLeafHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(h)

	if h == "" {
		return "", fmt.Errorf("empty leaf host")
	}
	if strings.ContainsAny(h, "\r\n,\x00/") {
		return "", fmt.Errorf("unsafe characters in leaf host %q", host)
	}
	return h, nil
}

func generateLeafCert(host string, caCert *x509.Certificate, caKey *rsa.PrivateKey, now time.Time) (tls.Certificate, error) {
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate leaf RSA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-1 * time.Hour),
		NotAfter:    now.Add(leafCertValid),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sign leaf certificate for %q: %w", host, err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der, caCert.Raw},
		PrivateKey:  leafKey,
	}, nil
}
