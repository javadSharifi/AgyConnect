package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	leafCacheTTL    = 12 * time.Hour
	leafCertValid   = 48 * time.Hour
	leafRenewBefore = 5 * time.Minute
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

	// Keep the signing generation stable until publication. Never hold leafMu
	// while acquiring mu. A waiting reader releases both before retrying.
	for {
		now := time.Now().UTC()
		m.mu.RLock()
		root := m.caCert
		if root == nil || m.caKey == nil {
			m.mu.RUnlock()
			return nil, fmt.Errorf("CA not initialized; call EnsureCA first")
		}
		if now.Before(root.NotBefore) {
			m.mu.RUnlock()
			return nil, errFutureCA
		}
		if !now.Before(root.NotAfter) {
			m.mu.RUnlock()
			m.mu.Lock()
			if m.caCert == root {
				config.DefaultLogger().Log("WARN", "ca", "local CA expired at %s; backing up previous CA and renewing", root.NotAfter.Format(time.RFC3339))
				err = m.ensureCALocked()
			}
			m.mu.Unlock()
			if err != nil {
				return nil, fmt.Errorf("renew expired local CA: %w", err)
			}
			continue
		}
		m.leafMu.Lock()
		cached, exists := m.leaves[norm]
		// UTC strips Go's monotonic clock, which can stop during device sleep.
		// Independently check the certificate's actual validity, even on a TTL hit.
		valid := exists && cached.validAt(now, root)
		if valid && now.Before(cached.expiresAt) {
			m.leafMu.Unlock()
			m.mu.RUnlock()
			return leafConfig(cached.cert), nil
		}
		if ch, busy := m.leafInFlight[norm]; busy {
			m.leafMu.Unlock()
			m.mu.RUnlock()
			<-ch
			continue
		}
		ch := make(chan struct{})
		m.leafInFlight[norm] = ch
		m.leafMu.Unlock()

		cert, err := func() (tls.Certificate, error) {
			defer func() {
				m.leafMu.Lock()
				delete(m.leafInFlight, norm)
				close(ch)
				m.leafMu.Unlock()
				m.mu.RUnlock()
			}()
			c, genErr := generateLeafCert(norm, root, m.caKey, now)
			m.leafMu.Lock()
			if genErr == nil {
				m.leaves[norm] = cachedLeaf{cert: c, expiresAt: now.Add(leafCacheTTL)}
				if (exists && !valid) || m.leafFailures[norm] {
					delete(m.leafFailures, norm)
					m.recordCertificateEventLocked("LEAF_RENEWED")
				}
			} else {
				m.leafFailures[norm] = true
			}
			m.leafMu.Unlock()
			return c, genErr
		}()
		if err != nil {
			return nil, err
		}
		return leafConfig(cert), nil
	}
}

func leafConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
}

func (c cachedLeaf) validAt(now time.Time, root *x509.Certificate) bool {
	leaf := c.cert.Leaf
	// Renew a short-lived leaf early unless it already ends at the root's
	// expiry. Re-signing under that same root cannot extend its validity.
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) &&
		(now.Add(leafRenewBefore).Before(leaf.NotAfter) || leaf.NotAfter.Equal(root.NotAfter))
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
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate leaf ECDSA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}

	notAfter := now.Add(leafCertValid)
	if !caCert.NotAfter.IsZero() && notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-1 * time.Hour),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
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

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Leaf:        leaf,
		Certificate: [][]byte{der, caCert.Raw},
		PrivateKey:  leafKey,
	}, nil
}
