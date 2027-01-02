package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// PermittedInterceptDomains lists the exact Google CloudCode domains this local CA
// is allowed to sign leaf certificates for (enforced via X.509 Name Constraints).
var PermittedInterceptDomains = []string{
	"daily-cloudcode-pa.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"autopush-cloudcode-pa.googleapis.com",
}

const (
	// CAValidityYears limits the local root CA lifetime to 1 year to reduce blast radius.
	CAValidityYears = 1
)

var errFutureCA = errors.New("local CA is not valid yet; check the system clock")

type caReadError struct {
	err error
}

func (e *caReadError) Error() string { return e.err.Error() }
func (e *caReadError) Unwrap() error { return e.err }

// Manager manages the local MITM root CA, system bundle, and cached leaf certificates.
type Manager struct {
	paths *config.Paths

	mu     sync.RWMutex
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey
	caPEM  []byte

	leafMu           sync.Mutex
	certificateEvent string
	eventUntil       time.Time
	leaves           map[string]cachedLeaf
	leafFailures     map[string]bool
	leafInFlight     map[string]chan struct{}
}

// NewManager creates a CA Manager backed by paths.
func NewManager(paths *config.Paths) (*Manager, error) {
	if paths == nil {
		return nil, fmt.Errorf("ca manager requires non-nil paths")
	}
	return &Manager{
		paths:        paths,
		leaves:       make(map[string]cachedLeaf),
		leafFailures: make(map[string]bool),
		leafInFlight: make(map[string]chan struct{}),
	}, nil
}

// CAPEMPath returns the path to the local CA certificate PEM file (ca.pem).
func (m *Manager) CAPEMPath() string {
	return filepath.Join(m.paths.CADir(), "ca.pem")
}

// CACert returns the loaded root CA certificate, or nil if EnsureCA has not been called.
func (m *Manager) CACert() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.caCert
}

// CAKey returns the loaded root CA private key, or nil if EnsureCA has not been called.
func (m *Manager) CAKey() *rsa.PrivateKey {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.caKey
}

// EnsureCA loads and validates the existing CA or generates a new one, then writes ca-bundle.pem.
func (m *Manager) EnsureCA() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.ensureCALocked()
}

func (m *Manager) ensureCALocked() error {
	if err := config.EnsureDir(m.paths.CADir(), 0o700); err != nil {
		return err
	}

	cert, key, certPEM, err := m.loadExistingCA()
	if errors.Is(err, errFutureCA) {
		// Replacing a trusted root cannot fix an incorrect system clock.
		return err
	}
	var readErr *caReadError
	if errors.As(err, &readErr) {
		// Do not wipe a potentially valid root CA on transient OS read errors (EACCES, EMFILE, EIO).
		return fmt.Errorf("read existing local CA: %w", readErr.err)
	}
	replaced := false
	if err != nil {
		_, statErr := os.Stat(m.CAPEMPath())
		replaced = statErr == nil
		var keyPEM []byte
		cert, key, certPEM, keyPEM, err = m.generateCA()
		if err != nil {
			return err
		}
		if err := m.persistCAWithBundle(certPEM, keyPEM); err != nil {
			return err
		}
	} else {
		// Publish the signing key only once the trust bundle is available to clients.
		if err := m.writeCABundle(certPEM); err != nil {
			return err
		}
	}
	if m.caCert == nil || !cert.Equal(m.caCert) {
		m.leafMu.Lock()
		clear(m.leaves)
		clear(m.leafFailures)
		if replaced || m.caCert != nil {
			m.recordCertificateEventLocked("CA_RENEWED")
		}
		m.leafMu.Unlock()
	}
	m.caCert, m.caKey, m.caPEM = cert, key, certPEM
	return nil
}

func (m *Manager) loadExistingCA() (*x509.Certificate, *rsa.PrivateKey, []byte, error) {
	certPEM, err := os.ReadFile(m.CAPEMPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, &caReadError{err: err}
		}
		return nil, nil, nil, err
	}
	keyPEM, err := os.ReadFile(m.paths.CAKey())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, &caReadError{err: err}
		}
		return nil, nil, nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, nil, fmt.Errorf("certificate is not a CA")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return nil, nil, nil, errFutureCA
	}
	if !now.Before(cert.NotAfter) {
		return nil, nil, nil, errors.New("CA certificate expired")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, nil, nil, fmt.Errorf("CA self-signature invalid: %w", err)
	}
	if len(cert.PermittedDNSDomains) == 0 || !cert.PermittedDNSDomainsCritical {
		return nil, nil, nil, fmt.Errorf("CA certificate lacks required critical DNS name constraints")
	}
	if cert.NotAfter.Sub(cert.NotBefore) > 367*24*time.Hour {
		return nil, nil, nil, fmt.Errorf("CA certificate validity exceeds 1 year")
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, nil, fmt.Errorf("invalid CA key PEM")
	}
	key, err := parseRSAPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, nil, fmt.Errorf("CA key does not match certificate public key")
	}

	return cert, key, certPEM, nil
}

func parseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	kAny, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	k, ok := kAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not RSA")
	}
	return k, nil
}

func (m *Manager) generateCA() (*x509.Certificate, *rsa.PrivateKey, []byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate CA RSA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	pubDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	ski := sha1.Sum(pubDER)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "agy-proxy local CA",
		},
		NotBefore:                   now.Add(-1 * time.Hour),
		NotAfter:                    now.AddDate(CAValidityYears, 0, 0),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		SubjectKeyId:                ski[:],
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         append([]string(nil), PermittedInterceptDomains...),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse generated CA certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return cert, key, certPEM, keyPEM, nil
}

func (m *Manager) persistCAWithBundle(certPEM, keyPEM []byte) error {
	oldKeyPEM, oldKeyErr := os.ReadFile(m.paths.CAKey())
	oldCertPEM, oldCertErr := os.ReadFile(m.CAPEMPath())
	oldBundlePEM, oldBundleErr := os.ReadFile(m.paths.CABundle())

	restoreFile := func(path string, prev []byte, prevErr error, mode os.FileMode) {
		if prevErr == nil {
			_ = config.AtomicWriteFile(path, prev, mode)
		} else if errors.Is(prevErr, os.ErrNotExist) {
			_ = os.Remove(path)
		}
	}

	// Write ca-bundle.pem before replacing ca.key / ca.pem so failures never split-brain.
	if err := m.writeCABundle(certPEM); err != nil {
		return err
	}
	if oldCertErr == nil && oldKeyErr == nil {
		if err := config.AtomicWriteFile(m.paths.CAKey()+".prev", oldKeyPEM, 0o600); err != nil {
			config.DefaultLogger().Log("WARN", "ca", "failed to back up previous CA key: %v", err)
		}
		if err := config.AtomicWriteFile(m.CAPEMPath()+".prev", oldCertPEM, 0o644); err != nil {
			config.DefaultLogger().Log("WARN", "ca", "failed to back up previous CA cert: %v", err)
		}
	}
	if err := config.AtomicWriteFile(m.paths.CAKey(), keyPEM, 0o600); err != nil {
		restoreFile(m.paths.CABundle(), oldBundlePEM, oldBundleErr, 0o644)
		return err
	}
	if err := config.AtomicWriteFile(m.CAPEMPath(), certPEM, 0o644); err != nil {
		restoreFile(m.paths.CAKey(), oldKeyPEM, oldKeyErr, 0o600)
		restoreFile(m.paths.CABundle(), oldBundlePEM, oldBundleErr, 0o644)
		return err
	}
	return nil
}

func (m *Manager) writeCABundle(localCAPEM []byte) error {
	sysPEM := loadSystemRootPEMs(m.paths.CADir())
	var buf bytes.Buffer
	if len(sysPEM) > 0 {
		buf.Write(sysPEM)
		if !bytes.HasSuffix(sysPEM, []byte("\n")) {
			buf.WriteByte('\n')
		}
	}
	buf.Write(localCAPEM)
	return config.AtomicWriteFile(m.paths.CABundle(), buf.Bytes(), 0o644)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}
