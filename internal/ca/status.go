package ca

import (
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// CertificateStatus reports only a fixed diagnostic code, never hosts or key material.
func (m *Manager) CertificateStatus() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	switch {
	case m.caCert == nil:
		return "CA_MISSING"
	case now.Before(m.caCert.NotBefore):
		return "CA_NOT_YET_VALID"
	case !now.Before(m.caCert.NotAfter):
		return "CA_EXPIRED"
	}
	m.leafMu.Lock()
	defer m.leafMu.Unlock()
	if len(m.leafFailures) > 0 {
		return "LEAF_FAILED"
	}
	if now.Before(m.eventUntil) {
		return m.certificateEvent
	}
	return "OK"
}

// Caller holds leafMu. Only successful renewals have a display timeout.
func (m *Manager) recordCertificateEventLocked(code string) {
	now := time.Now().UTC()
	if code == "LEAF_RENEWED" && m.certificateEvent == "CA_RENEWED" && now.Before(m.eventUntil) {
		return
	}
	if code != m.certificateEvent || !now.Before(m.eventUntil) {
		config.DefaultLogger().Log("INFO", "ca", "local TLS certificate event %s", code)
	}
	m.certificateEvent = code
	m.eventUntil = now.Add(10 * time.Minute)
}
