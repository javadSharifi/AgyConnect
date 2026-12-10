package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

const sessionCookieName = "agy_session"

func generateSessionToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func constantTimeEqual(a, b string) bool {
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if tok := r.Header.Get("X-Agy-Token"); tok != "" {
		if constantTimeEqual(tok, s.token) {
			return true
		}
		if s.remoteMode && constantTimeEqual(tok, s.opts.Password) {
			return true
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && constantTimeEqual(c.Value, s.token) {
		return true
	}
	if s.remoteMode {
		if _, pass, ok := r.BasicAuth(); ok && constantTimeEqual(pass, s.opts.Password) {
			return true
		}
	}
	return false
}

func (s *Server) isAllowedHost(r *http.Request) bool {
	if s.remoteMode {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return netutil.IsLoopbackHost(host)
}

func isSameOriginHost(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if r.Header.Get("X-Agy-Token") != "" || r.Header.Get("X-Agy-Requested-With") != "" {
		return true
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	return false
}

func clientRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) isRemoteAuthRateLimited(ip string) bool {
	if !s.remoteMode || ip == "" {
		return false
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.authFailures == nil {
		return false
	}
	cutoff := time.Now().Add(-60 * time.Second)
	times := s.authFailures[ip]
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(s.authFailures, ip)
		return false
	}
	s.authFailures[ip] = kept
	return len(kept) >= 5
}

func (s *Server) recordRemoteAuthFailure(ip string) {
	if !s.remoteMode || ip == "" {
		return
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.authFailures == nil {
		s.authFailures = make(map[string][]time.Time)
	}
	now := time.Now()
	if len(s.authFailures) >= 1024 {
		cutoff := now.Add(-60 * time.Second)
		for k, times := range s.authFailures {
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(s.authFailures, k)
			} else {
				s.authFailures[k] = kept
			}
		}
		if len(s.authFailures) >= 2048 {
			type ipAge struct {
				ip     string
				latest time.Time
			}
			aged := make([]ipAge, 0, len(s.authFailures))
			for k, times := range s.authFailures {
				var latest time.Time
				if len(times) > 0 {
					latest = times[len(times)-1]
				}
				aged = append(aged, ipAge{ip: k, latest: latest})
			}
			sort.Slice(aged, func(i, j int) bool {
				return aged[i].latest.Before(aged[j].latest)
			})
			evictCount := len(aged) - 1024
			for i := 0; i < evictCount; i++ {
				delete(s.authFailures, aged[i].ip)
			}
		}
	}
	s.authFailures[ip] = append(s.authFailures[ip], now)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r) {
			writeJSONError(w, http.StatusForbidden, "forbidden host")
			return
		}
		ip := clientRemoteIP(r)
		if s.isRemoteAuthRateLimited(ip) {
			writeJSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts; try again later")
			return
		}
		if !s.isAuthenticated(r) {
			s.recordRemoteAuthFailure(ip)
			if s.remoteMode {
				w.Header().Set("WWW-Authenticate", `Basic realm="AgyConnect"`)
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !isSameOriginHost(r) {
			writeJSONError(w, http.StatusForbidden, "cross-origin or missing CSRF header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rootHandler(static http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if s.remoteMode {
			ip := clientRemoteIP(r)
			if s.isRemoteAuthRateLimited(ip) {
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
			if !s.isAuthenticated(r) {
				s.recordRemoteAuthFailure(ip)
				w.Header().Set("WWW-Authenticate", `Basic realm="AgyConnect"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
		static.ServeHTTP(w, r)
	})
}
