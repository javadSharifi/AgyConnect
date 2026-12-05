package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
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

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			if s.remoteMode {
				w.Header().Set("WWW-Authenticate", `Basic realm="AgyConnect"`)
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rootHandler(static http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if qTok := r.URL.Query().Get("token"); qTok != "" && constantTimeEqual(qTok, s.token) {
				http.SetCookie(w, &http.Cookie{
					Name:     sessionCookieName,
					Value:    s.token,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteLaxMode,
				})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
		}
		if s.remoteMode && !s.isAuthenticated(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="AgyConnect"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		static.ServeHTTP(w, r)
	})
}
