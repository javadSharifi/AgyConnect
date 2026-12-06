package netutil

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	minDoHTTL = 30 * time.Second
	maxDoHTTL = 300 * time.Second
	defDoHTTL = 60 * time.Second
)

// ErrDoHSkipped is returned when a host is an IP literal, localhost, or single-label name.
var ErrDoHSkipped = errors.New("doh resolution skipped for local or literal host")

var defaultDoHEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/resolve",
}

type dohCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

// DoHResolver resolves domain names over DNS-over-HTTPS with a bounded TTL cache.
type DoHResolver struct {
	endpoints []string
	client    *http.Client

	mu    sync.RWMutex
	cache map[string]dohCacheEntry
}

// NewDoHResolver creates a DoHResolver using the provided endpoints or defaults.
func NewDoHResolver(endpoints ...string) *DoHResolver {
	tr := &http.Transport{
		Proxy:               nil, // Never loop through system proxy for DoH.
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   3 * time.Second,
	}
	return NewDoHResolverWithClient(client, endpoints...)
}

// NewDoHResolverWithClient creates a DoHResolver with a custom HTTP client.
func NewDoHResolverWithClient(client *http.Client, endpoints ...string) *DoHResolver {
	eps := endpoints
	if len(eps) == 0 {
		eps = append([]string(nil), defaultDoHEndpoints...)
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &DoHResolver{
		endpoints: eps,
		client:    client,
		cache:     make(map[string]dohCacheEntry),
	}
}

// Resolve queries A and AAAA records for host over DoH, using the TTL cache when valid.
func (r *DoHResolver) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	clean := normalizeHost(host)
	if shouldSkipDoH(clean) {
		return nil, ErrDoHSkipped
	}

	if cached, ok := r.getCached(clean); ok {
		return cached, nil
	}

	var (
		allIPs []net.IP
		minTTL = maxDoHTTL
		hasTTL bool
		lastErr error
	)

	for _, ep := range r.endpoints {
		var (
			ips4, ips6 []net.IP
			ttl4, ttl6 time.Duration
			err4, err6 error
			wg         sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			ips4, ttl4, err4 = r.queryRecord(ctx, ep, clean, "A")
		}()
		go func() {
			defer wg.Done()
			ips6, ttl6, err6 = r.queryRecord(ctx, ep, clean, "AAAA")
		}()
		wg.Wait()

		if err4 != nil && err6 != nil {
			lastErr = errors.Join(err4, err6)
			continue
		}

		allIPs = append(allIPs, ips4...)
		allIPs = append(allIPs, ips6...)

		if err4 == nil && ttl4 > 0 {
			if !hasTTL || ttl4 < minTTL {
				minTTL = ttl4
				hasTTL = true
			}
		}
		if err6 == nil && ttl6 > 0 {
			if !hasTTL || ttl6 < minTTL {
				minTTL = ttl6
				hasTTL = true
			}
		}

		if len(allIPs) > 0 {
			break
		}
	}

	if len(allIPs) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("doh resolve %q: %w", clean, lastErr)
		}
		return nil, fmt.Errorf("doh resolve %q: no records found", clean)
	}

	ttl := defDoHTTL
	if hasTTL {
		ttl = clampTTL(minTTL)
	}
	r.setCached(clean, allIPs, ttl)
	return cloneIPs(allIPs), nil
}

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func (r *DoHResolver) queryRecord(ctx context.Context, endpoint, host, qtype string) ([]net.IP, time.Duration, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, 0, fmt.Errorf("parse doh endpoint %q: %w", endpoint, err)
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", qtype)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("build doh request: %w", err)
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("doh status %d from %s", resp.StatusCode, endpoint)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("read doh response: %w", err)
	}

	var parsed dohJSONResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, 0, fmt.Errorf("decode doh json: %w", err)
	}
	if parsed.Status != 0 {
		return nil, 0, fmt.Errorf("doh dns status %d", parsed.Status)
	}

	var (
		ips    []net.IP
		minTTL time.Duration
	)
	for _, ans := range parsed.Answer {
		// Type 1 = A, Type 28 = AAAA
		if ans.Type != 1 && ans.Type != 28 {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(ans.Data))
		if ip == nil {
			continue
		}
		ips = append(ips, ip)
		if ans.TTL > 0 {
			d := time.Duration(ans.TTL) * time.Second
			if minTTL == 0 || d < minTTL {
				minTTL = d
			}
		}
	}
	return ips, minTTL, nil
}

func (r *DoHResolver) getCached(host string) ([]net.IP, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.cache[host]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return cloneIPs(entry.ips), true
}

func (r *DoHResolver) setCached(host string, ips []net.IP, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache[host] = dohCacheEntry{
		ips:       cloneIPs(ips),
		expiresAt: time.Now().Add(ttl),
	}
}

func clampTTL(d time.Duration) time.Duration {
	if d < minDoHTTL {
		return minDoHTTL
	}
	if d > maxDoHTTL {
		return maxDoHTTL
	}
	return d
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func shouldSkipDoH(cleanHost string) bool {
	if cleanHost == "" || cleanHost == "localhost" {
		return true
	}
	if net.ParseIP(cleanHost) != nil {
		return true
	}
	return !strings.Contains(cleanHost, ".")
}

func cloneIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out[i] = cp
	}
	return out
}
