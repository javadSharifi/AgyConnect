package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/ca"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestTrafficRecorder_CapturesAndRedactsMITMStreams(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	caMgr, err := ca.NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := caMgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1internal:loadCodeAssist":
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"aicode-consumers","ineligibleTiers":["x"],"access_token":"ya29.supersecret"}`))
		case "/v1internal:retrieveUserQuotaSummary":
			_, _ = w.Write([]byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-5h","remainingFraction":0.76}]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	srv, err := NewServer(caMgr, Options{
		Paths:             paths,
		PreferredPort:     0,
		InterceptHosts:    map[string]bool{u.Hostname(): true},
		InterceptAnyPort:  true,
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
		TrafficCapture:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://127.0.0.1:" + strings.Split(srv.ln.Addr().String(), ":")[1])
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, ep := range []struct {
		path string
		body string
	}{
		{"/v1internal:loadCodeAssist", `{"metadata":{"ideType":"ANTIGRAVITY"},"refresh_token":"1//secret-rt"}`},
		{"/v1internal:retrieveUserQuotaSummary", `{"project":"aicode-consumers"}`},
	} {
		req, _ := http.NewRequest(http.MethodPost, upstream.URL+ep.path, strings.NewReader(ep.body))
		req.Header.Set("Authorization", "Bearer ya29.live-bearer-secret")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", ep.path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d", ep.path, resp.StatusCode)
		}
	}

	var entries []TrafficEntry
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, err = TailTrafficLog(paths, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 captured MITM entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Kind != "mitm_rewrite" || entries[0].Path != "/v1internal:loadCodeAssist" {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[0].ReqHeaders["Authorization"] != "[REDACTED]" {
		t.Fatalf("expected Authorization header redacted, got %q", entries[0].ReqHeaders["Authorization"])
	}
	if strings.Contains(entries[0].ReqBody, "1//secret-rt") || strings.Contains(entries[0].RespBody, "ya29.supersecret") {
		t.Fatalf("expected body secrets redacted, req=%q resp=%q", entries[0].ReqBody, entries[0].RespBody)
	}
	if entries[1].Kind != "mitm_stream" || entries[1].Path != "/v1internal:retrieveUserQuotaSummary" {
		t.Fatalf("unexpected second entry: %+v", entries[1])
	}
	if !strings.Contains(entries[1].RespBody, "gemini-5h") {
		t.Fatalf("expected quota response body captured, got %q", entries[1].RespBody)
	}

	// Verify pause marker disables recording.
	if err := SetTrafficPaused(paths, true); err != nil {
		t.Fatal(err)
	}
	if !IsTrafficPaused(paths) {
		t.Fatal("expected IsTrafficPaused=true")
	}
	_ = (&bufferedConn{Conn: &net.TCPConn{}, r: bufio.NewReader(strings.NewReader(""))}).CloseWrite()
}

func TestTrafficRedactionAndFilteredTail(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	rec := NewTrafficRecorder(paths, true)

	// Empty log returns non-nil empty slice.
	empty, err := TailTrafficLogFiltered(paths, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	// Verify query/form/URL-encoded redaction helpers.
	rp := redactPath("/oauth/callback?access_token=ya29.abc&client_secret=GOCSPX-xyz12345678901234567890&safe=1")
	if strings.Contains(rp, "ya29.abc") || strings.Contains(rp, "GOCSPX-") || !strings.Contains(rp, "safe=1") {
		t.Fatalf("unexpected redactPath result: %q", rp)
	}
	rb, _ := redactBodyText([]byte("grant_type=refresh_token&refresh_token=1%2F%2Fsecret-rt&client_secret=GOCSPX-abc12345678901234567890"), "")
	if strings.Contains(rb, "secret-rt") || strings.Contains(rb, "GOCSPX-") || !strings.Contains(rb, "grant_type=refresh_token") {
		t.Fatalf("unexpected redactBodyText form result: %q", rb)
	}

	// Filtering must apply before tail limit so newer non-matching entries do not hide matches.
	rec.Record(TrafficEntry{Kind: "mitm_rewrite", Host: "cloudcode-pa.googleapis.com", Path: "/v1internal:loadCodeAssist", Status: 200})
	for i := 0; i < 5; i++ {
		rec.Record(TrafficEntry{Kind: "connect", Host: "example.com", Port: 443, Status: 200})
	}
	matched, err := TailTrafficLogFiltered(paths, 2, "loadCodeAssist")
	if err != nil {
		t.Fatal(err)
	}
	if len(matched) != 1 || matched[0].Path != "/v1internal:loadCodeAssist" {
		t.Fatalf("expected loadCodeAssist entry to survive tail limit after filter, got %+v", matched)
	}
}

func TestTrafficRecorder_RecordsMITMUpstreamErrors(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	caMgr, err := ca.NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := caMgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	// Bind and immediately close a port so upstream TLS dial fails.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	u, _ := url.Parse("https://" + deadAddr)
	srv, err := NewServer(caMgr, Options{
		Paths:             paths,
		PreferredPort:     0,
		InterceptHosts:    map[string]bool{u.Hostname(): true},
		InterceptAnyPort:  true,
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
		TrafficCapture:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://127.0.0.1:" + strings.Split(srv.ln.Addr().String(), ":")[1])
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, _ := http.NewRequest(http.MethodPost, u.String()+"/v1internal:retrieveUserQuotaSummary", strings.NewReader(`{"project":"p"}`))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected proxy 502 response, got err: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}

	entries, err := TailTrafficLogFiltered(paths, 10, "retrieveUserQuotaSummary")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Status != http.StatusBadGateway || entries[0].Error == "" {
		t.Fatalf("expected recorded MITM 502 error entry, got %+v", entries)
	}
}

func TestTrafficRecorder_SkipsPrivateHostPlainHTTPErrors(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	caMgr, err := ca.NewManager(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := caMgr.EnsureCA(); err != nil {
		t.Fatal(err)
	}

	// Accept and immediately close connection so plain HTTP ReadResponse fails on loopback.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	srv, err := NewServer(caMgr, Options{
		Paths:          paths,
		PreferredPort:  0,
		TrafficCapture: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://127.0.0.1:" + strings.Split(srv.ln.Addr().String(), ":")[1])
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	resp, err := client.Get("http://" + ln.Addr().String() + "/private-plain-err")
	if err != nil {
		t.Fatalf("expected proxy 502 response, got err: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}

	entries, err := TailTrafficLog(paths, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected private/local plain HTTP errors not to be recorded, got %+v", entries)
	}
}
