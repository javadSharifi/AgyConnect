package netutil

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProxyURL(t *testing.T) {
	tests := []struct {
		raw      string
		wantErr  bool
		scheme   string
		host     string
		port     int
		user     string
		pass     string
		redacted string
	}{
		{raw: "127.0.0.1:8080", scheme: "http", host: "127.0.0.1", port: 8080, redacted: "http://127.0.0.1:8080"},
		{raw: "http://proxy.local", scheme: "http", host: "proxy.local", port: 80, redacted: "http://proxy.local:80"},
		{raw: "https://proxy.local", scheme: "https", host: "proxy.local", port: 443, redacted: "https://proxy.local:443"},
		{raw: "socks5://user:secret@127.0.0.1:1080", scheme: "socks5", host: "127.0.0.1", port: 1080, user: "user", pass: "secret", redacted: "socks5://user:***@127.0.0.1:1080"},
		{raw: "socks5h://[::1]:9050", scheme: "socks5h", host: "::1", port: 9050, redacted: "socks5h://[::1]:9050"},
		{raw: "socks4://10.0.0.1", scheme: "socks4", host: "10.0.0.1", port: 1080, redacted: "socks4://10.0.0.1:1080"},
		{raw: "socks4a://10.0.0.1:1081", scheme: "socks4a", host: "10.0.0.1", port: 1081, redacted: "socks4a://10.0.0.1:1081"},
		{raw: "", wantErr: true},
		{raw: "ftp://127.0.0.1:21", wantErr: true},
		{raw: "http://127.0.0.1:99999", wantErr: true},
		{raw: "http://:8080", wantErr: true},
	}

	for _, tc := range tests {
		cfg, err := ParseProxyURL(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseProxyURL(%q) expected error, got nil", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseProxyURL(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if cfg.Scheme != tc.scheme || cfg.Host != tc.host || cfg.Port != tc.port || cfg.Username != tc.user || cfg.Password != tc.pass {
			t.Errorf("ParseProxyURL(%q) = %+v", tc.raw, cfg)
		}
		if got := cfg.RedactedString(); got != tc.redacted {
			t.Errorf("RedactedString(%q) = %q, want %q", tc.raw, got, tc.redacted)
		}
	}
}

func TestIsLoopbackAndSelfProxy(t *testing.T) {
	loopbacks := []string{"localhost", "LOCALHOST", "127.0.0.1", "127.0.1.1", "::1", "[::1]", "0.0.0.0", "::"}
	for _, h := range loopbacks {
		if !IsLoopbackHost(h) {
			t.Errorf("IsLoopbackHost(%q) = false, want true", h)
		}
	}

	nonLoopbacks := []string{"1.1.1.1", "8.8.8.8", "example.com", ""}
	for _, h := range nonLoopbacks {
		if IsLoopbackHost(h) {
			t.Errorf("IsLoopbackHost(%q) = true, want false", h)
		}
	}

	if !IsSelfProxy("127.0.0.1", 8899, 8899) {
		t.Error("expected IsSelfProxy true for 127.0.0.1:8899")
	}
	if IsSelfProxy("127.0.0.1", 8899, 8900) {
		t.Error("expected IsSelfProxy false when ports differ")
	}
	if IsSelfProxy("1.1.1.1", 8899, 8899) {
		t.Error("expected IsSelfProxy false for non-loopback")
	}
}

func TestDialThroughHTTPConnectProxy(t *testing.T) {
	for _, withAuth := range []bool{false, true} {
		name := "no-auth"
		if withAuth {
			name = "basic-auth"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()

				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					errCh <- err
					return
				}
				if req.Method != http.MethodConnect || req.Host != "example.com:443" {
					errCh <- fmt.Errorf("unexpected request: %s %s", req.Method, req.Host)
					return
				}
				if withAuth {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:pass123"))
					if req.Header.Get("Proxy-Authorization") != want {
						_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
						errCh <- fmt.Errorf("missing/bad auth header: %q", req.Header.Get("Proxy-Authorization"))
						return
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.WriteString(conn, "HELLO_TUNNEL")
				errCh <- nil
			}()

			port := ln.Addr().(*net.TCPAddr).Port
			proxyCfg := &ProxyConfig{Scheme: "http", Host: "127.0.0.1", Port: port}
			if withAuth {
				proxyCfg.Username = "alice"
				proxyCfg.Password = "pass123"
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := DialThroughProxy(ctx, proxyCfg, "example.com", 443, nil)
			if err != nil {
				t.Fatalf("DialThroughProxy error: %v", err)
			}
			defer c.Close()

			buf, err := io.ReadAll(c)
			if err != nil {
				t.Fatalf("read from tunnel: %v", err)
			}
			if string(buf) != "HELLO_TUNNEL" {
				t.Fatalf("got %q, want HELLO_TUNNEL", string(buf))
			}
			if sErr := <-errCh; sErr != nil {
				t.Fatalf("server error: %v", sErr)
			}
		})
	}
}

func TestDialThroughSOCKS5Proxy(t *testing.T) {
	for _, withAuth := range []bool{false, true} {
		name := "no-auth"
		if withAuth {
			name = "user-pass"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()

				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					errCh <- err
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					errCh <- err
					return
				}

				if withAuth {
					if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
						errCh <- err
						return
					}
					var authHdr [2]byte
					if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
						errCh <- err
						return
					}
					u := make([]byte, authHdr[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						errCh <- err
						return
					}
					var pLen [1]byte
					if _, err := io.ReadFull(conn, pLen[:]); err != nil {
						errCh <- err
						return
					}
					p := make([]byte, pLen[0])
					if _, err := io.ReadFull(conn, p); err != nil {
						errCh <- err
						return
					}
					if string(u) != "bob" || string(p) != "s3cr3t" {
						_, _ = conn.Write([]byte{0x01, 0x01})
						errCh <- fmt.Errorf("bad credentials %q/%q", u, p)
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					errCh <- err
					return
				}
				if reqHdr[0] != 0x05 || reqHdr[1] != 0x01 || reqHdr[3] != 0x03 {
					errCh <- fmt.Errorf("unexpected connect hdr: %v", reqHdr)
					return
				}
				var dLen [1]byte
				if _, err := io.ReadFull(conn, dLen[:]); err != nil {
					errCh <- err
					return
				}
				domain := make([]byte, dLen[0])
				if _, err := io.ReadFull(conn, domain); err != nil {
					errCh <- err
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					errCh <- err
					return
				}
				if string(domain) != "api.example.org" || binary.BigEndian.Uint16(portBuf[:]) != 443 {
					errCh <- fmt.Errorf("unexpected target %s:%d", domain, binary.BigEndian.Uint16(portBuf[:]))
					return
				}

				// Reply success with 127.0.0.1:0
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_, _ = io.WriteString(conn, "SOCKS5_OK")
				errCh <- nil
			}()

			port := ln.Addr().(*net.TCPAddr).Port
			proxyCfg := &ProxyConfig{Scheme: "socks5", Host: "127.0.0.1", Port: port}
			if withAuth {
				proxyCfg.Username = "bob"
				proxyCfg.Password = "s3cr3t"
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := DialThroughProxy(ctx, proxyCfg, "api.example.org", 443, nil)
			if err != nil {
				t.Fatalf("DialThroughProxy(socks5) error: %v", err)
			}
			defer c.Close()

			buf, err := io.ReadAll(c)
			if err != nil {
				t.Fatalf("read from socks5 tunnel: %v", err)
			}
			if string(buf) != "SOCKS5_OK" {
				t.Fatalf("got %q, want SOCKS5_OK", string(buf))
			}
			if sErr := <-errCh; sErr != nil {
				t.Fatalf("server error: %v", sErr)
			}
		})
	}
}

func TestDoHResolver(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		qtype := r.URL.Query().Get("type")
		w.Header().Set("Content-Type", "application/dns-json")
		if qtype == "A" {
			_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":1,"TTL":10,"data":"93.184.216.34"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":28,"TTL":120,"data":"2606:2800:220:1:248:1893:25c8:1946"}]}`)
	}))
	defer srv.Close()

	res := NewDoHResolverWithClient(srv.Client(), srv.URL)
	ctx := context.Background()

	for _, skip := range []string{"127.0.0.1", "::1", "localhost", "intranet"} {
		if _, err := res.Resolve(ctx, skip); !errors.Is(err, ErrDoHSkipped) {
			t.Errorf("Resolve(%q) err = %v, want ErrDoHSkipped", skip, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 DoH hits for skipped hosts, got %d", hits.Load())
	}

	ips, err := res.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("Resolve(example.com) error = %v", err)
	}
	if len(ips) != 2 {
		t.Fatalf("expected 2 IPs, got %d (%v)", len(ips), ips)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 DoH requests (A + AAAA), got %d", hits.Load())
	}

	// Second call should hit cache without any HTTP request.
	ips2, err := res.Resolve(ctx, "example.com")
	if err != nil || len(ips2) != 2 {
		t.Fatalf("cached Resolve(example.com) = %v, %v", ips2, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected cache hit with still 2 requests, got %d", hits.Load())
	}
}

func TestIsTUNIPAndDetectSystemProxy(t *testing.T) {
	if !IsTUNIP("172.19.0.1") || !IsTUNIP("198.18.0.1") || !IsTUNIP("198.19.255.1") {
		t.Error("expected TUN IPs to return true")
	}
	if IsTUNIP("192.168.1.10") || IsTUNIP("172.20.0.1") || IsTUNIP("not-an-ip") {
		t.Error("expected non-TUN / invalid IPs to return false")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:"+strconv.Itoa(port))

	if got := DetectSystemProxy(map[int]bool{port: true}); got != "" {
		t.Fatalf("expected excluded port to return empty, got %q", got)
	}
	got := DetectSystemProxy(map[int]bool{port + 1: true})
	want := "http://127.0.0.1:" + strconv.Itoa(port)
	if !strings.EqualFold(got, want) {
		t.Fatalf("DetectSystemProxy = %q, want %q", got, want)
	}

	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", want)
	if got := DetectSystemProxy(map[int]bool{port: true}); got != "" {
		t.Fatalf("expected excluded port for lowercase https_proxy to return empty, got %q", got)
	}
	if got := DetectSystemProxy(nil); !strings.EqualFold(got, want) {
		t.Fatalf("DetectSystemProxy(lowercase) = %q, want %q", got, want)
	}
}

func TestDialThroughProxy_CancelWithoutDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Accept and hold connection silent (tarpit)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(5 * time.Second)
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	_, err = DialThroughProxy(ctx, &ProxyConfig{Scheme: "socks5", Host: "127.0.0.1", Port: port}, "example.com", 443, nil)
	if err == nil {
		t.Fatal("expected error after context cancellation")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("DialThroughProxy took too long to abort on cancel: %v", time.Since(start))
	}
}

func TestIsPoisonedOrPrivateDNS(t *testing.T) {
	cases := []struct {
		name string
		ips  []string
		want bool
	}{
		{"sinkhole_192_0_0_88", []string{"192.0.0.88"}, true},
		{"sinkhole_10_10_34", []string{"10.10.34.35"}, true},
		{"fakeip_198_18", []string{"198.18.0.1"}, true},
		{"cgnat_100_64", []string{"100.64.0.2"}, true},
		{"public_google", []string{"142.250.74.10"}, false},
		{"mixed_sinkhole_192_0_0", []string{"142.250.74.10", "192.0.0.88"}, true},
	}
	for _, tc := range cases {
		var parsed []net.IP
		for _, s := range tc.ips {
			parsed = append(parsed, net.ParseIP(s))
		}
		if got := IsPoisonedOrPrivateDNS(parsed); got != tc.want {
			t.Errorf("%s: IsPoisonedOrPrivateDNS(%v) = %v, want %v", tc.name, tc.ips, got, tc.want)
		}
	}
}

func TestIsTUNInterface(t *testing.T) {
	if !isTUNInterface(net.Interface{Name: "utun4"}) {
		t.Fatal("expected utun4 to be detected as TUN")
	}
	if !isTUNInterface(net.Interface{Name: "NordLynx", Flags: net.FlagPointToPoint}) {
		t.Fatal("expected PointToPoint NordLynx to be detected as TUN")
	}
	if isTUNInterface(net.Interface{Name: "en0"}) {
		t.Fatal("expected en0 not to be detected as TUN")
	}
}
