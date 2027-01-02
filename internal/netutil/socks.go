package netutil

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ProxyConfig holds a parsed upstream proxy configuration.
type ProxyConfig struct {
	Scheme   string
	Host     string
	Port     int
	Username string
	Password string
}

// ParseProxyURL parses an upstream proxy URL supporting http, https, socks5, socks5h, socks4, and socks4a.
func ParseProxyURL(raw string) (*ProxyConfig, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty proxy URL")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL: %w", err)
	}

	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	var defPort int
	switch scheme {
	case "http":
		defPort = 80
	case "https":
		defPort = 443
	case "socks5", "socks5h", "socks4", "socks4a":
		defPort = 1080
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("proxy URL missing host")
	}

	port := defPort
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid proxy port %q", pStr)
		}
		port = p
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	return &ProxyConfig{
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
	}, nil
}

// RedactedString returns a safe string representation with any password masked.
func (p *ProxyConfig) RedactedString() string {
	if p == nil {
		return ""
	}
	hostPort := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	if p.Username != "" || p.Password != "" {
		return fmt.Sprintf("%s://%s:***@%s", p.Scheme, p.Username, hostPort)
	}
	return fmt.Sprintf("%s://%s", p.Scheme, hostPort)
}

func (p *ProxyConfig) urlString() string {
	if p == nil {
		return ""
	}
	u := &url.URL{
		Scheme: p.Scheme,
		Host:   net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
	}
	if p.Username != "" || p.Password != "" {
		u.User = url.UserPassword(p.Username, p.Password)
	}
	return u.String()
}

// DialThroughProxy connects to targetHost:targetPort directly (when proxy is nil) or through proxy.
func DialThroughProxy(ctx context.Context, proxy *ProxyConfig, targetHost string, targetPort int, resolver *DoHResolver) (net.Conn, error) {
	if proxy == nil {
		return DialContext(ctx, targetHost, targetPort, resolver)
	}
	if targetPort < 1 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid target port %d", targetPort)
	}

	conn, err := DialContext(ctx, proxy.Host, proxy.Port, resolver)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxy.RedactedString(), err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		hsDone := make(chan struct{})
		defer close(hsDone)
		go func() {
			select {
			case <-ctx.Done():
				_ = conn.SetDeadline(time.Now())
			case <-hsDone:
			}
		}()
	}

	if proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: proxy.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	var tunneled net.Conn
	switch proxy.Scheme {
	case "http", "https":
		tunneled, err = handshakeHTTPConnect(conn, proxy, targetHost, targetPort)
	case "socks5", "socks5h":
		err = handshakeSOCKS5(conn, proxy, targetHost, targetPort)
		tunneled = conn
	case "socks4", "socks4a":
		err = handshakeSOCKS4(ctx, conn, proxy, targetHost, targetPort, resolver)
		tunneled = conn
	default:
		err = fmt.Errorf("unsupported proxy scheme %q", proxy.Scheme)
	}

	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = tunneled.SetDeadline(time.Time{})
	return tunneled, nil
}

// NewHTTPClient returns an *http.Client that ignores OS proxy env vars and routes via DialThroughProxy.
func NewHTTPClient(proxy *ProxyConfig, timeout time.Duration, resolver *DoHResolver) *http.Client {
	tr := &http.Transport{
		Proxy:               nil, // Ignore HTTP_PROXY / HTTPS_PROXY environment variables.
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("split host port %q: %w", addr, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, fmt.Errorf("parse port %q: %w", portStr, err)
			}
			return DialThroughProxy(ctx, proxy, host, port, resolver)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if strings.EqualFold(req.URL.Scheme, "http") {
				for _, prev := range via {
					if strings.EqualFold(prev.URL.Scheme, "https") {
						return fmt.Errorf("refusing redirect downgrade from https to http (%s)", req.URL.Redacted())
					}
				}
			}
			return nil
		},
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func handshakeHTTPConnect(conn net.Conn, proxy *ProxyConfig, targetHost string, targetPort int) (net.Conn, error) {
	target := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxy.Username != "" || proxy.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(proxy.Username + ":" + proxy.Password))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, fmt.Errorf("write CONNECT request: %w", err)
	}

	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodConnect}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy CONNECT rejected with status %d", resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func handshakeSOCKS5(conn net.Conn, proxy *ProxyConfig, targetHost string, targetPort int) error {
	methods := []byte{0x00}
	if proxy.Username != "" || proxy.Password != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 write greeting: %w", err)
	}

	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		return fmt.Errorf("socks5 read method: %w", err)
	}
	if choice[0] != 0x05 {
		return fmt.Errorf("socks5 invalid version %d", choice[0])
	}

	switch choice[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if err := authSOCKS5UserPass(conn, proxy.Username, proxy.Password); err != nil {
			return err
		}
	default:
		return fmt.Errorf("socks5 unsupported auth method 0x%02x", choice[1])
	}

	req := make([]byte, 0, 32)
	req = append(req, 0x05, 0x01, 0x00)

	cleanHost := strings.TrimSuffix(strings.TrimPrefix(targetHost, "["), "]")
	if ip := net.ParseIP(cleanHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(cleanHost) > 255 {
			return fmt.Errorf("socks5 target host too long")
		}
		req = append(req, 0x03, byte(len(cleanHost)))
		req = append(req, cleanHost...)
	}

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 write connect: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 read reply: %w", err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with code 0x%02x", hdr[1])
	}

	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return fmt.Errorf("socks5 read domain len: %w", err)
		}
		addrLen = int(lb[0])
	default:
		return fmt.Errorf("socks5 unknown atyp 0x%02x", hdr[3])
	}

	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return fmt.Errorf("socks5 read bound addr: %w", err)
	}
	return nil
}

func authSOCKS5UserPass(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("socks5 credentials exceed 255 bytes")
	}
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5 write auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 read auth reply: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 authentication failed (status 0x%02x)", resp[1])
	}
	return nil
}

func handshakeSOCKS4(ctx context.Context, conn net.Conn, proxy *ProxyConfig, targetHost string, targetPort int, resolver *DoHResolver) error {
	cleanHost := strings.TrimSuffix(strings.TrimPrefix(targetHost, "["), "]")
	var ip4 net.IP
	if ip := net.ParseIP(cleanHost); ip != nil {
		ip4 = ip.To4()
	}

	use4a := false
	if ip4 == nil {
		if proxy.Scheme == "socks4a" {
			use4a = true
			ip4 = net.IPv4(0, 0, 0, 1).To4()
		} else {
			ips, err := resolveHostIPs(ctx, cleanHost, resolver)
			if err != nil {
				return fmt.Errorf("socks4 resolve %q: %w", cleanHost, err)
			}
			for _, candidate := range ips {
				if v4 := candidate.To4(); v4 != nil {
					ip4 = v4
					break
				}
			}
			if ip4 == nil {
				return fmt.Errorf("socks4 requires IPv4 address for %q", cleanHost)
			}
		}
	}

	req := make([]byte, 0, 16+len(proxy.Username)+len(cleanHost))
	req = append(req, 0x04, 0x01)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
	req = append(req, portBuf[:]...)
	req = append(req, ip4...)
	req = append(req, proxy.Username...)
	req = append(req, 0x00)
	if use4a {
		req = append(req, cleanHost...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks4 write request: %w", err)
	}

	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("socks4 read reply: %w", err)
	}
	if reply[1] != 0x5A {
		return fmt.Errorf("socks4 connect rejected with code 0x%02x", reply[1])
	}
	return nil
}
