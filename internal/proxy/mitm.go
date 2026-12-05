package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

const (
	proxyIdleTimeout = 60 * time.Second
	dialAttemptDelay = 150 * time.Millisecond
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (s *Server) handleClientConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(proxyIdleTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		s.handleConnect(ctx, conn, br, req)
		return
	}

	if strings.HasPrefix(req.URL.Path, "/_agy_") && req.URL.Host == "" {
		_ = req.Body.Close()
		handleControlConn(conn, req, s.token, s.opts.ControlHandler)
		return
	}

	s.handlePlainHTTP(ctx, conn, req)
}

func (s *Server) handleConnect(ctx context.Context, clientConn net.Conn, br *bufio.Reader, req *http.Request) {
	_ = req.Body.Close()

	host, port, err := parseConnectTarget(req.Host)
	if err != nil {
		writeSimpleResponse(clientConn, http.StatusBadRequest, nil, []byte("invalid CONNECT target"))
		return
	}

	if netutil.IsSelfProxy(host, port, s.Port()) {
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("self-loop rejected"))
		return
	}

	if (port == 443 || s.opts.InterceptAnyPort) && s.isInterceptedHost(host) {
		s.handleMITMConnect(ctx, clientConn, br, host, port)
		return
	}

	upConn, err := s.dialUpstreamWithRetry(ctx, host, port)
	if err != nil {
		if s.opts.VPNNotifier != nil {
			s.opts.VPNNotifier.NoteFailure(err.Error())
		}
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("upstream dial failed"))
		return
	}
	defer upConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if s.opts.VPNNotifier != nil {
		s.opts.VPNNotifier.NoteSuccess()
	}

	var src net.Conn = clientConn
	if br.Buffered() > 0 {
		src = &bufferedConn{Conn: clientConn, r: br}
	}
	relayBidirectional(ctx, src, upConn)
}

func (s *Server) handleMITMConnect(ctx context.Context, clientConn net.Conn, br *bufio.Reader, host string, port int) {
	tlsCfg, err := s.ca.LeafTLSConfig(host)
	if err != nil {
		writeSimpleResponse(clientConn, http.StatusInternalServerError, nil, []byte("leaf cert error"))
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	rawClient := clientConn
	if br.Buffered() > 0 {
		rawClient = &bufferedConn{Conn: clientConn, r: br}
	}

	tlsClient := tls.Server(rawClient, tlsCfg)
	if err := tlsClient.HandshakeContext(ctx); err != nil {
		return
	}
	defer tlsClient.Close()

	s.serveMITMSession(ctx, tlsClient, host, port)
}

func (s *Server) serveMITMSession(ctx context.Context, clientTLS *tls.Conn, host string, port int) {
	br := bufio.NewReader(clientTLS)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = clientTLS.SetReadDeadline(time.Now().Add(proxyIdleTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = clientTLS.SetReadDeadline(time.Time{})

		if ShouldRewriteForHosts(host, req.URL.Path, s.interceptHosts) {
			s.handleRewrittenRequest(ctx, clientTLS, req, host, port)
			return
		}

		keepAlive := s.forwardMITMStream(ctx, clientTLS, req, host, port)
		if !keepAlive {
			return
		}
	}
}

func (s *Server) handleRewrittenRequest(ctx context.Context, clientTLS *tls.Conn, req *http.Request, host string, port int) {
	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		_, _ = io.WriteString(clientTLS, "HTTP/1.1 100 Continue\r\n\r\n")
		req.Header.Del("Expect")
	}

	reqBody, err := readCappedBody(req.Body, MaxRewriteBody)
	_ = req.Body.Close()
	if err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeSimpleResponse(clientTLS, http.StatusRequestEntityTooLarge, nil, []byte("request body too large"))
			return
		}
		writeSimpleResponse(clientTLS, http.StatusBadRequest, nil, []byte("read request body failed"))
		return
	}

	upTLS, err := s.dialUpstreamTLS(ctx, host, port)
	if err != nil {
		if s.opts.VPNNotifier != nil {
			s.opts.VPNNotifier.NoteFailure(err.Error())
		}
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream TLS failed"))
		return
	}
	defer upTLS.Close()

	outReq := req.Clone(ctx)
	outReq.URL.Scheme = "https"
	outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
	outReq.RequestURI = ""
	outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	outReq.ContentLength = int64(len(reqBody))
	outReq.Header.Set("Accept-Encoding", "gzip, deflate")
	outReq.Header.Set("Connection", "close")

	if err := outReq.Write(upTLS); err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream write failed"))
		return
	}

	upReader := bufio.NewReader(upTLS)
	resp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream read failed"))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden && s.opts.VPNNotifier != nil {
		s.opts.VPNNotifier.NoteBlocked("upstream 403")
	} else if resp.StatusCode < 500 && s.opts.VPNNotifier != nil {
		s.opts.VPNNotifier.NoteSuccess()
	}

	acceptsGzip := strings.Contains(strings.ToLower(req.Header.Get("Accept-Encoding")), "gzip")
	outBody, outHdr, err := RewriteResponse(resp, req.Method, acceptsGzip)
	if err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("rewrite failed"))
		return
	}
	writeSimpleResponse(clientTLS, resp.StatusCode, outHdr, outBody)
}

func (s *Server) forwardMITMStream(ctx context.Context, clientTLS *tls.Conn, req *http.Request, host string, port int) bool {
	defer req.Body.Close()
	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		_, _ = io.WriteString(clientTLS, "HTTP/1.1 100 Continue\r\n\r\n")
		req.Header.Del("Expect")
	}

	upTLS, err := s.dialUpstreamTLS(ctx, host, port)
	if err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream TLS failed"))
		return false
	}
	defer upTLS.Close()

	outReq := req.Clone(ctx)
	outReq.URL.Scheme = "https"
	outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
	outReq.RequestURI = ""
	outReq.Header.Set("Connection", "close")
	if err := outReq.Write(upTLS); err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream write failed"))
		return false
	}

	resp, err := http.ReadResponse(bufio.NewReader(upTLS), outReq)
	if err != nil {
		writeSimpleResponse(clientTLS, http.StatusBadGateway, nil, []byte("upstream read failed"))
		return false
	}
	defer resp.Body.Close()

	resp.Header.Set("Connection", "close")
	_ = resp.Write(clientTLS)
	return false
}

func (s *Server) handlePlainHTTP(ctx context.Context, clientConn net.Conn, req *http.Request) {
	defer req.Body.Close()
	targetHost := req.URL.Hostname()
	if targetHost == "" {
		targetHost = extractHostOnly(req.Host)
	}
	port := 80
	if pStr := req.URL.Port(); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil {
			port = p
		}
	}
	if targetHost == "" || netutil.IsSelfProxy(targetHost, port, s.Port()) {
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("invalid or self-loop target"))
		return
	}

	upConn, err := s.dialUpstreamWithRetry(ctx, targetHost, port)
	if err != nil {
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("upstream dial failed"))
		return
	}
	defer upConn.Close()

	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Set("Connection", "close")
	if err := outReq.Write(upConn); err != nil {
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("upstream write failed"))
		return
	}

	resp, err := http.ReadResponse(bufio.NewReader(upConn), outReq)
	if err != nil {
		writeSimpleResponse(clientConn, http.StatusBadGateway, nil, []byte("upstream read failed"))
		return
	}
	defer resp.Body.Close()
	resp.Header.Set("Connection", "close")
	_ = resp.Write(clientConn)
}

func (s *Server) dialUpstreamWithRetry(ctx context.Context, host string, port int) (net.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := netutil.DialThroughProxy(dCtx, s.upstream.Get(), host, port, s.opts.Resolver)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt+1) * dialAttemptDelay):
			}
		}
	}
	return nil, lastErr
}

func (s *Server) dialUpstreamTLS(ctx context.Context, host string, port int) (*tls.Conn, error) {
	raw, err := s.dialUpstreamWithRetry(ctx, host, port)
	if err != nil {
		return nil, err
	}
	var tlsCfg *tls.Config
	if s.opts.UpstreamTLSConfig != nil {
		tlsCfg = s.opts.UpstreamTLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = host
	}
	tlsConn := tls.Client(raw, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func parseConnectTarget(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if !strings.Contains(s, ":") || (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) {
		host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		return host, 443, nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	go copySide(a, b)
	go copySide(b, a)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		_ = a.Close()
		_ = b.Close()
		<-done
	}
}
