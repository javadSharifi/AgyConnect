package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/ca"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
)

// Options configures a selective MITM proxy Server.
type Options struct {
	Paths             *config.Paths
	PreferredPort     int
	StrictPort        bool
	Upstream          *netutil.ProxyConfig
	Resolver          *netutil.DoHResolver
	InterceptHosts    map[string]bool
	InterceptAnyPort  bool // Test-only: allow MITM on non-443 ports (e.g. httptest.NewTLSServer).
	UpstreamTLSConfig *tls.Config
	VPNNotifier       VPNNotifier
	ControlHandler    ControlHandler
	MaxConns          int
	TrafficCapture    bool
}

// Server is the local selective MITM HTTP/HTTPS proxy.
type Server struct {
	ca             *ca.Manager
	opts           Options
	upstream       *UpstreamStore
	interceptHosts map[string]bool
	traffic        *TrafficRecorder
	dirTag         string

	ln    net.Listener
	port  int
	token string
	sem   chan struct{}

	quit      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	connsMu   sync.Mutex
	conns     map[net.Conn]struct{}
}

// NewServer constructs a proxy Server with caMgr and opts.
func NewServer(caMgr *ca.Manager, opts Options) (*Server, error) {
	if caMgr == nil {
		return nil, fmt.Errorf("proxy server requires non-nil ca.Manager")
	}
	if opts.PreferredPort <= 0 {
		opts.PreferredPort = config.DefaultPort
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}

	hosts := make(map[string]bool)
	if len(opts.InterceptHosts) > 0 {
		for k, v := range opts.InterceptHosts {
			if v {
				hosts[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))] = true
			}
		}
	} else {
		for k, v := range DefaultInterceptHosts {
			hosts[k] = v
		}
	}

	tok, err := generateToken()
	if err != nil {
		return nil, err
	}

	var dirTag string
	if opts.Paths != nil {
		dirTag = config.ProxyDirTag(opts.Paths.BaseDir)
	}
	return &Server{
		ca:             caMgr,
		opts:           opts,
		upstream:       NewUpstreamStore(),
		interceptHosts: hosts,
		traffic:        NewTrafficRecorder(opts.Paths, opts.TrafficCapture),
		dirTag:         dirTag,
		token:          tok,
		sem:            make(chan struct{}, opts.MaxConns),
		quit:           make(chan struct{}),
		conns:          make(map[net.Conn]struct{}),
	}, nil
}

// Start binds the local listener, persists runtime files, and begins accepting connections.
func (s *Server) Start(ctx context.Context) error {
	ln, port, err := s.bindListener()
	if err != nil {
		return err
	}
	s.ln = ln
	s.port = port

	if err := s.upstream.Set(s.opts.Upstream, port); err != nil {
		_ = ln.Close()
		return err
	}
	if err := s.writeRuntimeFiles(); err != nil {
		_ = ln.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-s.quit
		cancel()
	}()

	s.wg.Add(1)
	go s.acceptLoop(runCtx)
	return nil
}

// Close shuts down the listener, waits for active connections, and cleans up runtime files.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.quit)
		if s.ln != nil {
			err = s.ln.Close()
		}
		s.closeAllConns()
		s.wg.Wait()
		s.removeRuntimeFiles()
	})
	return err
}

func (s *Server) trackConn(c net.Conn, add bool) {
	s.connsMu.Lock()
	if s.conns != nil {
		if add {
			s.conns[c] = struct{}{}
		} else {
			delete(s.conns, c)
		}
	}
	s.connsMu.Unlock()
}

func (s *Server) closeAllConns() {
	s.connsMu.Lock()
	list := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	s.connsMu.Unlock()
	for _, c := range list {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	}
}

// Port returns the bound local TCP port.
func (s *Server) Port() int { return s.port }

// Token returns the runtime control API token.
func (s *Server) Token() string { return s.token }

// Upstream returns the server's UpstreamStore.
func (s *Server) Upstream() *UpstreamStore { return s.upstream }

func (s *Server) isInterceptedHost(host string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return s.interceptHosts[norm]
}

func (s *Server) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				return
			}
		}

		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				s.handleClientConn(ctx, c)
			}(conn)
		case <-s.quit:
			_ = conn.Close()
			return
		default:
			// Never block acceptLoop or starve /_agy_* health & control endpoints when saturated.
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.handleOverflowConn(c)
			}(conn)
		}
	}
}

func (s *Server) bindListener() (net.Listener, int, error) {
	candidates := []int{s.opts.PreferredPort}
	if !s.opts.StrictPort {
		candidates = append(candidates, config.FallbackPorts...)
		candidates = append(candidates, 18899, 28899, 0)
	}

	var lastErr error
	for _, p := range candidates {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			actualPort := ln.Addr().(*net.TCPAddr).Port
			return ln, actualPort, nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("bind proxy listener failed: %w", lastErr)
}

func (s *Server) writeRuntimeFiles() error {
	if s.opts.Paths == nil {
		return nil
	}
	if err := config.AtomicWriteFile(s.opts.Paths.PortFile(), []byte(strconv.Itoa(s.port)), 0o644); err != nil {
		return err
	}
	if err := config.AtomicWriteFile(s.opts.Paths.PIDFile(), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		return err
	}
	return config.AtomicWriteFile(s.opts.Paths.TokenFile(), []byte(s.token), 0o600)
}

func (s *Server) removeRuntimeFiles() {
	if s.opts.Paths == nil {
		return
	}
	if raw, err := os.ReadFile(s.opts.Paths.PIDFile()); err == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid != os.Getpid() {
			return
		}
	}
	_ = os.Remove(s.opts.Paths.PortFile())
	_ = os.Remove(s.opts.Paths.PIDFile())
	_ = os.Remove(s.opts.Paths.TokenFile())
}

func generateToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate control token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
