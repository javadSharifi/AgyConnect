package checker

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const fragMaxConns = 128

// FragCfg defines a single TCP fragmentation rule.
type FragCfg struct {
	Packets    string
	MinLen     int
	MaxLen     int
	MinDelayMs int
	MaxDelayMs int
	MaxSplit   int
}

// ParseFinalmask extracts fragmentation configs from an Xray finalmask object.
func ParseFinalmask(raw map[string]any) ([]FragCfg, error) {
	if raw == nil {
		return nil, nil
	}
	tcpVal, ok := raw["tcp"]
	if !ok {
		return nil, nil
	}
	var items []any
	switch v := tcpVal.(type) {
	case []any:
		items = v
	case map[string]any:
		items = []any{v}
	default:
		return nil, fmt.Errorf("finalmask.tcp has unsupported type %T", tcpVal)
	}

	var cfgs []FragCfg
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		if typ != "fragment" {
			continue
		}
		settings, _ := m["settings"].(map[string]any)
		if settings == nil {
			settings = m
		}
		minL, maxL := parseRange(settings["length"], settings["lengths"], 10, 20)
		minD, maxD := parseRange(settings["delay"], settings["delays"], 10, 20)
		pkts, _ := settings["packets"].(string)
		if pkts == "" {
			pkts = "tlshello"
		}
		cfgs = append(cfgs, FragCfg{
			Packets:    strings.ToLower(pkts),
			MinLen:     minL,
			MaxLen:     maxL,
			MinDelayMs: minD,
			MaxDelayMs: maxD,
			MaxSplit:   anyToInt(settings["maxSplit"]),
		})
	}
	return cfgs, nil
}

func parseRange(primary, alt any, defMin, defMax int) (int, int) {
	val := primary
	if val == nil {
		val = alt
	}
	s, ok := val.(string)
	if !ok || strings.TrimSpace(s) == "" {
		if n := anyToInt(val); n > 0 {
			return n, n
		}
		return defMin, defMax
	}
	parts := strings.SplitN(strings.TrimSpace(s), "-", 2)
	a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err1 != nil || a <= 0 {
		return defMin, defMax
	}
	if len(parts) == 1 {
		return a, a
	}
	b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err2 != nil || b < a {
		return a, a
	}
	return a, b
}

// FragWriter fragments initial TLS ClientHello / TCP packets written to dst.
type FragWriter struct {
	dst       io.Writer
	cfg       FragCfg
	ctx       context.Context
	wroteOnce bool
}

// ChainWriters wraps dst in one or more FragWriters.
func ChainWriters(dst io.Writer, cfgs []FragCfg) io.Writer {
	return ChainWritersContext(context.Background(), dst, cfgs)
}

// ChainWritersContext wraps dst in one or more FragWriters bound to ctx for cancellable delays.
func ChainWritersContext(ctx context.Context, dst io.Writer, cfgs []FragCfg) io.Writer {
	if ctx == nil {
		ctx = context.Background()
	}
	w := dst
	for i := len(cfgs) - 1; i >= 0; i-- {
		w = &FragWriter{dst: w, cfg: cfgs[i], ctx: ctx}
	}
	return w
}

func (f *FragWriter) Write(p []byte) (int, error) {
	ctx := f.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return f.WriteContext(ctx, p)
}

// WriteContext writes p to dst with configured fragmentation and context-cancellable delays.
func (f *FragWriter) WriteContext(ctx context.Context, p []byte) (int, error) {
	if f.wroteOnce && f.cfg.Packets == "tlshello" {
		return f.dst.Write(p)
	}
	f.wroteOnce = true

	total := 0
	splits := 0
	for len(p) > 0 {
		if f.cfg.MaxSplit > 0 && splits >= f.cfg.MaxSplit {
			n, err := f.dst.Write(p)
			return total + n, err
		}
		chunk := f.cfg.MinLen
		if f.cfg.MaxLen > f.cfg.MinLen {
			chunk += rand.IntN(f.cfg.MaxLen - f.cfg.MinLen + 1)
		}
		if chunk <= 0 || chunk > len(p) {
			chunk = len(p)
		}
		n, err := f.dst.Write(p[:chunk])
		total += n
		if err != nil {
			return total, err
		}
		p = p[chunk:]
		splits++
		if len(p) > 0 && f.cfg.MaxDelayMs > 0 {
			delay := f.cfg.MinDelayMs
			if f.cfg.MaxDelayMs > f.cfg.MinDelayMs {
				delay += rand.IntN(f.cfg.MaxDelayMs - f.cfg.MinDelayMs + 1)
			}
			if delay > 0 {
				t := time.NewTimer(time.Duration(delay) * time.Millisecond)
				select {
				case <-ctx.Done():
					t.Stop()
					return total, ctx.Err()
				case <-t.C:
				}
			}
		}
	}
	return total, nil
}

// FragProxy is a local loopback TCP forwarder that applies FragWriter to outbound connections.
type FragProxy struct {
	targetAddr string
	cfgs       []FragCfg

	ln        net.Listener
	port      int
	ctx       context.Context
	cancel    context.CancelFunc
	sem       chan struct{}
	quit      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewFragProxy creates a FragProxy targeting targetAddr with cfgs.
func NewFragProxy(targetAddr string, cfgs []FragCfg) *FragProxy {
	return &FragProxy{
		targetAddr: targetAddr,
		cfgs:       cfgs,
		sem:        make(chan struct{}, fragMaxConns),
		quit:       make(chan struct{}),
	}
}

// Start binds 127.0.0.1:0 and begins forwarding connections.
func (fp *FragProxy) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	fp.ctx, fp.cancel = context.WithCancel(ctx)
	fp.ln = ln
	fp.port = ln.Addr().(*net.TCPAddr).Port

	fp.wg.Add(1)
	go fp.acceptLoop(fp.ctx)
	return nil
}

// Port returns the bound loopback port.
func (fp *FragProxy) Port() int { return fp.port }

// Close stops the listener and waits for active connections to finish.
func (fp *FragProxy) Close() error {
	var err error
	fp.closeOnce.Do(func() {
		close(fp.quit)
		if fp.cancel != nil {
			fp.cancel()
		}
		if fp.ln != nil {
			err = fp.ln.Close()
		}
		fp.wg.Wait()
	})
	return err
}

func (fp *FragProxy) acceptLoop(ctx context.Context) {
	defer fp.wg.Done()
	for {
		conn, err := fp.ln.Accept()
		if err != nil {
			return
		}
		select {
		case fp.sem <- struct{}{}:
			fp.wg.Add(1)
			go func(c net.Conn) {
				defer fp.wg.Done()
				defer func() { <-fp.sem }()
				fp.handleConn(ctx, c)
			}(conn)
		case <-fp.quit:
			_ = conn.Close()
			return
		case <-ctx.Done():
			_ = conn.Close()
			return
		default:
			// Reject immediately when at max concurrency instead of stalling acceptLoop.
			_ = conn.Close()
		}
	}
}

func (fp *FragProxy) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	up, err := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", fp.targetAddr)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()

	// Critical invariant: clear dial deadline immediately so idle tunnels never drop.
	_ = up.SetDeadline(time.Time{})

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	go func() {
		select {
		case <-fp.quit:
			connCancel()
		case <-connCtx.Done():
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream (fragmented)
	go func() {
		defer wg.Done()
		fp.copyFragmented(connCtx, client, up)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Upstream -> Client
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, up)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-fp.quit:
		_ = client.Close()
		_ = up.Close()
		<-done
	case <-ctx.Done():
		_ = client.Close()
		_ = up.Close()
		<-done
	}
}

func (fp *FragProxy) copyFragmented(ctx context.Context, src net.Conn, dst net.Conn) {
	fw := ChainWritersContext(ctx, dst, fp.cfgs)
	var buf [16389]byte
	_ = src.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := src.Read(buf[:])
	if n == 0 {
		_ = src.SetReadDeadline(time.Time{})
		return
	}
	if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		total := 5 + recLen
		if recLen > 0 && total <= len(buf) {
			if n < total {
				if _, rErr := io.ReadFull(src, buf[n:total]); rErr == nil {
					n = total
				}
			}
			_ = src.SetReadDeadline(time.Time{})
			if n >= total {
				if _, wErr := fw.Write(buf[:total]); wErr != nil {
					return
				}
				if n > total {
					if _, wErr := dst.Write(buf[total:n]); wErr != nil {
						return
					}
				}
				if err == nil {
					_, _ = io.Copy(dst, src)
				}
				return
			}
		}
	}
	_ = src.SetReadDeadline(time.Time{})
	if _, wErr := fw.Write(buf[:n]); wErr != nil {
		return
	}
	if err == nil {
		_, _ = io.Copy(dst, src)
	}
}
