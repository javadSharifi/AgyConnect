package checker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseTrojanPasswordWithColon(t *testing.T) {
	_, out, _, err := ParseLink("trojan://user:pass123@example.com:443?sni=example.com#node")
	if err != nil {
		t.Fatalf("ParseLink error: %v", err)
	}
	settings := out["settings"].(map[string]any)
	if got := settings["password"]; got != "user:pass123" {
		t.Fatalf("password = %q, want %q", got, "user:pass123")
	}
}

func TestParseShadowsocksRejectsPlugin(t *testing.T) {
	_, _, _, err := ParseLink("ss://YWVzLTEyOC1nY206cGFzcw==@1.2.3.4:8388?plugin=obfs-local#ss-obfs")
	if err == nil {
		t.Fatal("expected error for unsupported SIP003 plugin")
	}
}

func TestBuildStreamSettingsRealityDefaultFingerprint(t *testing.T) {
	_, out, _, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=abc&sni=example.com#rel")
	if err != nil {
		t.Fatalf("ParseLink error: %v", err)
	}
	ss := out["streamSettings"].(map[string]any)
	rs := ss["realitySettings"].(map[string]any)
	if got := rs["fingerprint"]; got != "chrome" {
		t.Fatalf("realitySettings.fingerprint = %q, want %q", got, "chrome")
	}
}

func TestFragWriterWriteContextCancelsPromptly(t *testing.T) {
	var buf bytes.Buffer
	fw := &FragWriter{
		dst: &buf,
		cfg: FragCfg{
			Packets:    "tlshello",
			MinLen:     1,
			MaxLen:     1,
			MinDelayMs: 500,
			MaxDelayMs: 500,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := fw.WriteContext(ctx, []byte("hello world"))
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("WriteContext took too long to cancel: %v", elapsed)
	}
}

func TestFragProxyCloseCancelsMidFragmentDelay(t *testing.T) {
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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	fp := NewFragProxy(ln.Addr().String(), []FragCfg{{
		Packets:    "tlshello",
		MinLen:     1,
		MaxLen:     1,
		MinDelayMs: 500,
		MaxDelayMs: 500,
	}})
	if err := fp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(fp.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Send >1 byte so FragWriter enters delay loop.
	if _, err := c.Write([]byte("hello-frag-proxy")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	start := time.Now()
	if err := fp.Close(); err != nil {
		t.Fatalf("fp.Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("FragProxy.Close stalled for %v", elapsed)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestProbeReach_BroadenedHealthyStatuses(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusMethodNotAllowed} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		st, _, errMsg := ProbeReach(context.Background(), nil, 2*time.Second, &ProbeConfig{ReachURL: srv.URL})
		srv.Close()
		if st != code || errMsg != "" {
			t.Fatalf("ProbeReach(%d) = (%d, %q), want (%d, \"\")", code, st, errMsg, code)
		}
	}
}
