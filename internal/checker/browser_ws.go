package checker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// cdpWS is a minimal RFC 6455 WebSocket client for loopback CDP communication.
// It buffers incoming bytes in rxBuf so partial reads never drop frame header bytes.
type cdpWS struct {
	conn  net.Conn
	rxBuf bytes.Buffer
	mu    sync.Mutex
}

func dialCDPWS(ctx context.Context, wsURL string) (*cdpWS, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	hostPort := u.Host
	if !strings.Contains(hostPort, ":") {
		hostPort += ":80"
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, wsKey,
	)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket handshake status %d", resp.StatusCode)
	}
	expAccept := computeWSAccept(wsKey)
	if resp.Header.Get("Sec-WebSocket-Accept") != expAccept {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket invalid Sec-WebSocket-Accept")
	}

	ws := &cdpWS{conn: conn}
	if n := br.Buffered(); n > 0 {
		extra := make([]byte, n)
		_, _ = io.ReadFull(br, extra)
		ws.rxBuf.Write(extra)
	}
	return ws, nil
}

func computeWSAccept(key string) string {
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (w *cdpWS) WriteText(msg []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writeFrame(0x1, msg)
}

func (w *cdpWS) writeFrame(opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	idx := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}

	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[idx:idx+4], mask[:])
	idx += 4

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}

	if _, err := w.conn.Write(hdr[:idx]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

// ReadMessage reads a complete WebSocket message, buffering partial reads safely.
func (w *cdpWS) ReadMessage(timeout time.Duration) ([]byte, error) {
	if timeout > 0 {
		_ = w.conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = w.conn.SetReadDeadline(time.Time{}) }()
	}

	var assembled bytes.Buffer
	for {
		fin, opcode, payload, err := w.readOneFrame()
		if err != nil {
			return nil, err
		}
		if opcode == 0x8 {
			return nil, io.EOF
		}
		if opcode == 0x9 {
			_ = w.writeFrame(0xA, payload)
			continue
		}
		if opcode == 0xA {
			continue
		}
		assembled.Write(payload)
		if fin {
			return assembled.Bytes(), nil
		}
	}
}

func (w *cdpWS) readOneFrame() (fin bool, opcode byte, payload []byte, err error) {
	tmp := make([]byte, 4096)
	for {
		buf := w.rxBuf.Bytes()
		if len(buf) >= 2 {
			b0, b1 := buf[0], buf[1]
			fin = (b0 & 0x80) != 0
			opcode = b0 & 0x0F
			masked := (b1 & 0x80) != 0
			plen := uint64(b1 & 0x7F)
			off := 2
			haveHdr := true

			switch plen {
			case 126:
				if len(buf) < 4 {
					haveHdr = false
				} else {
					plen = uint64(binary.BigEndian.Uint16(buf[2:4]))
					off = 4
				}
			case 127:
				if len(buf) < 10 {
					haveHdr = false
				} else {
					plen = binary.BigEndian.Uint64(buf[2:10])
					off = 10
				}
			}
			if haveHdr {
				const maxWSFrameBytes = 16 << 20 // 16 MiB
				if plen > maxWSFrameBytes {
					return false, 0, nil, fmt.Errorf("websocket frame too large (%d bytes)", plen)
				}
				maskLen := 0
				if masked {
					maskLen = 4
				}
				totalNeeded := off + maskLen + int(plen)
				if len(buf) >= totalNeeded {
					// Consume full frame atomically from rxBuf.
					frame := make([]byte, totalNeeded)
					_, _ = w.rxBuf.Read(frame)
					data := frame[off+maskLen:]
					if masked {
						m := frame[off : off+4]
						for i := range data {
							data[i] ^= m[i%4]
						}
					}
					return fin, opcode, data, nil
				}
			}
		}

		n, rErr := w.conn.Read(tmp)
		if n > 0 {
			w.rxBuf.Write(tmp[:n])
		}
		if rErr != nil {
			return false, 0, nil, rErr
		}
	}
}

func (w *cdpWS) Close() error {
	return w.conn.Close()
}
