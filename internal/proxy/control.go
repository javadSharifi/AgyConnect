package proxy

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// ControlHandler handles local proxy control API requests.
type ControlHandler interface {
	VPNStatus() any
	VPNReload() any
}

func handleControlConn(conn net.Conn, req *http.Request, token string, handler ControlHandler, captureEnabled bool, dirTag string, certificateStatus func() string) {
	status, hdr, body := dispatchControl(req, token, handler)
	if req.URL.Path == "/_agy_proxy_health" && status == http.StatusOK {
		certStatus := "UNKNOWN"
		if certificateStatus != nil {
			certStatus = certificateStatus()
		}
		hdr.Set("X-Agy-Certificate", certStatus)
		if captureEnabled {
			hdr.Set("X-Agy-Proxy-Capture", "1")
		}
		if dirTag != "" {
			hdr.Set("X-Agy-Proxy-Dir", dirTag)
		}
	}
	writeSimpleResponse(conn, status, hdr, body)
}

func dispatchControl(req *http.Request, token string, handler ControlHandler) (int, http.Header, []byte) {
	hdr := make(http.Header)
	hdr.Set("X-Agy-Proxy", "1")
	hdr.Set("X-Agy-Proxy-PID", strconv.Itoa(os.Getpid()))
	hdr.Set("Connection", "close")

	switch req.URL.Path {
	case "/_agy_proxy_health":
		if req.Method != http.MethodGet {
			return http.StatusMethodNotAllowed, hdr, []byte("method not allowed")
		}
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		return http.StatusOK, hdr, []byte("ok")

	case "/_agy_vpn_status":
		if req.Method != http.MethodGet {
			return http.StatusMethodNotAllowed, hdr, []byte("method not allowed")
		}
		if code, msg := validateControlAuth(req, token); code != 0 {
			return code, hdr, []byte(msg)
		}
		var payload any = map[string]any{"status": "ok"}
		if handler != nil {
			payload = handler.VPNStatus()
		}
		return marshalControlJSON(hdr, payload)

	case "/_agy_vpn_reload":
		if req.Method != http.MethodPost {
			return http.StatusMethodNotAllowed, hdr, []byte("method not allowed")
		}
		if code, msg := validateControlAuth(req, token); code != 0 {
			return code, hdr, []byte(msg)
		}
		var payload any = map[string]any{"reloaded": true}
		if handler != nil {
			payload = handler.VPNReload()
		}
		return marshalControlJSON(hdr, payload)

	default:
		return http.StatusNotFound, hdr, []byte("not found")
	}
}

func validateControlAuth(req *http.Request, token string) (int, string) {
	host := extractHostOnly(req.Host)
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return http.StatusBadRequest, "invalid Host header"
	}
	provided := req.Header.Get("X-Agy-Token")
	if token == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
		return http.StatusForbidden, "forbidden"
	}
	return 0, ""
}

func marshalControlJSON(hdr http.Header, payload any) (int, http.Header, []byte) {
	data, err := json.Marshal(payload)
	if err != nil {
		return http.StatusInternalServerError, hdr, []byte("marshal error")
	}
	hdr.Set("Content-Type", "application/json")
	return http.StatusOK, hdr, data
}

func extractHostOnly(hostPort string) string {
	h := strings.TrimSpace(hostPort)
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.ToLower(h)
}

func writeSimpleResponse(conn net.Conn, status int, hdr http.Header, body []byte) {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Status"
	}
	if hdr == nil {
		hdr = make(http.Header)
	}
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	if hdr.Get("Connection") == "" {
		hdr.Set("Connection", "close")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, statusText)
	for k, vals := range hdr {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	_, _ = io.WriteString(conn, b.String())
	if len(body) > 0 {
		_, _ = conn.Write(body)
	}
}
