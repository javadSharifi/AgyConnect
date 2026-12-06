package netutil

import (
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

var proxyEnvVars = []string{
	"HTTPS_PROXY", "https_proxy",
	"HTTP_PROXY", "http_proxy",
	"ALL_PROXY", "all_proxy",
}

// DetectSystemProxy inspects environment proxy variables, skips excluded loopback ports,
// verifies TCP reachability within 350ms, and returns a normalized proxy URL or "".
func DetectSystemProxy(excludePorts map[int]bool) string {
	for _, key := range proxyEnvVars {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		cfg, err := ParseProxyURL(raw)
		if err != nil {
			continue
		}
		if IsLoopbackHost(cfg.Host) && excludePorts[cfg.Port] {
			continue
		}
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		conn, err := net.DialTimeout("tcp", addr, 350*time.Millisecond)
		if err != nil {
			continue
		}
		_ = conn.Close()
		return cfg.urlString()
	}
	return ""
}

// IsTUNIP reports whether ip falls within known TUN VPN interface ranges
// (172.19.0.*, 198.18.*, or 198.19.*).
func IsTUNIP(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 172 && v4[1] == 19 && v4[2] == 0 {
		return true
	}
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return true
	}
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	if v4[0] == 10 {
		return true
	}
	return false
}

// DetectTUNConflict checks the local outbound IP via a UDP socket to 1.1.1.1:53
// and returns the IP if it matches a known TUN VPN range, or "" otherwise.
func DetectTUNConflict() string {
	conn, err := net.DialTimeout("udp", "1.1.1.1:53", 500*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || udpAddr.IP == nil {
		return ""
	}
	ipStr := udpAddr.IP.String()
	if IsTUNIP(ipStr) {
		return ipStr
	}
	return ""
}
