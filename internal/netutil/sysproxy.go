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
// and returns the IP if it belongs to a TUN VPN interface, or "" otherwise.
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
	if !IsTUNIP(ipStr) {
		return ""
	}
	// For RFC1918 10.0.0.0/8 or CGNAT 100.64.0.0/10, confirm the owning interface
	// is actually a TUN/point-to-point adapter rather than a regular LAN/Wi-Fi router.
	if v4 := udpAddr.IP.To4(); v4 != nil && (v4[0] == 10 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127)) {
		if known, isTUN := isIPOnTUNInterface(udpAddr.IP); known && !isTUN {
			return ""
		}
	}
	return ipStr
}

func isIPOnTUNInterface(target net.IP) (known bool, isTUN bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, false
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(target) {
				return true, isTUNInterface(iface)
			}
		}
	}
	return false, false
}

func isTUNInterface(iface net.Interface) bool {
	if iface.Flags&net.FlagPointToPoint != 0 {
		return true
	}
	name := strings.ToLower(iface.Name)
	for _, prefix := range []string{"utun", "tun", "tap", "wg", "nord", "wintun", "ppp", "tailscale"} {
		if strings.HasPrefix(name, prefix) || strings.Contains(name, prefix) {
			return true
		}
	}
	return false
}
