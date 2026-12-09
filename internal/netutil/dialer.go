package netutil

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// IsLoopbackHost reports whether host refers to a local loopback or unspecified address.
func IsLoopbackHost(host string) bool {
	clean := normalizeHost(host)
	if idx := strings.IndexByte(clean, '%'); idx != -1 {
		clean = clean[:idx]
	}
	if clean == "localhost" || clean == "0.0.0.0" || clean == "::" {
		return true
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified()
}

// IsSelfProxy reports whether (host, port) points back to our own local proxy listener.
func IsSelfProxy(host string, port int, listenPort int) bool {
	if listenPort <= 0 || port <= 0 {
		return false
	}
	return port == listenPort && IsLoopbackHost(host)
}

// DialContext connects to host:port using system DNS first and falling back to DoH on DNS failure.
func DialContext(ctx context.Context, host string, port int, resolver *DoHResolver) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}

	clean := strings.TrimSpace(host)
	clean = strings.TrimPrefix(clean, "[")
	clean = strings.TrimSuffix(clean, "]")
	if clean == "" {
		return nil, fmt.Errorf("empty target host")
	}

	dialer := &net.Dialer{}
	portStr := strconv.Itoa(port)

	if ip := net.ParseIP(clean); ip != nil {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
	}

	ips, err := resolveHostIPs(ctx, clean, resolver)
	if err != nil {
		return nil, err
	}

	ordered := interleaveIPs(ips)
	var lastErr error
	for _, ip := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(ordered) > 1 {
			attemptCtx, cancel = context.WithTimeout(ctx, 3*time.Second)
		}
		conn, dialErr := dialer.DialContext(attemptCtx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if cancel != nil {
			cancel()
		}
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}

	if lastErr == nil {
		return nil, fmt.Errorf("dial %s:%d: no addresses available", clean, port)
	}
	return nil, lastErr
}

// IsPoisonedOrPrivateDNS reports whether ips appear to be DNS sinkhole/poisoned
// addresses (e.g. 10.10.34.0/24, 192.0.0.0/24) or exclusively non-public IPs.
func IsPoisonedOrPrivateDNS(ips []net.IP) bool {
	if len(ips) == 0 {
		return false
	}
	allNonPublic := true
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			// Iran telecom DNS poisoning / sinkhole range 10.10.34.0/24
			if v4[0] == 10 && v4[1] == 10 && v4[2] == 34 {
				return true
			}
			// RFC 6890 IETF protocol assignments / DNS sinkholes (e.g. 192.0.0.88)
			if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
				return true
			}
			// CGNAT / FakeIP (100.64.0.0/10), Benchmark / FakeIP (198.18.0.0/15), and TEST-NET ranges
			isFakeOrReserved := (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
				(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
				(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
				(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
				(v4[0] == 203 && v4[1] == 0 && v4[2] == 113)
			if isFakeOrReserved {
				continue
			}
		}
		if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() {
			allNonPublic = false
		}
	}
	return allNonPublic
}

func resolveHostIPs(ctx context.Context, host string, resolver *DoHResolver) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err == nil && len(addrs) > 0 {
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			if a.IP != nil {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) > 0 && (resolver == nil || !IsPoisonedOrPrivateDNS(ips)) {
			return ips, nil
		}
	}

	if resolver != nil && ctx.Err() == nil {
		dohIPs, dohErr := resolver.Resolve(ctx, host)
		if dohErr == nil && len(dohIPs) > 0 {
			return dohIPs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("dns lookup %q failed (%v) and doh failed (%w)", host, err, dohErr)
		}
		return nil, dohErr
	}

	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no IP addresses resolved for %q", host)
}

func interleaveIPs(ips []net.IP) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}

	out := make([]net.IP, 0, len(ips))
	maxLen := len(v4)
	if len(v6) > maxLen {
		maxLen = len(v6)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}
