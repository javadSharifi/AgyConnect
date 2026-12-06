//go:build darwin

package sysproxy

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

type osProxySnapshot struct {
	Enabled  bool
	Server   string
	Override string
	Services []string
}

// IsSupported reports whether OS system proxy configuration is available on macOS.
func IsSupported() bool {
	_, err := exec.LookPath("networksetup")
	return err == nil
}

func listNetworkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("no active macOS network services found")
	}
	return services, nil
}

func queryOSProxy() (osProxySnapshot, error) {
	services, err := listNetworkServices()
	if err != nil {
		return osProxySnapshot{}, err
	}
	snap := osProxySnapshot{Services: services}
	for _, svc := range services {
		for _, flag := range []string{"-getwebproxy", "-getsecurewebproxy"} {
			out, err := exec.Command("networksetup", flag, svc).Output()
			if err != nil {
				continue
			}
			var enabled bool
			var server, port string
			for _, line := range strings.Split(string(out), "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch k {
				case "Enabled":
					enabled = strings.EqualFold(v, "Yes")
				case "Server":
					server = v
				case "Port":
					port = v
				}
			}
			if enabled && server != "" && port != "" && port != "0" {
				snap.Enabled = true
				snap.Server = net.JoinHostPort(server, port)
				return snap, nil
			}
		}
	}
	return snap, nil
}

func applyOSProxy(host string, port int) error {
	services, err := listNetworkServices()
	if err != nil {
		return err
	}
	portStr := strconv.Itoa(port)
	var firstErr error
	applied := 0
	for _, svc := range services {
		if err := exec.Command("networksetup", "-setwebproxy", svc, host, portStr).Run(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_ = exec.Command("networksetup", "-setsecurewebproxy", svc, host, portStr).Run()
		_ = exec.Command("networksetup", "-setproxybypassdomains", svc, "localhost", "127.0.0.1", "::1", "*.local").Run()
		_ = exec.Command("networksetup", "-setwebproxystate", svc, "on").Run()
		_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "on").Run()
		applied++
	}
	if applied == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

func restoreOSProxy(st State) error {
	services := st.Services
	if len(services) == 0 {
		var err error
		services, err = listNetworkServices()
		if err != nil {
			return err
		}
	}
	if st.PrevEnabled && st.PrevServer != "" {
		if prevHost, prevPort, err := net.SplitHostPort(st.PrevServer); err == nil && prevHost != "" && prevPort != "" {
			for _, svc := range services {
				_ = exec.Command("networksetup", "-setwebproxy", svc, prevHost, prevPort).Run()
				_ = exec.Command("networksetup", "-setsecurewebproxy", svc, prevHost, prevPort).Run()
				_ = exec.Command("networksetup", "-setwebproxystate", svc, "on").Run()
				_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "on").Run()
			}
			return nil
		}
	}
	for _, svc := range services {
		_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
		_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
	}
	return nil
}
