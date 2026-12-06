//go:build linux

package sysproxy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

type osProxySnapshot struct {
	Enabled  bool
	Server   string
	Override string
	Services []string
}

// IsSupported reports whether GNOME gsettings system proxy configuration is available.
func IsSupported() bool {
	if config.IsHeadless() {
		return false
	}
	if desktop := strings.ToLower(strings.TrimSpace(os.Getenv("XDG_CURRENT_DESKTOP"))); desktop != "" {
		if strings.Contains(desktop, "kde") || strings.Contains(desktop, "plasma") {
			return false
		}
	}
	_, err := exec.LookPath("gsettings")
	return err == nil
}

func queryOSProxy() (osProxySnapshot, error) {
	if !IsSupported() {
		return osProxySnapshot{}, fmt.Errorf("gsettings unavailable")
	}
	modeOut, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil {
		return osProxySnapshot{}, err
	}
	mode := strings.Trim(strings.TrimSpace(string(modeOut)), "'\"")
	if mode != "manual" {
		return osProxySnapshot{Enabled: false}, nil
	}
	hostOut, _ := exec.Command("gsettings", "get", "org.gnome.system.proxy.https", "host").Output()
	portOut, _ := exec.Command("gsettings", "get", "org.gnome.system.proxy.https", "port").Output()
	host := strings.Trim(strings.TrimSpace(string(hostOut)), "'\"")
	port := strings.TrimSpace(string(portOut))
	if host == "" || port == "" || port == "0" {
		return osProxySnapshot{Enabled: false}, nil
	}
	return osProxySnapshot{
		Enabled: true,
		Server:  net.JoinHostPort(host, port),
	}, nil
}

func applyOSProxy(host string, port int) error {
	if !IsSupported() {
		return fmt.Errorf("system proxy requires GNOME gsettings on desktop Linux")
	}
	portStr := strconv.Itoa(port)
	cmds := [][]string{
		{"gsettings", "set", "org.gnome.system.proxy.http", "host", host},
		{"gsettings", "set", "org.gnome.system.proxy.http", "port", portStr},
		{"gsettings", "set", "org.gnome.system.proxy.https", "host", host},
		{"gsettings", "set", "org.gnome.system.proxy.https", "port", portStr},
		{"gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1', '*.local']"},
		{"gsettings", "set", "org.gnome.system.proxy", "mode", "manual"},
	}
	for _, args := range cmds {
		if err := exec.Command(args[0], args[1:]...).Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(args, " "), err)
		}
	}
	return nil
}

func restoreOSProxy(st State) error {
	if !IsSupported() {
		return nil
	}
	if st.PrevEnabled && st.PrevServer != "" {
		if prevHost, prevPort, err := net.SplitHostPort(st.PrevServer); err == nil && prevHost != "" && prevPort != "" {
			cmds := [][]string{
				{"gsettings", "set", "org.gnome.system.proxy.http", "host", prevHost},
				{"gsettings", "set", "org.gnome.system.proxy.http", "port", prevPort},
				{"gsettings", "set", "org.gnome.system.proxy.https", "host", prevHost},
				{"gsettings", "set", "org.gnome.system.proxy.https", "port", prevPort},
				{"gsettings", "set", "org.gnome.system.proxy", "mode", "manual"},
			}
			for _, args := range cmds {
				if err := exec.Command(args[0], args[1:]...).Run(); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").Run()
}
