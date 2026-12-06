//go:build windows

package sysproxy

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	defaultBypassList   = `localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>`

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

var (
	wininetDLL           = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptW  = wininetDLL.NewProc("InternetSetOptionW")
)

type osProxySnapshot struct {
	Enabled  bool
	Server   string
	Override string
	Services []string
}

// IsSupported reports whether OS system proxy configuration is available on Windows.
func IsSupported() bool {
	return true
}

func queryOSProxy() (osProxySnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return osProxySnapshot{}, err
	}
	defer k.Close()

	var snap osProxySnapshot
	if val, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		snap.Enabled = val != 0
	}
	if val, _, err := k.GetStringValue("ProxyServer"); err == nil {
		snap.Server = strings.TrimSpace(val)
	}
	if val, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		snap.Override = strings.TrimSpace(val)
	}
	return snap, nil
}

func applyOSProxy(host string, port int) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open Windows Internet Settings registry key: %w", err)
	}
	defer k.Close()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}
	if err := k.SetStringValue("ProxyOverride", defaultBypassList); err != nil {
		return fmt.Errorf("set ProxyOverride: %w", err)
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	notifyWinINet()
	return nil
}

func restoreOSProxy(st State) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open Windows Internet Settings registry key: %w", err)
	}
	defer k.Close()

	if st.PrevEnabled && strings.TrimSpace(st.PrevServer) != "" {
		if err := k.SetStringValue("ProxyServer", st.PrevServer); err != nil {
			return err
		}
		if st.PrevOverride != "" {
			_ = k.SetStringValue("ProxyOverride", st.PrevOverride)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
		if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
	} else {
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
		if st.PrevServer != "" {
			_ = k.SetStringValue("ProxyServer", st.PrevServer)
		}
		if st.PrevOverride != "" {
			_ = k.SetStringValue("ProxyOverride", st.PrevOverride)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
	}
	notifyWinINet()
	return nil
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptW.Call(0, internetOptionRefresh, 0, 0)
}
