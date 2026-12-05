//go:build !windows && !darwin && !linux

package sysproxy

type osProxySnapshot struct {
	Enabled  bool
	Server   string
	Override string
	Services []string
}

// IsSupported reports whether OS system proxy configuration is available.
func IsSupported() bool { return false }

func queryOSProxy() (osProxySnapshot, error) { return osProxySnapshot{}, nil }
func applyOSProxy(string, int) error         { return nil }
func restoreOSProxy(State) error             { return nil }
