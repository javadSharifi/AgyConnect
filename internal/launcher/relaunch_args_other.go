//go:build !windows

package launcher

// CaptureLaunchArgs returns safe persistent launch flags from a running Antigravity root process.
// Currently implemented for Windows restarts; returns nil on Unix platforms.
func CaptureLaunchArgs(_ string) []string {
	return nil
}
