//go:build !darwin && !linux && !windows

package cli

func isInteractiveTTY() bool {
	return false
}

func enableRawTTY() (func(), bool) {
	return func() {}, false
}
