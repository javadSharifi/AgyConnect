//go:build !windows

package accounts

import (
	"fmt"
	"strings"
)

const dpapiPrefix = "dpapi-b64:"

// ProtectSecret is an explicit pass-through on POSIX (macOS/Linux) platforms.
// Persisted account snapshots are protected by 0600 file permissions ONLY — they
// are NOT encrypted at rest on macOS or Linux. Windows uses DPAPI encryption.
func ProtectSecret(plain string) (string, error) {
	return plain, nil
}

// UnprotectSecret returns val unchanged unless it is Windows DPAPI-encrypted.
func UnprotectSecret(val string) (string, error) {
	if strings.HasPrefix(val, dpapiPrefix) {
		return "", fmt.Errorf("cannot decrypt Windows DPAPI secret on non-Windows OS")
	}
	return val, nil
}
