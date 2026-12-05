//go:build !windows

package accounts

import (
	"fmt"
	"strings"
)

const dpapiPrefix = "dpapi-b64:"

// ProtectSecret is a pass-through on POSIX platforms (files are protected with 0600 permissions).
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
