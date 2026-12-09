//go:build windows

package accounts

import (
	"encoding/base64"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	dpapiPrefix            = "dpapi-b64:"
	cryptProtectUIForbidden = 0x1
)

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// ProtectSecret encrypts plain using Windows DPAPI and returns a dpapi-b64: prefixed string.
func ProtectSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if strings.HasPrefix(plain, dpapiPrefix) {
		return plain, nil
	}
	raw := []byte(plain)
	inBlob := dataBlob{
		cbData: uint32(len(raw)),
		pbData: &raw[0],
	}
	var outBlob dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(&inBlob)
	if r1 == 0 {
		return "", fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer func() {
		_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	}()

	enc := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	cp := make([]byte, len(enc))
	copy(cp, enc)
	return dpapiPrefix + base64.StdEncoding.EncodeToString(cp), nil
}

// UnprotectSecret decrypts a dpapi-b64: string, or returns val unchanged if unprefixed.
func UnprotectSecret(val string) (string, error) {
	if !strings.HasPrefix(val, dpapiPrefix) {
		return val, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, dpapiPrefix))
	if err != nil {
		return "", fmt.Errorf("decode dpapi base64: %w", err)
	}
	if len(raw) == 0 {
		return "", nil
	}
	inBlob := dataBlob{
		cbData: uint32(len(raw)),
		pbData: &raw[0],
	}
	var outBlob dataBlob
	r1, _, callErr := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(&inBlob)
	if r1 == 0 {
		return "", fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}
	defer func() {
		_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	}()

	plain := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	res := string(plain)
	clear(plain)
	return res, nil
}
