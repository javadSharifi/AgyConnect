//go:build windows

package ca

import (
	"bytes"
	"encoding/pem"
	"syscall"
	"unsafe"
)

func loadSystemRootPEMs(_ string) []byte {
	storeName, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil
	}

	store, err := syscall.CertOpenSystemStore(0, storeName)
	if err != nil || store == 0 {
		return nil
	}
	defer func() {
		_ = syscall.CertCloseStore(store, 0)
	}()

	var buf bytes.Buffer
	var prev *syscall.CertContext
	for {
		ctx, err := syscall.CertEnumCertificatesInStore(store, prev)
		if err != nil || ctx == nil {
			break
		}
		prev = ctx

		if ctx.EncodedCert == nil || ctx.Length == 0 {
			continue
		}
		der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
		derCopy := make([]byte, len(der))
		copy(derCopy, der)

		_ = pem.Encode(&buf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: derCopy,
		})
	}
	return buf.Bytes()
}
