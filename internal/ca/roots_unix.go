//go:build !windows

package ca

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
)

var unixRootBundlePaths = []string{
	"/etc/ssl/cert.pem",
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/opt/homebrew/etc/openssl@3/cert.pem",
	"/usr/local/etc/openssl@3/cert.pem",
}

func loadSystemRootPEMs(excludeDir string) []byte {
	cleanExclude := filepath.Clean(excludeDir)
	for _, candidate := range unixRootBundlePaths {
		cleanCand := filepath.Clean(candidate)
		if cleanExclude != "" && (cleanCand == cleanExclude || strings.HasPrefix(cleanCand, cleanExclude+string(filepath.Separator))) {
			continue
		}
		data, err := os.ReadFile(cleanCand)
		if err != nil || len(data) == 0 {
			continue
		}
		if hasCertificatePEM(data) {
			return data
		}
	}
	return nil
}

func hasCertificatePEM(data []byte) bool {
	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && len(block.Bytes) > 0 {
			return true
		}
	}
	return false
}
