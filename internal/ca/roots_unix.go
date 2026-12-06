//go:build !windows

package ca

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var unixRootBundlePaths = []string{
	"/etc/ssl/cert.pem",
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/ssl/certs/ca-bundle.crt",
	"/var/lib/ca-certificates/ca-bundle.pem",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/opt/homebrew/etc/openssl@3/cert.pem",
	"/usr/local/etc/openssl@3/cert.pem",
}

func loadSystemRootPEMs(excludeDir string) []byte {
	cleanExclude := filepath.Clean(excludeDir)
	var candidates []string
	if envFile := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); envFile != "" {
		candidates = append(candidates, envFile)
	}
	candidates = append(candidates, unixRootBundlePaths...)
	for _, candidate := range candidates {
		cleanCand := filepath.Clean(candidate)
		if cleanExclude != "" && (cleanCand == cleanExclude || strings.HasPrefix(cleanCand, cleanExclude+string(filepath.Separator))) {
			continue
		}
		data, err := os.ReadFile(cleanCand)
		if err != nil || len(data) == 0 {
			continue
		}
		if hasCertificatePEM(data) {
			if runtime.GOOS == "darwin" {
				if extra := loadDarwinSystemKeychainPEMs(); len(extra) > 0 {
					var combined bytes.Buffer
					combined.Write(data)
					if !bytes.HasSuffix(data, []byte("\n")) {
						combined.WriteByte('\n')
					}
					combined.Write(extra)
					return combined.Bytes()
				}
			}
			return data
		}
	}
	if runtime.GOOS == "darwin" {
		if extra := loadDarwinSystemKeychainPEMs(); len(extra) > 0 {
			return extra
		}
	}
	return nil
}

func loadDarwinSystemKeychainPEMs() []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "security", "find-certificate", "-a", "-p", "/Library/Keychains/System.keychain").Output()
	if err != nil || !hasCertificatePEM(out) {
		return nil
	}
	return out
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
