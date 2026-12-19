package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
)

const (
	agyShimHopEnvKey = "AGY_SHIM_HOP"
	maxAgyShimHops   = 3
)

func isAgyShimInvocation(arg0 string) bool {
	if launcher.IsManagedChild() {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimSpace(arg0), `\`, `/`)
	base := strings.ToLower(filepath.Base(norm))
	base = strings.TrimSuffix(base, ".exe")
	return base == "agy"
}

func runAgyShim(args []string) int {
	hop := parseShimHop(os.Getenv(agyShimHopEnvKey))
	if hop >= maxAgyShimHops {
		fmt.Fprintf(os.Stderr, "Error: agy shim loop detected (%s=%d); real 'agy' CLI binary not found\n", agyShimHopEnvKey, hop)
		return 1
	}

	paths, err := config.ResolvePaths("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: resolve agyconnect state dir: %v\n", err)
		return 1
	}

	realAgy := launcher.FindRealAgyCLI(paths)
	if realAgy == "" {
		fmt.Fprintln(os.Stderr, "Error: real 'agy' CLI binary not found in PATH or default install directories.")
		return 1
	}

	envMap := make(map[string]string)
	envMap[agyShimHopEnvKey] = strconv.Itoa(hop + 1)

	if paths != nil && !launcher.IsProxyPaused(paths) {
		preferredPort := defaultPortFromEnv()
		port := launcher.FindHealthyPort(preferredPort, paths, true)
		if port == 0 && !isOfflineInfoArgs(args) {
			selfExe := resolveAgyConnectExe()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			startedPort, startErr := launcher.StartProxyDaemon(ctx, paths, preferredPort, selfExe)
			cancel()
			if startErr != nil {
				fmt.Fprintf(os.Stderr, "Warning: agyconnect proxy failed to start (%v); launching agy directly.\n", startErr)
			} else {
				port = startedPort
			}
		}
		if port > 0 {
			for k, v := range launcher.ProxyEnvForPort(port, false, paths.CABundle()) {
				envMap[k] = v
			}
		}
	}

	childEnv := mergeChildEnv(os.Environ(), envMap)
	code, execErr := execRealAgy(realAgy, args, childEnv)
	if execErr != nil {
		fmt.Fprintf(os.Stderr, "Error: execute %q: %v\n", realAgy, execErr)
		if code == 0 {
			return 1
		}
	}
	return code
}

func resolveAgyConnectExe() string {
	selfExe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = resolved
	}
	norm := strings.ReplaceAll(strings.TrimSpace(selfExe), `\`, `/`)
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(norm)), ".exe")
	if base != "agy" && selfExe != "" {
		return selfExe
	}
	if p, err := exec.LookPath("agyconnect"); err == nil {
		return p
	}
	return selfExe
}

func parseShimHop(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func isOfflineInfoArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-v", "--help", "-h", "help":
			return true
		}
	}
	last := args[len(args)-1]
	return last == "--help" || last == "-h"
}
