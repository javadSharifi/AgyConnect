package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/updater"
)

const startupReadyEnvKey = "AGY_STARTUP_READY_FILE"

func signalStartupReady() {
	p := strings.TrimSpace(os.Getenv(startupReadyEnvKey))
	if p == "" {
		return
	}
	_ = os.WriteFile(p, []byte("ready\n"), 0o600)
}

// monitorChildStartup monitors a restarted child process until it either signals readiness
// via readyFile, exits unexpectedly, or exceeds startupTimeout (in which case it kills the
// child, waits for termination so file handles are released, and rolls back exe from exe.old).
func monitorChildStartup(
	waitCh <-chan error,
	killFn func() error,
	readyFile string,
	exe string,
	startupTimeout time.Duration,
) error {
	if startupTimeout <= 0 {
		startupTimeout = 15 * time.Second
	}
	timer := time.NewTimer(startupTimeout)
	defer timer.Stop()

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	rollback := func(cause error) error {
		if _, statErr := os.Stat(exe + ".old"); statErr == nil {
			if rbErr := updater.RollbackBinary(exe, exe+".old"); rbErr != nil {
				return fmt.Errorf("%w; rollback failed (%v)", cause, rbErr)
			}
			return fmt.Errorf("%w; rolled back to previous binary", cause)
		}
		return cause
	}

	for {
		if readyFile != "" {
			if _, err := os.Stat(readyFile); err == nil {
				_ = os.Remove(readyFile)
				// Child is healthy and committed; wait normally for its full lifetime.
				return <-waitCh
			}
		}
		select {
		case waitErr := <-waitCh:
			if readyFile != "" {
				if _, err := os.Stat(readyFile); err == nil {
					_ = os.Remove(readyFile)
					return waitErr
				}
			}
			if waitErr != nil {
				return rollback(fmt.Errorf("updated binary exited during startup (%v)", waitErr))
			}
			return nil
		case <-timer.C:
			if readyFile != "" {
				if _, err := os.Stat(readyFile); err == nil {
					_ = os.Remove(readyFile)
					return <-waitCh
				}
			}
			if killFn != nil {
				if kErr := killFn(); kErr != nil {
					// Still drain waitCh briefly in case process already exited.
					select {
					case <-waitCh: //nolint:errcheck
					case <-time.After(2 * time.Second):
						return fmt.Errorf("updated binary startup timed out (%s) and kill failed: %w", startupTimeout, kErr)
					}
				} else {
					<-waitCh //nolint:errcheck
				}
			}
			// Final check in case readyFile was written right as timeout fired.
			if readyFile != "" {
				if _, err := os.Stat(readyFile); err == nil {
					_ = os.Remove(readyFile)
					return fmt.Errorf("updated binary terminated after startup race")
				}
			}
			return rollback(fmt.Errorf("updated binary hung during startup (exceeded %s)", startupTimeout))
		case <-ticker.C:
		}
	}
}
