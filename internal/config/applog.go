package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxAppLogBytes = 5 * 1024 * 1024

// AppLogger writes structured, size-bounded diagnostic logs to agyconnect.log.
type AppLogger struct {
	mu   sync.Mutex
	path string
}

var (
	defaultLogMu sync.Mutex
	defaultLog   *AppLogger
)

// InitAppLogger initializes the global AppLogger next to exePath, falling back to paths.BaseDir.
func InitAppLogger(paths *Paths, exePath string) *AppLogger {
	logPath := resolveWritableLogPath(paths, exePath)
	l := &AppLogger{path: logPath}

	defaultLogMu.Lock()
	defaultLog = l
	defaultLogMu.Unlock()
	return l
}

// DefaultLogger returns the global AppLogger, initializing a fallback if needed.
func DefaultLogger() *AppLogger {
	defaultLogMu.Lock()
	l := defaultLog
	defaultLogMu.Unlock()
	if l != nil {
		return l
	}
	p, _ := ResolvePaths("")
	return InitAppLogger(p, "")
}

func resolveWritableLogPath(paths *Paths, exePath string) string {
	if exePath == "" {
		exePath, _ = os.Executable()
	}
	if exePath != "" {
		cand := filepath.Join(filepath.Dir(exePath), "agyconnect.log")
		if f, err := os.OpenFile(cand, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			_ = f.Close()
			return cand
		}
	}
	if paths != nil {
		_ = EnsureDir(paths.BaseDir, 0o700)
		return filepath.Join(paths.BaseDir, "agyconnect.log")
	}
	return filepath.Join(os.TempDir(), "agyconnect.log")
}

// Path returns the active log file path.
func (l *AppLogger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Log writes a formatted log entry at level ("INFO", "WARN", "ERROR").
func (l *AppLogger) Log(level, component, format string, args ...any) {
	if l == nil || l.path == "" {
		return
	}
	msg := fmt.Sprintf(format, args...)
	msg = strings.ReplaceAll(strings.TrimSpace(msg), "\r\n", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	line := fmt.Sprintf("[%s] [%s] [%s] %s\n", time.Now().UTC().Format(time.RFC3339), level, component, msg)

	l.mu.Lock()
	defer l.mu.Unlock()

	if info, err := os.Stat(l.path); err == nil && info.Size() >= maxAppLogBytes {
		_ = os.Rename(l.path, l.path+".1")
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

// Tail returns up to maxLines most recent lines from the log file.
func (l *AppLogger) Tail(maxLines int) []string {
	if l == nil || l.path == "" {
		return nil
	}
	if maxLines <= 0 {
		maxLines = 150
	}
	l.mu.Lock()
	raw, err := os.ReadFile(l.path)
	l.mu.Unlock()
	if err != nil {
		return nil
	}
	all := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	if len(all) == 1 && all[0] == "" {
		return nil
	}
	if len(all) > maxLines {
		all = all[len(all)-maxLines:]
	}
	return all
}

// Clear truncates the log file.
func (l *AppLogger) Clear() error {
	if l == nil || l.path == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return os.WriteFile(l.path, nil, 0o644)
}

// LogInfo logs an informational message to the default logger.
func LogInfo(component, format string, args ...any) {
	DefaultLogger().Log("INFO", component, format, args...)
}

// LogError logs an error message to the default logger.
func LogError(component, format string, args ...any) {
	DefaultLogger().Log("ERROR", component, format, args...)
}
