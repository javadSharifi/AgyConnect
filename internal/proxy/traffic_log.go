package proxy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	maxTrafficLogBytes   = 8 * 1024 * 1024
	maxCaptureBodyBytes  = 64 * 1024
	trafficPauseCheckTTL = 500 * time.Millisecond
)

// TrafficEntry represents a single recorded Antigravity proxy/MITM event.
type TrafficEntry struct {
	Timestamp     string            `json:"ts"`
	Kind          string            `json:"kind"` // "connect", "mitm_rewrite", "mitm_stream", "plain_http"
	Method        string            `json:"method,omitempty"`
	Host          string            `json:"host"`
	Port          int               `json:"port,omitempty"`
	Path          string            `json:"path,omitempty"`
	Status        int               `json:"status,omitempty"`
	LatencyMs     int64             `json:"latency_ms"`
	Error         string            `json:"error,omitempty"`
	ReqHeaders    map[string]string `json:"req_headers,omitempty"`
	RespHeaders   map[string]string `json:"resp_headers,omitempty"`
	ReqBody       string            `json:"req_body,omitempty"`
	RespBody      string            `json:"resp_body,omitempty"`
	ReqTruncated  bool              `json:"req_truncated,omitempty"`
	RespTruncated bool              `json:"resp_truncated,omitempty"`
}

// TrafficRecorder persists redacted Antigravity traffic records to a bounded JSONL file.
type TrafficRecorder struct {
	paths        *config.Paths
	mu           sync.Mutex
	pauseCheckMu sync.Mutex
	lastPauseChk time.Time
	pausedCached bool
	enabled      atomic.Bool
}

// NewTrafficRecorder creates a TrafficRecorder writing to paths.TrafficLogFile().
func NewTrafficRecorder(paths *config.Paths, enabled bool) *TrafficRecorder {
	if paths == nil || paths.BaseDir == "" {
		return nil
	}
	r := &TrafficRecorder{paths: paths}
	r.enabled.Store(enabled)
	return r
}

// Enabled reports whether recording is enabled and not paused via marker file.
func (r *TrafficRecorder) Enabled() bool {
	if r == nil || !r.enabled.Load() || r.paths == nil {
		return false
	}
	r.pauseCheckMu.Lock()
	defer r.pauseCheckMu.Unlock()
	if time.Since(r.lastPauseChk) >= trafficPauseCheckTTL {
		_, err := os.Stat(r.paths.TrafficPausedFile())
		r.pausedCached = err == nil
		r.lastPauseChk = time.Now()
	}
	return !r.pausedCached
}

// SetPaused creates or removes the traffic_paused marker file.
func SetTrafficPaused(paths *config.Paths, paused bool) error {
	if paths == nil || paths.BaseDir == "" {
		return nil
	}
	p := paths.TrafficPausedFile()
	if !paused {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return config.AtomicWriteFile(p, []byte("1\n"), 0o600)
}

// IsTrafficPaused reports whether traffic capture is currently paused by marker file.
func IsTrafficPaused(paths *config.Paths) bool {
	if paths == nil || paths.BaseDir == "" {
		return false
	}
	_, err := os.Stat(paths.TrafficPausedFile())
	return err == nil
}

// Record appends entry as a single JSON line if recording is enabled.
func (r *TrafficRecorder) Record(entry TrafficEntry) {
	if !r.Enabled() {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	data = append(data, '\n')

	logPath := r.paths.TrafficLogFile()
	r.mu.Lock()
	defer r.mu.Unlock()

	_ = config.EnsureDir(r.paths.BaseDir, 0o700)
	if info, statErr := os.Stat(logPath); statErr == nil && info.Size() >= maxTrafficLogBytes {
		_ = os.Remove(logPath + ".1")
		_ = os.Rename(logPath, logPath+".1")
	}
	f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if openErr != nil {
		return
	}
	_, _ = f.Write(data)
	_ = f.Close()
}

// TailTrafficLog reads up to limit most recent TrafficEntry records from paths.TrafficLogFile().
func TailTrafficLog(paths *config.Paths, limit int) ([]TrafficEntry, error) {
	return TailTrafficLogFiltered(paths, limit, "")
}

// TailTrafficLogFiltered reads up to limit most recent TrafficEntry records matching filter.
func TailTrafficLogFiltered(paths *config.Paths, limit int, filter string) ([]TrafficEntry, error) {
	out := make([]TrafficEntry, 0)
	if paths == nil || paths.BaseDir == "" {
		return out, nil
	}
	if limit <= 0 {
		limit = 200
	}
	raw, err := os.ReadFile(paths.TrafficLogFile())
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	f := strings.ToLower(strings.TrimSpace(filter))
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e TrafficEntry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		redactStoredTraffic(&e)
		if f != "" && !matchesTrafficFilter(e, f) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

func matchesTrafficFilter(e TrafficEntry, lowerFilter string) bool {
	return strings.Contains(strings.ToLower(e.Host), lowerFilter) ||
		strings.Contains(strings.ToLower(e.Path), lowerFilter) ||
		strings.Contains(strings.ToLower(e.Kind), lowerFilter) ||
		strings.Contains(strings.ToLower(e.Method), lowerFilter) ||
		strings.Contains(strings.ToLower(e.ReqBody), lowerFilter) ||
		strings.Contains(strings.ToLower(e.RespBody), lowerFilter) ||
		strings.Contains(strings.ToLower(e.Error), lowerFilter)
}

// ClearTrafficLog truncates the captured Antigravity traffic log files.
func ClearTrafficLog(paths *config.Paths) error {
	if paths == nil || paths.BaseDir == "" {
		return nil
	}
	_ = os.Remove(paths.TrafficLogFile() + ".1")
	err := os.Remove(paths.TrafficLogFile())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

type limitedCaptureBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedCaptureBuffer) Write(p []byte) (int, error) {
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}
