package launcher

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const maxLSLogReadBytes = 256 * 1024

// LSLogSummary summarizes recent critical events and errors found in Antigravity's language_server.log.
type LSLogSummary struct {
	Path                  string `json:"path,omitempty"`
	Found                 bool   `json:"found"`
	NotLoggedIn           bool   `json:"not_logged_in,omitempty"`
	UnsupportedLocation   bool   `json:"unsupported_location,omitempty"`
	SocketBlocked10013    bool   `json:"socket_blocked_10013,omitempty"`
	Unauthorized401       bool   `json:"unauthorized_401,omitempty"`
	WebChannelDrops       int    `json:"webchannel_drops,omitempty"`
	WebChannelUnrecovered int    `json:"webchannel_unrecovered,omitempty"`
	WebChannelReconnected bool   `json:"webchannel_reconnected,omitempty"`
	RestartCount          int    `json:"restart_count,omitempty"`
	LastErrorLine         string `json:"last_error_line,omitempty"`
	IssueCode             string `json:"issue_code,omitempty"`
	Summary               string `json:"summary,omitempty"`
	Suggestion            string `json:"suggestion,omitempty"`
}

// FindAntigravityLSLogPath returns the first existing Antigravity language_server.log path
// for the current OS, or "" if none is found.
func FindAntigravityLSLogPath() string {
	for _, cand := range antigravityLSLogCandidates() {
		if cand == "" {
			continue
		}
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func antigravityLSLogCandidates() []string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		if home == "" {
			return nil
		}
		return []string{
			filepath.Join(home, "Library", "Logs", "Antigravity", "language_server.log"),
		}
	case "windows":
		var out []string
		if appData := os.Getenv("APPDATA"); appData != "" {
			out = append(out, filepath.Join(appData, "Antigravity", "logs", "language_server.log"))
		}
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			out = append(out, filepath.Join(localAppData, "Antigravity", "logs", "language_server.log"))
		}
		return out
	default:
		if home == "" {
			return nil
		}
		return []string{
			filepath.Join(home, ".config", "Antigravity", "logs", "language_server.log"),
		}
	}
}

// TailAntigravityLSLog reads up to maxLines most recent lines from language_server.log.
func TailAntigravityLSLog(path string, maxLines int) ([]string, error) {
	if path == "" {
		path = FindAntigravityLSLogPath()
	}
	if path == "" {
		return nil, os.ErrNotExist
	}
	if maxLines <= 0 {
		maxLines = 200
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	seeked := false
	if info, err := f.Stat(); err == nil && info.Size() > maxLSLogReadBytes {
		if _, err := f.Seek(-maxLSLogReadBytes, io.SeekEnd); err == nil {
			seeked = true
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	text := strings.TrimRight(string(raw), "\r\n")
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	if seeked && len(lines) > 1 {
		// Drop the first line when seeking mid-file so we don't return a partial line.
		lines = lines[1:]
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}

// ReadAppendedAntigravityLSLog incrementally reads only complete lines appended after *offset.
// On the first call (*offset < 0), it initializes *offset to the current file size and returns nil
// so historical entries are not reprocessed. If the file shrinks (rotation/truncation), *offset resets to 0.
func ReadAppendedAntigravityLSLog(path string, offset *int64) ([]string, error) {
	if offset == nil {
		return nil, os.ErrInvalid
	}
	if path == "" {
		path = FindAntigravityLSLogPath()
	}
	if path == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if *offset < 0 {
		*offset = size
		return nil, nil
	}
	if size < *offset {
		*offset = 0
	}
	if size == *offset {
		return nil, nil
	}
	if size-*offset > maxLSLogReadBytes {
		*offset = size - maxLSLogReadBytes
	}
	if _, err := f.Seek(*offset, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLSLogReadBytes))
	if err != nil {
		return nil, err
	}
	lastNL := strings.LastIndexByte(string(raw), '\n')
	if lastNL < 0 {
		// Wait until a complete line is flushed.
		return nil, nil
	}
	*offset += int64(lastNL + 1)
	text := strings.TrimRight(string(raw[:lastNL+1]), "\r\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

// AnalyzeAntigravityLSLog inspects recent language_server.log lines for auth, region,
// Windows WFP 10013, and restart issues.
func AnalyzeAntigravityLSLog(lines []string) LSLogSummary {
	var out LSLogSummary
	if len(lines) == 0 {
		out.Summary = "No recent language_server.log entries"
		return out
	}
	out.Found = true
	var notLoggedInLine, unauthorizedLine, modelNotFoundLine string

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "you are not logged into antigravity") ||
			strings.Contains(lower, "[auth-status] rpc=has_auth_token has_token=false"):
			out.NotLoggedIn = true
			notLoggedInLine = line
		case strings.Contains(lower, "auth succeeded, refreshing features and managers") ||
			(strings.Contains(lower, "[auth-login]") && strings.Contains(lower, "outcome=success")):
			out.NotLoggedIn = false
			out.Unauthorized401 = false
			notLoggedInLine, unauthorizedLine, modelNotFoundLine = "", "", ""
		case strings.Contains(lower, "unknown model key") && strings.Contains(lower, "model not found"):
			modelNotFoundLine = line
		case strings.Contains(lower, "unsupported_location") ||
			strings.Contains(lower, "location is not supported") ||
			strings.Contains(lower, "region is not supported"):
			out.UnsupportedLocation = true
			out.LastErrorLine = line
		case !strings.Contains(lower, "proxyconnect") &&
			strings.Contains(lower, "dial tcp ") &&
			(strings.Contains(lower, "forbidden by its access permissions") ||
				(strings.Contains(lower, "connectex:") && strings.Contains(lower, "10013"))):
			out.SocketBlocked10013 = true
			out.LastErrorLine = line
		case strings.Contains(lower, "invalid_grant") ||
			(strings.Contains(lower, "http 401") || strings.Contains(lower, "status 401")):
			out.Unauthorized401 = true
			unauthorizedLine = line
		case strings.Contains(lower, "webchannel: xmlhttp bad status 0") ||
			strings.Contains(lower, "webchannel error callback triggered") ||
			strings.Contains(lower, "unhealthy webchannel disconnect"):
			out.WebChannelDrops++
			out.WebChannelUnrecovered++
			out.WebChannelReconnected = false
			out.LastErrorLine = line
		case strings.Contains(lower, "connection status: connected"):
			out.WebChannelUnrecovered = 0
			out.WebChannelReconnected = true
		case strings.Contains(lower, "shutting down language server"):
			out.RestartCount++
		}
	}

	switch {
	case out.UnsupportedLocation:
		out.IssueCode = "UNSUPPORTED_LOCATION"
		out.Summary = "Antigravity language_server reported UNSUPPORTED_LOCATION"
		out.Suggestion = "Switch to a supported VPN node and ensure Antigravity is launched through AgyConnect's MITM proxy."
	case out.SocketBlocked10013:
		out.IssueCode = "SOCKET_ACCESS_DENIED"
		out.Summary = "Windows WFP/firewall blocked direct outbound socket (error 10013)"
		out.Suggestion = "Check Windows Firewall or conflicting VPN/security software, and route Antigravity via AgyConnect."
	case out.NotLoggedIn:
		out.IssueCode = "AUTH_NOT_LOGGED_IN"
		out.LastErrorLine = notLoggedInLine
		out.Summary = "Antigravity's language server reported that it had no active sign-in token"
		if modelNotFoundLine != "" {
			out.Summary += ". An agent request also referenced an unavailable model."
		}
		out.Suggestion = "Sign in through Antigravity and retry with a model available for that account."
	case out.Unauthorized401:
		out.IssueCode = "AUTH_INVALID_OR_EXPIRED"
		out.LastErrorLine = unauthorizedLine
		out.Summary = "Antigravity language_server received 401 / invalid_grant auth errors"
		out.Suggestion = "Sign in again through Antigravity to validate the session."
	case modelNotFoundLine != "":
		out.IssueCode = "MODEL_NOT_FOUND"
		out.LastErrorLine = modelNotFoundLine
		out.Summary = "Antigravity's language server could not resolve the selected model"
		out.Suggestion = "Select an available model in Antigravity and retry."
	case out.WebChannelUnrecovered > 0:
		out.IssueCode = "WEBCHANNEL_DISCONNECT"
		out.Summary = "Antigravity WebChannel stream dropped (XMLHTTP Bad status 0)"
		out.Suggestion = "Usually caused by VPN/TUN connection drops (e.g. NordVPN) or a stale session; switch/refresh account or check VPN stability."
	default:
		out.Summary = "No critical errors detected in recent language_server.log"
	}
	return out
}
