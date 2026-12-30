package launcher

import (
	"strconv"
	"strings"
)

var safeRelaunchBoolFlags = map[string]bool{
	"--remote-debugging-pipe":       true,
	"--disable-gpu":                 true,
	"--disable-gpu-sandbox":         true,
	"--disable-gpu-compositing":     true,
	"--disable-software-rasterizer": true,
	"--in-process-gpu":              true,
	"--disable-extensions":          true,
	"--no-sandbox":                  true,
}

var safeRelaunchValueFlags = map[string]bool{
	"--remote-debugging-port":     true,
	"--remote-debugging-address":  true,
	"--remote-allow-origins":      true,
	"--user-data-dir":             true,
	"--extensions-dir":            true,
	"--profile":                   true,
	"--profile-directory":         true,
	"--use-gl":                    true,
	"--use-angle":                 true,
	"--force-device-scale-factor": true,
	"--high-dpi-support":          true,
	"--enable-features":           true,
	"--disable-features":          true,
	"--locale":                    true,
	"--log":                       true,
}

// SplitWindowsArgs splits a Windows command line following CommandLineToArgvW quoting rules.
func SplitWindowsArgs(cmdline string) []string {
	var args []string
	var cur strings.Builder
	inQuotes := false
	inArg := false
	runes := []rune(cmdline)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if c == '\\' {
			slashes := 1
			for i+1 < len(runes) && runes[i+1] == '\\' {
				i++
				slashes++
			}
			if i+1 < len(runes) && runes[i+1] == '"' {
				i++
				for j := 0; j < slashes/2; j++ {
					cur.WriteByte('\\')
				}
				if slashes%2 == 1 {
					cur.WriteByte('"')
				} else {
					inQuotes = !inQuotes
				}
			} else {
				for j := 0; j < slashes; j++ {
					cur.WriteByte('\\')
				}
			}
			inArg = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			inArg = true
			continue
		}
		if !inQuotes && (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
			continue
		}
		cur.WriteRune(c)
		inArg = true
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

// IsChildProcessArgs reports whether args (excluding argv[0]) look like a Chromium/Electron
// child process or Node worker rather than the main Antigravity GUI window.
func IsChildProcessArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(arg)
		if lower == "--type" ||
			strings.HasPrefix(lower, "--type=") ||
			lower == "--ms-enable-electron-run-as-node" ||
			strings.HasPrefix(lower, "--import=") ||
			strings.HasPrefix(lower, "--inspect-port=") ||
			strings.HasPrefix(lower, "--crashpad-handler") ||
			strings.HasPrefix(lower, "--utility-sub-type=") ||
			strings.HasPrefix(lower, "--service-sandbox-type=") {
			return true
		}
		if safeRelaunchValueFlags[lower] && i+1 < len(args) {
			i++
			continue
		}
		if strings.HasPrefix(lower, "--") {
			continue
		}
		if strings.HasSuffix(lower, "bootstrap-fork.js") ||
			strings.HasSuffix(lower, "main.mjs") {
			return true
		}
	}
	return false
}

// FilterRelaunchArgs keeps only safe, persistent user launch flags from args (excluding argv[0]).
// Proxy overrides, deep links, one-shot updater flags, positional paths, and internal Electron
// flags are intentionally dropped.
func FilterRelaunchArgs(args []string) []string {
	hasCtrl := func(s string) bool {
		return strings.ContainsAny(s, "\r\n\x00")
	}
	validValue := func(flag, val string) bool {
		if val == "" || hasCtrl(val) {
			return false
		}
		if flag == "--remote-debugging-port" {
			p, err := strconv.Atoi(val)
			return err == nil && p > 0 && p <= 65535
		}
		return true
	}

	var out []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if hasCtrl(arg) {
			continue
		}
		lower := strings.ToLower(arg)
		if safeRelaunchBoolFlags[lower] {
			out = append(out, arg)
			continue
		}
		if flag, val, ok := strings.Cut(lower, "="); ok {
			if safeRelaunchValueFlags[flag] && validValue(flag, val) {
				out = append(out, arg)
			}
			continue
		}
		if safeRelaunchValueFlags[lower] && i+1 < len(args) {
			next := args[i+1]
			if !strings.HasPrefix(next, "-") && validValue(lower, next) {
				out = append(out, arg, next)
				i++
			}
		}
	}
	return out
}

// QuoteWindowsArg quotes a single argument using CommandLineToArgvW rules.
func QuoteWindowsArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\"") {
		return arg
	}
	var out strings.Builder
	out.Grow(len(arg) + 2)
	out.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(arg); i++ {
		ch := arg[i]
		switch ch {
		case '\\':
			backslashes++
		case '"':
			for j := 0; j < backslashes*2+1; j++ {
				out.WriteByte('\\')
			}
			out.WriteByte('"')
			backslashes = 0
		default:
			for j := 0; j < backslashes; j++ {
				out.WriteByte('\\')
			}
			backslashes = 0
			out.WriteByte(ch)
		}
	}
	for j := 0; j < backslashes*2; j++ {
		out.WriteByte('\\')
	}
	out.WriteByte('"')
	return out.String()
}

// FormatWindowsArgs formats args as a properly quoted Windows command-line argument string.
func FormatWindowsArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	parts := make([]string, len(args))
	for i, arg := range args {
		parts[i] = QuoteWindowsArg(arg)
	}
	return strings.Join(parts, " ")
}

type rootProcCandidate struct {
	PID        int
	ParentPID  int
	ImagePath  string
	Args       []string
	Attached   bool
	ParentOnly bool
}

func normalizeWinPathLower(p string) string {
	raw := strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if strings.HasPrefix(raw, `\\?\`) && !strings.HasPrefix(strings.ToLower(raw[4:]), `unc\`) {
		raw = raw[4:]
	}
	return strings.ToLower(raw)
}

// selectUnattachedRootPIDs filters a snapshot of Antigravity and helper processes so only
// genuine unattached root GUI processes are returned (skipping lookup-only ParentOnly rows,
// Chromium child workers, and processes with an attached or target-exe ancestor).
func selectUnattachedRootPIDs(procs []rootProcCandidate) []int {
	if len(procs) == 0 {
		return nil
	}
	byPID := make(map[int]rootProcCandidate, len(procs))
	for _, p := range procs {
		// Prefer non-ParentOnly rows when the same PID appears more than once.
		if prev, exists := byPID[p.PID]; !exists || (prev.ParentOnly && !p.ParentOnly) {
			byPID[p.PID] = p
		}
	}
	exeNames := map[string]bool{
		"antigravity.exe":     true,
		"antigravity ide.exe": true,
	}
	isTargetExe := func(img string) bool {
		norm := normalizeWinPathLower(img)
		if norm == "" {
			return false
		}
		base := norm
		if idx := strings.LastIndexByte(norm, '\\'); idx >= 0 {
			base = norm[idx+1:]
		}
		return exeNames[base]
	}
	hasTargetOrAttachedAncestor := func(p rootProcCandidate) bool {
		cur := p.ParentPID
		visited := map[int]bool{p.PID: true}
		for steps := 0; steps < 32 && cur > 0 && !visited[cur]; steps++ {
			visited[cur] = true
			anc, ok := byPID[cur]
			if !ok {
				break
			}
			if anc.Attached || isTargetExe(anc.ImagePath) {
				return true
			}
			cur = anc.ParentPID
		}
		return false
	}

	var out []int
	seenOut := make(map[int]bool, len(procs))
	for _, p := range procs {
		if p.ParentOnly || seenOut[p.PID] || !isTargetExe(p.ImagePath) || p.Attached || IsChildProcessArgs(p.Args) {
			continue
		}
		if hasTargetOrAttachedAncestor(p) {
			continue
		}
		seenOut[p.PID] = true
		out = append(out, p.PID)
	}
	return out
}
