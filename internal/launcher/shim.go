package launcher

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	shimMarkerStart = "# >>> AgyConnect agy CLI shim >>>"
	shimMarkerEnd   = "# <<< AgyConnect agy CLI shim <<<"
)

// ShimStatusInfo describes the installation and PATH state of the transparent agy CLI shim.
type ShimStatusInfo struct {
	Installed       bool     `json:"installed"`
	InPath          bool     `json:"in_path"`
	Disabled        bool     `json:"disabled"`
	ShimPath        string   `json:"shim_path"`
	ShimsDir        string   `json:"shims_dir"`
	RealAgyPath     string   `json:"real_agy_path,omitempty"`
	ResolvedAgyPath string   `json:"resolved_agy_path,omitempty"`
	ShadowedBy      string   `json:"shadowed_by,omitempty"`
	RCFiles         []string `json:"rc_files,omitempty"`
}

// IsShimDisabled reports whether the user explicitly uninstalled the agy CLI shim.
func IsShimDisabled(paths *config.Paths) bool {
	if paths == nil || paths.BaseDir == "" {
		return false
	}
	_, err := os.Stat(paths.ShimDisabledFile())
	return err == nil
}

// FindRealAgyCLI locates the genuine Antigravity CLI binary while skipping AgyConnect's shim and executable.
func FindRealAgyCLI(paths *config.Paths) string {
	selfExe, _ := os.Executable()
	arg0 := ""
	if len(os.Args) > 0 {
		arg0 = os.Args[0]
	}

	if override := strings.TrimSpace(os.Getenv("AGY_CLI_REAL_PATH")); override != "" {
		if isValidRealAgyCandidate(override, paths, selfExe, arg0) {
			return override
		}
	}

	names := []string{"agy"}
	if runtime.GOOS == "windows" {
		names = []string{"agy.exe"}
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" || isSameDir(dir, shimsDirFor(paths)) {
			continue
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if isValidRealAgyCandidate(cand, paths, selfExe, arg0) {
				return cand
			}
		}
	}

	for _, cand := range fallbackRealAgyCandidates() {
		if isValidRealAgyCandidate(cand, paths, selfExe, arg0) {
			return cand
		}
	}
	return ""
}

func shimsDirFor(paths *config.Paths) string {
	if paths == nil {
		return ""
	}
	return paths.ShimsDir()
}

func fallbackRealAgyCandidates() []string {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" {
		var out []string
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			out = append(out, filepath.Join(localApp, "agy", "bin", "agy.exe"))
		}
		if home != "" {
			out = append(out, filepath.Join(home, ".local", "bin", "agy.exe"))
		}
		return out
	}
	var out []string
	if home != "" {
		out = append(out, filepath.Join(home, ".local", "bin", "agy"))
	}
	out = append(out, "/usr/local/bin/agy", "/opt/homebrew/bin/agy", "/usr/bin/agy")
	return out
}

func isIDEGeminiBinPath(cand string) bool {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return false
	}
	ideBin := filepath.Join(home, ".gemini", "bin")
	if isSameDir(filepath.Dir(cand), ideBin) {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(cand); err == nil {
		if isSameDir(filepath.Dir(resolved), ideBin) {
			return true
		}
	}
	return false
}

func isValidRealAgyCandidate(cand string, paths *config.Paths, selfExe, arg0 string) bool {
	return isValidAgyCandidate(cand, paths, selfExe, arg0, true)
}

func isValidAgyCandidate(cand string, paths *config.Paths, selfExe, arg0 string, excludeIDEBin bool) bool {
	if strings.TrimSpace(cand) == "" {
		return false
	}
	info, err := os.Stat(cand)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return false
	}
	if excludeIDEBin && isIDEGeminiBinPath(cand) {
		return false
	}
	if paths != nil && isSameDir(filepath.Dir(cand), paths.ShimsDir()) {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(cand); err == nil {
		if paths != nil && isSameDir(filepath.Dir(resolved), paths.ShimsDir()) {
			return false
		}
		if rInfo, rErr := os.Stat(resolved); rErr == nil {
			info = rInfo
		}
	}
	for _, selfRef := range []string{selfExe, arg0} {
		if strings.TrimSpace(selfRef) == "" {
			continue
		}
		if selfInfo, sErr := os.Stat(selfRef); sErr == nil && os.SameFile(info, selfInfo) {
			return false
		}
	}
	return true
}

func isSameDir(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		if strings.EqualFold(ca, cb) {
			return true
		}
	} else if ca == cb {
		return true
	}
	if ra, err := filepath.EvalSymlinks(ca); err == nil {
		ca = ra
	}
	if rb, err := filepath.EvalSymlinks(cb); err == nil {
		cb = rb
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// ShimStatus inspects the current installation and PATH status of the agy CLI shim.
func ShimStatus(paths *config.Paths) ShimStatusInfo {
	if paths == nil {
		return ShimStatusInfo{}
	}
	shimPath := paths.ShimPath()
	shimsDir := paths.ShimsDir()
	installed := false
	if info, err := os.Stat(shimPath); err == nil && !info.IsDir() {
		if runtime.GOOS == "windows" || info.Mode()&0o111 != 0 {
			installed = true
		}
	}
	realAgy := FindRealAgyCLI(paths)
	resolvedAgy := ""
	if realAgy != "" {
		if target, _ := ResolveCLIWrapperWithEnv(realAgy); target != "" && target != realAgy {
			resolvedAgy = target
		}
	}
	inPath := isShimsDirPrecedingRealAgy(shimsDir, realAgy)
	shadowedBy := findShadowingAgyInPATH(paths, installed)
	return ShimStatusInfo{
		Installed:       installed,
		InPath:          inPath,
		Disabled:        IsShimDisabled(paths),
		ShimPath:        shimPath,
		ShimsDir:        shimsDir,
		RealAgyPath:     realAgy,
		ResolvedAgyPath: resolvedAgy,
		ShadowedBy:      shadowedBy,
	}
}

func windowsAgyCandidateNames() []string {
	pathexts := strings.TrimSpace(os.Getenv("PATHEXT"))
	if pathexts == "" {
		pathexts = ".COM;.EXE;.BAT;.CMD"
	}
	seen := make(map[string]bool)
	var names []string
	for _, ext := range strings.Split(pathexts, ";") {
		ext = strings.ToLower(strings.TrimSpace(ext))
		if ext == "" || !strings.HasPrefix(ext, ".") {
			continue
		}
		if seen[ext] {
			continue
		}
		seen[ext] = true
		names = append(names, "agy"+ext)
	}
	if len(names) == 0 {
		return []string{"agy.exe", "agy.cmd", "agy.bat"}
	}
	return names
}

func findShadowingAgyInPATH(paths *config.Paths, installed bool) string {
	if !installed || paths == nil {
		return ""
	}
	shimsDir := paths.ShimsDir()
	selfExe, _ := os.Executable()
	arg0 := ""
	if len(os.Args) > 0 {
		arg0 = os.Args[0]
	}
	names := []string{"agy"}
	if runtime.GOOS == "windows" {
		names = windowsAgyCandidateNames()
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if isSameDir(dir, shimsDir) {
			return ""
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if isValidAgyCandidate(cand, paths, selfExe, arg0, false) {
				return cand
			}
		}
	}
	return ""
}

func takePOSIXToken(rest string) (token, remaining string, ok bool) {
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" {
		return "", "", false
	}
	var out strings.Builder
	var quote byte
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		switch quote {
		case '\'':
			if ch == '\'' {
				quote = 0
			} else {
				out.WriteByte(ch)
			}
		case '"':
			if ch == '"' {
				quote = 0
			} else if ch == '\\' {
				if i+1 >= len(rest) {
					return "", "", false
				}
				next := rest[i+1]
				if next == '$' || next == '`' || next == '"' || next == '\\' || next == '\n' {
					i++
					out.WriteByte(next)
				} else {
					out.WriteByte('\\')
				}
			} else {
				out.WriteByte(ch)
			}
		default:
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
				return out.String(), rest[i:], true
			}
			if ch == '\'' || ch == '"' {
				quote = ch
			} else if ch == '\\' {
				if i+1 >= len(rest) {
					return "", "", false
				}
				i++
				out.WriteByte(rest[i])
			} else {
				out.WriteByte(ch)
			}
		}
	}
	if quote != 0 {
		return "", "", false
	}
	return out.String(), "", true
}

func isPOSIXEnvAssignment(raw string) bool {
	key, _, ok := strings.Cut(raw, "=")
	if !ok || key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func hasUnquotedShellMeta(line string) bool {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch quote {
		case '\'':
			if ch == '\'' {
				quote = 0
			}
		case '"':
			if ch == '\\' {
				i++
			} else if ch == '"' {
				quote = 0
			}
		default:
			if ch == '\\' {
				i++
			} else if ch == '\'' || ch == '"' {
				quote = ch
			} else if ch == ';' || ch == '&' || ch == '|' || ch == '<' || ch == '>' {
				return true
			}
		}
	}
	return false
}

func blockReferencesDir(block, dir string) bool {
	if dir == "" {
		return false
	}
	search := block
	for {
		idx := strings.Index(search, dir)
		if idx < 0 {
			return false
		}
		if idx > 0 {
			switch search[idx-1] {
			case ':', '"', '\'', ' ', '\t', '\r', '\n', '=':
			default:
				search = search[idx+1:]
				continue
			}
		}
		end := idx + len(dir)
		if end == len(search) {
			return true
		}
		switch search[end] {
		case ':', '"', '\'', ' ', '\t', '\r', '\n', '/':
			if search[end] == '/' && end+1 < len(search) && search[end+1] != ':' && search[end+1] != '"' && search[end+1] != '\'' && search[end+1] != ' ' && search[end+1] != '\t' && search[end+1] != '\r' && search[end+1] != '\n' {
				search = search[end:]
				continue
			}
			return true
		}
		search = search[end:]
	}
}

func isShimConfiguredInShellRC(paths *config.Paths) bool {
	if runtime.GOOS == "windows" || paths == nil || strings.TrimSpace(paths.ShimsDir()) == "" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return false
	}
	cleanShims := filepath.Clean(paths.ShimsDir())
	homeExpr := ""
	if rel, err := filepath.Rel(filepath.Clean(home), cleanShims); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		homeExpr = "$HOME/" + filepath.ToSlash(rel)
	}
	candidates := []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".bash_profile"),
		filepath.Join(home, ".profile"),
		filepath.Join(home, ".config", "fish", "config.fish"),
	}
	for _, rc := range candidates {
		raw, err := os.ReadFile(rc)
		if err != nil {
			continue
		}
		rest := string(raw)
		for {
			start := strings.Index(rest, shimMarkerStart)
			if start < 0 {
				break
			}
			afterStart := rest[start+len(shimMarkerStart):]
			end := strings.Index(afterStart, shimMarkerEnd)
			if end < 0 {
				break
			}
			block := afterStart[:end]
			if blockReferencesDir(block, cleanShims) || blockReferencesDir(block, homeExpr) {
				return true
			}
			rest = afterStart[end+len(shimMarkerEnd):]
		}
	}
	return false
}

// ParseExecWrapper parses a simple POSIX #! exec wrapper script (such as a Homebrew cask
// .homebrew-command-wrappers/agy launcher) that forwards "$@" directly to an absolute target
// executable with optional leading KEY=VALUE assignments.
func ParseExecWrapper(script string) (string, map[string]string, bool) {
	if !strings.HasPrefix(script, "#!") ||
		strings.Contains(script, "# AI Unlocker PAID CLI") ||
		strings.Contains(script, shimMarkerStart) {
		return "", nil, false
	}
	lines := strings.Split(script, "\n")
	for _, rawLine := range lines[1:] {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hasUnquotedShellMeta(line) {
			return "", nil, false
		}
		rest := line
		var envs map[string]string
		sawExec := false
		for {
			trimmedRest := strings.TrimLeft(rest, " \t\r\n")
			tok, next, ok := takePOSIXToken(rest)
			if !ok {
				return "", nil, false
			}
			if tok == "exec" {
				sawExec = true
				rest = next
				break
			}
			if !strings.HasPrefix(trimmedRest, `"`) && !strings.HasPrefix(trimmedRest, `'`) && isPOSIXEnvAssignment(tok) {
				k, v, _ := strings.Cut(tok, "=")
				// Reject empty values (mergeChildEnv treats "" as unset), dynamic shell expressions,
				// and unquoted tilde expansion (e.g. FOO=~/bar).
				if v == "" || strings.ContainsAny(v, "$`") {
					return "", nil, false
				}
				if _, rawVal, hasEq := strings.Cut(trimmedRest, "="); hasEq && strings.HasPrefix(rawVal, "~") {
					return "", nil, false
				}
				if envs == nil {
					envs = make(map[string]string)
				}
				envs[k] = v
				rest = next
				continue
			}
			return "", nil, false
		}
		if !sawExec {
			return "", nil, false
		}
		execRest := rest
		tok, next, ok := takePOSIXToken(execRest)
		if !ok {
			return "", nil, false
		}
		if tok == "-a" {
			// Do not unwrap wrappers that override argv[0].
			return "", nil, false
		}
		var target string
		if tok == "--" {
			tok2, afterTarget, ok2 := takePOSIXToken(next)
			if !ok2 {
				return "", nil, false
			}
			target = tok2
			execRest = afterTarget
		} else {
			target = tok
			execRest = next
		}
		if !strings.HasPrefix(target, "/") {
			return "", nil, false
		}
		// Only unwrap when the wrapper forwards "$@" verbatim so args are never injected unexpectedly.
		tail := strings.TrimSpace(execRest)
		if tail != `"$@"` {
			return "", nil, false
		}
		return target, envs, true
	}
	return "", nil, false
}

// ResolveCLIWrapperWithEnv unwraps small POSIX #! exec wrapper scripts (e.g. Homebrew cask
// command wrappers) to the real underlying executable and its env assignments.
// Non-wrapper paths (including plain symlinks) are returned unchanged so argv[0] is preserved.
func ResolveCLIWrapperWithEnv(path string) (string, map[string]string) {
	if runtime.GOOS == "windows" || strings.TrimSpace(path) == "" {
		return path, nil
	}
	canon := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		canon = resolved
	}
	info, err := os.Stat(canon)
	if err != nil || info.IsDir() || info.Size() > 8192 {
		return path, nil
	}
	raw, err := os.ReadFile(canon)
	if err != nil {
		return path, nil
	}
	target, envs, ok := ParseExecWrapper(string(raw))
	if !ok {
		return path, nil
	}
	tInfo, err := os.Stat(target)
	if err != nil || tInfo.IsDir() || tInfo.Mode()&0o111 == 0 {
		return path, nil
	}
	resolvedTarget := target
	if resolved, err := filepath.EvalSymlinks(target); err == nil {
		resolvedTarget = resolved
	}
	if resolvedTarget == canon {
		return path, nil
	}
	return target, envs
}

func isShimsDirPrecedingRealAgy(shimsDir, realAgy string) bool {
	if strings.TrimSpace(shimsDir) == "" {
		return false
	}
	shimsIdx := -1
	realIdx := -1
	realDir := ""
	if realAgy != "" {
		realDir = filepath.Dir(realAgy)
	}
	for i, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if shimsIdx < 0 && isSameDir(dir, shimsDir) {
			shimsIdx = i
		}
		if realDir != "" && realIdx < 0 && isSameDir(dir, realDir) {
			realIdx = i
		}
	}
	if shimsIdx < 0 {
		return false
	}
	return realIdx < 0 || shimsIdx < realIdx
}

// InstallAgyShim installs the transparent agy wrapper in ShimsDir and registers ShimsDir in PATH.
func InstallAgyShim(paths *config.Paths, exePath string) (ShimStatusInfo, error) {
	if paths == nil || paths.BaseDir == "" {
		return ShimStatusInfo{}, fmt.Errorf("paths unavailable")
	}
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return ShimStatusInfo{}, fmt.Errorf("resolve executable: %w", err)
		}
	}
	if abs, err := filepath.Abs(exePath); err == nil {
		exePath = abs
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	_ = os.Remove(paths.ShimDisabledFile())
	if err := config.EnsureDir(paths.ShimsDir(), 0o755); err != nil {
		return ShimStatusInfo{}, err
	}
	if err := installShimBinary(exePath, paths.ShimPath()); err != nil {
		return ShimStatusInfo{}, err
	}
	rcFiles, err := ensureShimPathInShell(paths.ShimsDir())
	if err != nil {
		return ShimStatusInfo{}, err
	}
	st := ShimStatus(paths)
	st.RCFiles = rcFiles
	return st, nil
}

// UninstallAgyShim removes the agy shim, unregisters ShimsDir from PATH, and records .shim_disabled.
func UninstallAgyShim(paths *config.Paths) error {
	if paths == nil || paths.BaseDir == "" {
		return fmt.Errorf("paths unavailable")
	}
	if err := os.Remove(paths.ShimPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove shim binary: %w", err)
	}
	if entries, err := os.ReadDir(paths.ShimsDir()); err == nil && len(entries) == 0 {
		_ = os.Remove(paths.ShimsDir())
	}
	if err := removeShimPathFromShell(paths.ShimsDir()); err != nil {
		return err
	}
	return config.AtomicWriteFile(paths.ShimDisabledFile(), []byte("disabled\n"), 0o600)
}

// EnsureAgyShimAuto ensures the agy shim is installed for the default profile unless disabled.
func EnsureAgyShimAuto(paths *config.Paths, exePath string) {
	if paths == nil || os.Getenv("AGY_SKIP_SHIM_AUTOINSTALL") == "1" {
		return
	}
	if IsShimDisabled(paths) || !isDefaultProfilePaths(paths) {
		return
	}
	if runtime.GOOS == "darwin" && isTemporaryMountPath(exePath) {
		return
	}
	if _, err := InstallAgyShim(paths, exePath); err != nil {
		config.LogInfo("launcher", "auto-install agy shim skipped: %v", err)
	}
}

func isDefaultProfilePaths(paths *config.Paths) bool {
	if paths == nil || paths.BaseDir == "" || strings.TrimSpace(os.Getenv("AGY_PROXY_DIR")) != "" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	defDir := filepath.Join(home, ".config", "agy-proxy")
	return isSameDir(paths.BaseDir, defDir)
}

func copyExecutableAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %q: %w", src, err)
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".agy-shim-*")
	if err != nil {
		return fmt.Errorf("create temp shim: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy shim binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod shim binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp shim: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("install shim binary: %w", err)
	}
	cleanup = false
	return nil
}
