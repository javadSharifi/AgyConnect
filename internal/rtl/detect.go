package rtl

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// TargetKind identifies an Antigravity installation type.
type TargetKind string

const (
	TargetApp  TargetKind = "app"
	TargetIDE  TargetKind = "ide"
	TargetAuto TargetKind = "auto"
)

// PatchKind describes the current patch state of a detected target.
type PatchKind string

const (
	PatchNone           PatchKind = "none"
	PatchAgyConnect     PatchKind = "agyconnect"
	PatchLegacyExternal PatchKind = "legacy_external"
)

// TargetStatus summarizes detection, patch state, backup presence, and writability for one target.
type TargetStatus struct {
	Kind          TargetKind `json:"kind"`
	Detected      bool       `json:"detected"`
	Path          string     `json:"path,omitempty"`
	Patched       bool       `json:"patched"`
	PatchKind     PatchKind  `json:"patch_kind"`
	PatchRevision string     `json:"patch_revision,omitempty"`
	NeedsUpgrade  bool       `json:"needs_upgrade,omitempty"`
	HasBackup     bool       `json:"has_backup"`
	Writable      bool       `json:"writable"`
	Error         string     `json:"error,omitempty"`
}

// Status aggregates the Smart RTL state across targets and config.
type Status struct {
	App         TargetStatus `json:"app"`
	IDE         TargetStatus `json:"ide"`
	Config      Config       `json:"config"`
	Revision    string       `json:"revision"`
	AnyDetected bool         `json:"any_detected"`
	AnyPatched  bool         `json:"any_patched"`
	ConfigPath  string       `json:"config_path,omitempty"`
}

// DetectOptions allows overriding target locations for testing or custom installs.
type DetectOptions struct {
	AppAsarPath       string
	IDEAppDir         string
	DisableAutoDetect bool
}

// DetectAppAsarPath locates Antigravity Desktop's app.asar file on the current OS.
// When AGY_APP_PATH is set, it is treated as authoritative and invalid values do not fall back.
func DetectAppAsarPath() string {
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		return resolveAppAsar(env)
	}
	home, _ := os.UserHomeDir()
	for _, c := range appAsarCandidates(runtime.GOOS, home) {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

// DetectIDEAppDir locates Antigravity IDE's resources/app directory (containing out/main.js).
// When AGY_IDE_PATH is set, it is treated as authoritative and invalid values do not fall back.
func DetectIDEAppDir() string {
	if env := strings.TrimSpace(os.Getenv("AGY_IDE_PATH")); env != "" {
		return resolveIDEAppDir(env)
	}
	home, _ := os.UserHomeDir()
	for _, c := range ideDirCandidates(runtime.GOOS, home) {
		if p := resolveIDEAppDir(c); p != "" {
			return p
		}
	}
	return ""
}

func resolveAppAsar(input string) string {
	p := strings.TrimSpace(input)
	if p == "" {
		return ""
	}
	candidates := []string{
		p,
		filepath.Join(p, "Contents", "Resources", "app.asar"),
		filepath.Join(p, "resources", "app.asar"),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() && strings.EqualFold(filepath.Base(c), "app.asar") {
			return c
		}
	}
	return ""
}

func resolveIDEAppDir(input string) string {
	p := strings.TrimSpace(input)
	if p == "" {
		return ""
	}
	candidates := []string{
		p,
		filepath.Join(p, "Contents", "Resources", "app"),
		filepath.Join(p, "resources", "app"),
	}
	for _, c := range candidates {
		if fileExists(filepath.Join(c, "out", "main.js")) {
			return c
		}
	}
	return ""
}

func appAsarCandidates(goos, home string) []string {
	switch goos {
	case "darwin":
		return []string{
			"/Applications/Antigravity.app/Contents/Resources/app.asar",
			filepath.Join(home, "Applications", "Antigravity.app", "Contents", "Resources", "app.asar"),
		}
	case "windows":
		var out []string
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			out = append(out,
				filepath.Join(v, "Programs", "Antigravity", "resources", "app.asar"),
				filepath.Join(v, "Antigravity", "resources", "app.asar"),
			)
		}
		if v := os.Getenv("ProgramFiles"); v != "" {
			out = append(out, filepath.Join(v, "Antigravity", "resources", "app.asar"))
		}
		if v := os.Getenv("ProgramFiles(x86)"); v != "" {
			out = append(out, filepath.Join(v, "Antigravity", "resources", "app.asar"))
		}
		return out
	default:
		return []string{
			"/opt/Antigravity/resources/app.asar",
			"/opt/antigravity/resources/app.asar",
			"/usr/share/antigravity/resources/app.asar",
			filepath.Join(home, ".local", "share", "antigravity", "resources", "app.asar"),
		}
	}
}

func ideDirCandidates(goos, home string) []string {
	switch goos {
	case "darwin":
		return []string{
			"/Applications/Antigravity IDE.app",
			filepath.Join(home, "Applications", "Antigravity IDE.app"),
		}
	case "windows":
		var out []string
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			out = append(out,
				filepath.Join(v, "Programs", "Antigravity IDE"),
				filepath.Join(v, "Programs", "antigravity-ide"),
				filepath.Join(v, "Antigravity IDE"),
			)
		}
		if v := os.Getenv("ProgramFiles"); v != "" {
			out = append(out,
				filepath.Join(v, "Antigravity IDE"),
				filepath.Join(v, "antigravity-ide"),
			)
		}
		if v := os.Getenv("ProgramFiles(x86)"); v != "" {
			out = append(out, filepath.Join(v, "Antigravity IDE"))
		}
		return out
	default:
		return []string{
			"/opt/Antigravity IDE",
			"/opt/antigravity-ide",
			"/usr/share/antigravity",
			"/usr/share/antigravity-ide",
			filepath.Join(home, ".local", "share", "antigravity-ide"),
			filepath.Join(home, "Downloads", "Antigravity IDE"),
		}
	}
}

// Inspect returns the current Smart RTL detection and patch status without modifying any files.
func Inspect(paths *config.Paths, opts DetectOptions) Status {
	var appPath, appErr string
	if strings.TrimSpace(opts.AppAsarPath) != "" {
		appPath = resolveAppAsar(opts.AppAsarPath)
		if appPath == "" {
			appErr = fmt.Sprintf("invalid app path %q: app.asar not found", opts.AppAsarPath)
		}
	} else if !opts.DisableAutoDetect {
		if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
			appPath = resolveAppAsar(env)
			if appPath == "" {
				appErr = fmt.Sprintf("AGY_APP_PATH %q does not contain app.asar", env)
			}
		} else {
			appPath = DetectAppAsarPath()
		}
	}

	var ideDir, ideErr string
	if strings.TrimSpace(opts.IDEAppDir) != "" {
		ideDir = resolveIDEAppDir(opts.IDEAppDir)
		if ideDir == "" {
			ideErr = fmt.Sprintf("invalid IDE path %q: out/main.js not found", opts.IDEAppDir)
		}
	} else if !opts.DisableAutoDetect {
		if env := strings.TrimSpace(os.Getenv("AGY_IDE_PATH")); env != "" {
			ideDir = resolveIDEAppDir(env)
			if ideDir == "" {
				ideErr = fmt.Sprintf("AGY_IDE_PATH %q does not contain out/main.js", env)
			}
		} else {
			ideDir = DetectIDEAppDir()
		}
	}

	appStatus := inspectApp(appPath)
	if appErr != "" {
		appStatus.Error = appErr
	}
	ideStatus := inspectIDE(ideDir)
	if ideErr != "" {
		ideStatus.Error = ideErr
	}

	st := Status{
		App:      appStatus,
		IDE:      ideStatus,
		Config:   LoadConfig(paths),
		Revision: currentPayloadRevision(),
	}
	if paths != nil {
		st.ConfigPath = paths.RTLConfigFile()
	}
	st.AnyDetected = st.App.Detected || st.IDE.Detected
	st.AnyPatched = st.App.Patched || st.IDE.Patched
	return st
}

func inspectApp(asarPath string) TargetStatus {
	ts := TargetStatus{Kind: TargetApp, PatchKind: PatchNone}
	if asarPath == "" {
		return ts
	}
	ts.Detected = true
	ts.Path = asarPath
	ts.HasBackup = fileExists(appBackupPath(asarPath))
	ts.Writable = isDirLikelyWritable(filepath.Dir(asarPath))

	raw, err := ReadASARFile(asarPath, "dist/utils.js")
	if err != nil {
		ts.Error = err.Error()
		return ts
	}
	code := string(raw)
	switch {
	case strings.Contains(code, appPatchStart):
		ts.Patched = true
		ts.PatchKind = PatchAgyConnect
		ts.PatchRevision = extractPatchRevision(code)
		ts.NeedsUpgrade = ts.PatchRevision != currentPayloadRevision()
	case strings.Contains(code, legacyAppPatchStart):
		ts.Patched = true
		ts.PatchKind = PatchLegacyExternal
	}
	return ts
}

func inspectIDE(appDir string) TargetStatus {
	ts := TargetStatus{Kind: TargetIDE, PatchKind: PatchNone}
	if appDir == "" {
		return ts
	}
	p := makeIDEPaths(appDir)
	ts.Detected = true
	ts.Path = appDir
	ts.HasBackup = fileExists(p.mainBak) || fileExists(p.workbenchBak) || fileExists(p.jetskiBak)
	ts.Writable = isDirLikelyWritable(p.outDir)

	raw, err := os.ReadFile(p.mainJS)
	if err != nil {
		ts.Error = err.Error()
		return ts
	}
	code := string(raw)
	switch {
	case strings.Contains(code, ideHookImport):
		ts.Patched = true
		ts.PatchKind = PatchAgyConnect
		if hookRaw, hErr := os.ReadFile(filepath.Join(p.outDir, ideMainJS)); hErr == nil {
			ts.PatchRevision = extractPatchRevision(string(hookRaw))
		}
		ts.NeedsUpgrade = ts.PatchRevision != currentPayloadRevision()
	case strings.Contains(code, legacyIDEHookImport):
		ts.Patched = true
		ts.PatchKind = PatchLegacyExternal
	}
	return ts
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isDirWritable(dir string) bool {
	if dir == "" {
		return false
	}
	tmp, err := os.CreateTemp(dir, ".agy-rtl-probe-*")
	if err != nil {
		return false
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return true
}
