package rtl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

//go:embed assets/*
var assetsFS embed.FS

const (
	appPatchStart       = "/* AGYCONNECT RTL PATCH */"
	appPatchEnd         = "/* END AGYCONNECT RTL PATCH */"
	legacyAppPatchStart = "/* ANTIGRAVITY RTL PATCH */"

	ideHookImport       = "import './agyconnect-rtl-main.js';"
	legacyIDEHookImport = "import './antigravity-rtl-main.js';"

	appFontEntry = "dist/agyconnect-vazirmatn.woff2"
	ideFontFile  = "agyconnect-vazirmatn.woff2"
	ideClientJS  = "agyconnect-rtl-client.js"
	ideMainJS    = "agyconnect-rtl-main.js"
	backupSuffix = ".agy-rtl-bak"
)

// ErrInvalidTarget is returned when an unsupported RTL target name is supplied.
var ErrInvalidTarget = errors.New("invalid RTL target")

var (
	patchRevRe         = regexp.MustCompile(`/\* agy-rtl-rev:([0-9a-f]{12}) \*/`)
	appAnchorRes       = []*regexp.Regexp{
		regexp.MustCompile(`void\s+loadHubWindowUrl\s*\((?:[^;{}]|\{[^{};]*\})+\);?`),
		regexp.MustCompile(`await\s+win\.loadURL\s*\(\s*url\s*\);?`),
		regexp.MustCompile(`void\s+win\.loadURL\s*\(\s*url\s*\);?`),
	}
	fontSrcDirectiveRe = regexp.MustCompile(`(?i)font-src[^;"]*`)
	fontSrcDataRe      = regexp.MustCompile(`(?i)(?:^|\s)data:`)
	singleQuoteSelfRe  = regexp.MustCompile(`(?i)'self'`)
	plistHashRe        = regexp.MustCompile(`(<key>hash</key>\s*<string>)([0-9a-fA-F]{64})(</string>)`)

	patchMu sync.Mutex
)

// TargetResult reports the outcome of enabling or disabling RTL on one target.
type TargetResult struct {
	Kind    TargetKind `json:"kind"`
	Path    string     `json:"path,omitempty"`
	Changed bool       `json:"changed"`
	OK      bool       `json:"ok"`
	Message string     `json:"message"`
}

// OperationResult summarizes an Enable or Disable call across requested targets.
type OperationResult struct {
	Results []TargetResult `json:"results"`
	Status  Status         `json:"status"`
}

type idePaths struct {
	outDir       string
	mainJS       string
	mainBak      string
	workbench    string
	workbenchBak string
	jetski       string
	jetskiBak    string
}

func makeIDEPaths(appDir string) idePaths {
	outDir := filepath.Join(appDir, "out")
	wbDir := filepath.Join(outDir, "vs", "code", "electron-browser", "workbench")
	mainJS := filepath.Join(outDir, "main.js")
	workbench := filepath.Join(wbDir, "workbench.html")
	jetski := filepath.Join(wbDir, "workbench-jetski-agent.html")
	return idePaths{
		outDir:       outDir,
		mainJS:       mainJS,
		mainBak:      mainJS + backupSuffix,
		workbench:    workbench,
		workbenchBak: workbench + backupSuffix,
		jetski:       jetski,
		jetskiBak:    jetski + backupSuffix,
	}
}

func appBackupPath(asarPath string) string {
	return asarPath + backupSuffix
}

func loadAsset(name string) ([]byte, error) {
	return assetsFS.ReadFile("assets/" + name)
}

// FindAppAnchor locates the window load URL call in Antigravity's dist/utils.js.
func FindAppAnchor(code string) string {
	for _, re := range appAnchorRes {
		if m := re.FindString(code); m != "" {
			return m
		}
	}
	return ""
}

// StripAppPatch reverts an AgyConnect patch block back to its original load-URL anchor.
func StripAppPatch(code string) (string, bool) {
	start := strings.Index(code, appPatchStart)
	if start < 0 {
		return code, false
	}
	endRel := strings.LastIndex(code[start:], appPatchEnd)
	if endRel <= 0 {
		return "", false
	}
	end := start + endRel + len(appPatchEnd)
	block := code[start:end]
	inner := strings.TrimSpace(strings.TrimSuffix(block, appPatchEnd))
	tail := inner
	if idx := strings.LastIndex(inner, "\n}"); idx >= 0 {
		tail = inner[idx+2:]
	}
	anchor := FindAppAnchor(tail)
	if anchor == "" {
		anchor = FindAppAnchor(block)
	}
	if anchor == "" {
		return "", false
	}
	return code[:start] + anchor + code[end:], true
}

var (
	payloadRevOnce sync.Once
	payloadRevVal  string
)

// currentPayloadRevision hashes the embedded JS/font assets so outdated patches can be detected.
func currentPayloadRevision() string {
	payloadRevOnce.Do(func() {
		h := sha256.New()
		for _, name := range []string{"rtl_core.js", "rtl_ui.js", "app_hook.js", "ide_main.js", "Vazirmatn-Variable.woff2"} {
			if data, err := loadAsset(name); err == nil {
				_, _ = h.Write([]byte(name))
				_, _ = h.Write([]byte{0})
				_, _ = h.Write(data)
				_, _ = h.Write([]byte{0})
			}
		}
		payloadRevVal = hex.EncodeToString(h.Sum(nil))[:12]
	})
	return payloadRevVal
}

func revisionBanner() string {
	return "/* agy-rtl-rev:" + currentPayloadRevision() + " */"
}

func extractPatchRevision(code string) string {
	m := patchRevRe.FindStringSubmatch(code)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func renderAppHook(configPath, anchor string) (string, error) {
	coreBytes, err := loadAsset("rtl_core.js")
	if err != nil {
		return "", err
	}
	uiBytes, err := loadAsset("rtl_ui.js")
	if err != nil {
		return "", err
	}
	hookBytes, err := loadAsset("app_hook.js")
	if err != nil {
		return "", err
	}
	cfgJSON, err := json.Marshal(configPath)
	if err != nil {
		return "", err
	}
	coreJSON, err := json.Marshal(string(coreBytes))
	if err != nil {
		return "", err
	}
	uiJSON, err := json.Marshal(string(uiBytes))
	if err != nil {
		return "", err
	}
	rendered := strings.NewReplacer(
		"__AGY_RTL_CONFIG_PATH__", string(cfgJSON),
		"__AGY_RTL_CORE__", string(coreJSON),
		"__AGY_RTL_UI__", string(uiJSON),
		"__AGY_RTL_LOAD_URL_CALL__", anchor,
	).Replace(string(hookBytes))
	rendered = strings.Replace(rendered, appPatchStart, appPatchStart+"\n"+revisionBanner(), 1)
	return strings.TrimSpace(rendered), nil
}

func renderIDEMain(configPath string) ([]byte, error) {
	mainBytes, err := loadAsset("ide_main.js")
	if err != nil {
		return nil, err
	}
	cfgJSON, err := json.Marshal(configPath)
	if err != nil {
		return nil, err
	}
	body := strings.ReplaceAll(string(mainBytes), "__AGY_RTL_CONFIG_PATH__", string(cfgJSON))
	return []byte(revisionBanner() + "\n" + body), nil
}

func renderIDEClient() ([]byte, error) {
	coreBytes, err := loadAsset("rtl_core.js")
	if err != nil {
		return nil, err
	}
	uiBytes, err := loadAsset("rtl_ui.js")
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(coreBytes)+1+len(uiBytes))
	out = append(out, coreBytes...)
	out = append(out, '\n')
	out = append(out, uiBytes...)
	return out, nil
}

// NormalizeTarget validates and normalizes an RTL target string.
func NormalizeTarget(t TargetKind) (TargetKind, error) {
	switch TargetKind(strings.ToLower(strings.TrimSpace(string(t)))) {
	case "", TargetAuto:
		return TargetAuto, nil
	case TargetApp:
		return TargetApp, nil
	case TargetIDE:
		return TargetIDE, nil
	default:
		return "", fmt.Errorf("%w: %q (expected auto, app, or ide)", ErrInvalidTarget, t)
	}
}

func resolveConfigPath(paths *config.Paths) string {
	if paths == nil {
		return ""
	}
	return paths.RTLConfigFile()
}

// Enable installs or updates the AgyConnect Smart RTL patch on the requested target(s).
func Enable(paths *config.Paths, target TargetKind, opts DetectOptions) (OperationResult, error) {
	normTarget, err := NormalizeTarget(target)
	if err != nil {
		return OperationResult{}, err
	}

	patchMu.Lock()
	defer patchMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := acquirePatchLock(ctx, paths)
	if err != nil {
		return OperationResult{}, err
	}
	defer unlock()

	target = normTarget
	before := Inspect(paths, opts)
	cfgPath := resolveConfigPath(paths)
	var results []TargetResult

	if target == TargetAuto || target == TargetApp {
		if before.App.Detected {
			results = append(results, patchApp(before.App.Path, cfgPath))
		} else if target == TargetApp {
			results = append(results, TargetResult{Kind: TargetApp, OK: false, Message: "Antigravity Desktop (app.asar) not found"})
		}
	}
	if target == TargetAuto || target == TargetIDE {
		if before.IDE.Detected {
			results = append(results, patchIDE(before.IDE.Path, cfgPath))
		} else if target == TargetIDE {
			results = append(results, TargetResult{Kind: TargetIDE, OK: false, Message: "Antigravity IDE (resources/app) not found"})
		}
	}

	if len(results) == 0 {
		return OperationResult{Status: before}, fmt.Errorf("no Antigravity installation detected")
	}

	after := Inspect(paths, opts)
	var firstErr error
	for _, r := range results {
		if !r.OK && firstErr == nil {
			firstErr = fmt.Errorf("%s: %s", r.Kind, r.Message)
		}
	}
	return OperationResult{Results: results, Status: after}, firstErr
}

// Disable removes the AgyConnect Smart RTL patch and restores original backups.
func Disable(paths *config.Paths, target TargetKind, opts DetectOptions) (OperationResult, error) {
	normTarget, err := NormalizeTarget(target)
	if err != nil {
		return OperationResult{}, err
	}

	patchMu.Lock()
	defer patchMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := acquirePatchLock(ctx, paths)
	if err != nil {
		return OperationResult{}, err
	}
	defer unlock()

	target = normTarget
	before := Inspect(paths, opts)
	var results []TargetResult

	if target == TargetAuto || target == TargetApp {
		if before.App.Detected {
			results = append(results, restoreApp(before.App.Path))
		} else if target == TargetApp {
			results = append(results, TargetResult{Kind: TargetApp, OK: false, Message: "Antigravity Desktop (app.asar) not found"})
		}
	}
	if target == TargetAuto || target == TargetIDE {
		if before.IDE.Detected {
			results = append(results, restoreIDE(before.IDE.Path))
		} else if target == TargetIDE {
			results = append(results, TargetResult{Kind: TargetIDE, OK: false, Message: "Antigravity IDE (resources/app) not found"})
		}
	}

	if len(results) == 0 {
		return OperationResult{Status: before}, fmt.Errorf("no Antigravity installation detected")
	}

	after := Inspect(paths, opts)
	var firstErr error
	for _, r := range results {
		if !r.OK && firstErr == nil {
			firstErr = fmt.Errorf("%s: %s", r.Kind, r.Message)
		}
	}
	return OperationResult{Results: results, Status: after}, firstErr
}

// ReconcileAutoRepatch re-applies AgyConnect Smart RTL only when opt-in AutoRepatch is enabled
// and Antigravity is not currently running.
func ReconcileAutoRepatch(paths *config.Paths, appRunning bool, opts DetectOptions) (bool, error) {
	if paths == nil {
		return false, nil
	}
	cfg := LoadConfig(paths)
	if !cfg.AutoRepatch || appRunning {
		return false, nil
	}

	patchMu.Lock()
	defer patchMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	unlock, err := acquirePatchLock(ctx, paths)
	if err != nil {
		return false, err
	}
	defer unlock()

	if !LoadConfig(paths).AutoRepatch {
		return false, nil
	}

	st := Inspect(paths, opts)
	cfgPath := resolveConfigPath(paths)
	changed := false
	var firstErr error

	if st.App.Detected && (st.App.PatchKind == PatchNone || (st.App.PatchKind == PatchAgyConnect && st.App.NeedsUpgrade)) && st.App.Writable && st.App.Error == "" {
		res := patchApp(st.App.Path, cfgPath)
		if res.OK && res.Changed {
			changed = true
			config.DefaultLogger().Log("INFO", "rtl", "auto-repatched Antigravity Desktop app.asar (rev=%s)", currentPayloadRevision())
		} else if !res.OK && firstErr == nil {
			firstErr = fmt.Errorf("app: %s", res.Message)
		}
	}
	if st.IDE.Detected && (st.IDE.PatchKind == PatchNone || (st.IDE.PatchKind == PatchAgyConnect && st.IDE.NeedsUpgrade)) && st.IDE.Writable && st.IDE.Error == "" {
		res := patchIDE(st.IDE.Path, cfgPath)
		if res.OK && res.Changed {
			changed = true
			config.DefaultLogger().Log("INFO", "rtl", "auto-repatched Antigravity IDE (rev=%s)", currentPayloadRevision())
		} else if !res.OK && firstErr == nil {
			firstErr = fmt.Errorf("ide: %s", res.Message)
		}
	}
	return changed, firstErr
}

func findMacOSAppBundle(asarPath string) (appBundle, plistPath string, ok bool) {
	if !strings.EqualFold(filepath.Base(asarPath), "app.asar") {
		return "", "", false
	}
	resourcesDir := filepath.Dir(asarPath)
	if filepath.Base(resourcesDir) != "Resources" {
		return "", "", false
	}
	contentsDir := filepath.Dir(resourcesDir)
	if filepath.Base(contentsDir) != "Contents" {
		return "", "", false
	}
	bundleDir := filepath.Dir(contentsDir)
	if !strings.HasSuffix(strings.ToLower(bundleDir), ".app") {
		return "", "", false
	}
	plist := filepath.Join(contentsDir, "Info.plist")
	if !fileExists(plist) {
		return "", "", false
	}
	return bundleDir, plist, true
}

func hasElectronAsarIntegrity(plistBytes []byte) bool {
	return bytes.Contains(plistBytes, []byte("ElectronAsarIntegrity")) &&
		bytes.Contains(plistBytes, []byte("Resources/app.asar"))
}

// updatePlistASARHash updates ElectronAsarIntegrity["Resources/app.asar"].hash in an XML Info.plist.
func updatePlistASARHash(plistBytes []byte, newHash string) ([]byte, bool, error) {
	if bytes.HasPrefix(plistBytes, []byte("bplist")) {
		return nil, false, fmt.Errorf("binary Info.plist contains ElectronAsarIntegrity; unsupported on this platform")
	}
	if !hasElectronAsarIntegrity(plistBytes) {
		return plistBytes, false, nil
	}
	src := string(plistBytes)
	integrityKey := strings.Index(src, "<key>ElectronAsarIntegrity</key>")
	if integrityKey < 0 {
		return plistBytes, false, nil
	}
	resKeyRel := strings.Index(src[integrityKey:], "<key>Resources/app.asar</key>")
	if resKeyRel < 0 {
		return plistBytes, false, nil
	}
	resKeyIdx := integrityKey + resKeyRel
	dictStartRel := strings.Index(src[resKeyIdx:], "<dict>")
	if dictStartRel < 0 {
		return nil, false, fmt.Errorf("malformed ElectronAsarIntegrity entry in Info.plist")
	}
	dictStart := resKeyIdx + dictStartRel
	dictEndRel := strings.Index(src[dictStart:], "</dict>")
	if dictEndRel < 0 {
		return nil, false, fmt.Errorf("unterminated ElectronAsarIntegrity entry in Info.plist")
	}
	dictEnd := dictStart + dictEndRel + len("</dict>")
	dictBody := src[dictStart:dictEnd]
	loc := plistHashRe.FindStringSubmatchIndex(dictBody)
	if loc == nil {
		return nil, false, fmt.Errorf("ElectronAsarIntegrity hash field not found for Resources/app.asar")
	}
	oldHash := dictBody[loc[4]:loc[5]]
	if strings.EqualFold(oldHash, newHash) {
		return plistBytes, false, nil
	}
	updatedDict := dictBody[:loc[4]] + newHash + dictBody[loc[5]:]
	return []byte(src[:dictStart] + updatedDict + src[dictEnd:]), true, nil
}

func isMacBundleSigned(appBundle string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if _, err := exec.LookPath("codesign"); err == nil {
		if err := exec.Command("codesign", "-dv", appBundle).Run(); err == nil {
			return true
		}
	}
	return fileExists(filepath.Join(appBundle, "Contents", "_CodeSignature", "CodeResources"))
}

func adhocResignMacBundle(appBundle string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if _, err := exec.LookPath("codesign"); err != nil {
		return fmt.Errorf("codesign not available to re-sign %q: %w", appBundle, err)
	}
	out, err := exec.Command("codesign", "--force", "--deep", "--sign", "-", appBundle).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("codesign failed for %q: %w (%s)", appBundle, err, msg)
		}
		return fmt.Errorf("codesign failed for %q: %w", appBundle, err)
	}
	return nil
}

func patchApp(asarPath, configPath string) TargetResult {
	res := TargetResult{Kind: TargetApp, Path: asarPath}
	if !isDirWritable(filepath.Dir(asarPath)) {
		res.Message = fmt.Sprintf("directory %q is not writable; check permissions", filepath.Dir(asarPath))
		return res
	}
	rawUtils, err := ReadASARFile(asarPath, "dist/utils.js")
	if err != nil {
		res.Message = fmt.Sprintf("failed to read dist/utils.js: %v", err)
		return res
	}
	utilsCode := string(rawUtils)
	if strings.Contains(utilsCode, legacyAppPatchStart) {
		res.Message = "another RTL patch is already installed; restore it first before enabling AgyConnect RTL"
		return res
	}

	alreadyPatched := strings.Contains(utilsCode, appPatchStart)
	if alreadyPatched && extractPatchRevision(utilsCode) == currentPayloadRevision() && strings.Contains(utilsCode, strconv.Quote(configPath)) {
		res.OK = true
		res.Changed = false
		res.Message = "Antigravity Desktop app.asar is already up to date"
		return res
	}

	bakPath := appBackupPath(asarPath)
	cleanUtils := utilsCode
	if alreadyPatched {
		stripped, ok := StripAppPatch(utilsCode)
		if !ok {
			res.Message = "existing AgyConnect RTL patch could not be stripped cleanly; restore backup or reinstall Antigravity"
			return res
		}
		cleanUtils = stripped
	}

	anchor := FindAppAnchor(cleanUtils)
	if anchor == "" {
		res.Message = "supported loadURL anchor not found in dist/utils.js (unsupported Antigravity version)"
		return res
	}
	hook, err := renderAppHook(configPath, anchor)
	if err != nil {
		res.Message = fmt.Sprintf("failed to build RTL payload: %v", err)
		return res
	}
	fontBytes, err := loadAsset("Vazirmatn-Variable.woff2")
	if err != nil {
		res.Message = fmt.Sprintf("failed to load embedded Vazirmatn font: %v", err)
		return res
	}

	appBundle, plistPath, isMacBundle := findMacOSAppBundle(asarPath)
	plistBak := plistPath + backupSuffix
	hasExistingSig := false
	var plistBytes []byte
	var plistHasIntegrity bool
	if isMacBundle {
		hasExistingSig = isMacBundleSigned(appBundle)
		if raw, rErr := os.ReadFile(plistPath); rErr == nil {
			plistBytes = raw
			plistHasIntegrity = hasElectronAsarIntegrity(raw)
		}
	}

	createdAsarBak := false
	upgradeBakPath := ""
	if !alreadyPatched {
		if err := copyFileAtomic(asarPath, bakPath); err != nil {
			res.Message = fmt.Sprintf("failed to create backup: %v", err)
			return res
		}
		createdAsarBak = true
		if isMacBundle && !plistHasIntegrity && fileExists(plistBak) {
			_ = os.Remove(plistBak)
		}
	} else {
		upgradeBakPath = asarPath + ".agy-upgrade.tmp"
		if err := copyFileAtomic(asarPath, upgradeBakPath); err != nil {
			res.Message = fmt.Sprintf("failed to snapshot app.asar before upgrade: %v", err)
			return res
		}
	}

	patchedUtils := strings.Replace(cleanUtils, anchor, hook, 1)
	if err := PatchASARFiles(asarPath, map[string][]byte{
		"dist/utils.js": []byte(patchedUtils),
		appFontEntry:    fontBytes,
	}, nil); err != nil {
		if createdAsarBak {
			_ = os.Remove(bakPath)
		}
		if upgradeBakPath != "" {
			_ = os.Remove(upgradeBakPath)
		}
		res.Message = fmt.Sprintf("failed to repack app.asar: %v", err)
		return res
	}

	rollbackApp := func() {
		if createdAsarBak {
			_ = copyFileAtomic(bakPath, asarPath)
			_ = os.Remove(bakPath)
		} else if upgradeBakPath != "" {
			_ = copyFileAtomic(upgradeBakPath, asarPath)
			_ = os.Remove(upgradeBakPath)
		}
	}

	updatedPlist := false
	createdPlistBak := false
	if isMacBundle && plistHasIntegrity {
		arch, pErr := parseASAR(asarPath)
		if pErr != nil {
			rollbackApp()
			res.Message = fmt.Sprintf("failed to verify repacked app.asar header hash: %v", pErr)
			return res
		}
		nextPlist, changed, uErr := updatePlistASARHash(plistBytes, arch.headerHash)
		if uErr != nil {
			rollbackApp()
			res.Message = fmt.Sprintf("failed to update Info.plist ElectronAsarIntegrity: %v", uErr)
			return res
		}
		if changed {
			if !alreadyPatched || !fileExists(plistBak) {
				if err := copyFileAtomic(plistPath, plistBak); err != nil {
					rollbackApp()
					res.Message = fmt.Sprintf("failed to back up Info.plist: %v", err)
					return res
				}
				createdPlistBak = true
			}
			if err := config.AtomicWriteFile(plistPath, nextPlist, 0o644); err != nil {
				if createdPlistBak {
					_ = os.Remove(plistBak)
				}
				rollbackApp()
				res.Message = fmt.Sprintf("failed to write updated Info.plist: %v", err)
				return res
			}
			updatedPlist = true
		}
	}

	if isMacBundle && runtime.GOOS == "darwin" && (hasExistingSig || updatedPlist) {
		if err := adhocResignMacBundle(appBundle); err != nil {
			if updatedPlist && createdPlistBak {
				_ = copyFileAtomic(plistBak, plistPath)
				_ = os.Remove(plistBak)
			} else if updatedPlist {
				_ = config.AtomicWriteFile(plistPath, plistBytes, 0o644)
			}
			rollbackApp()
			res.Message = fmt.Sprintf("patched app.asar but failed to ad-hoc re-sign bundle: %v (run: codesign --force --deep --sign - %q)", err, appBundle)
			return res
		}
	}

	if upgradeBakPath != "" {
		_ = os.Remove(upgradeBakPath)
	}
	res.OK = true
	res.Changed = true
	res.Message = "patched Antigravity Desktop app.asar"
	return res
}

func restoreApp(asarPath string) TargetResult {
	res := TargetResult{Kind: TargetApp, Path: asarPath}
	if !isDirWritable(filepath.Dir(asarPath)) {
		res.Message = fmt.Sprintf("directory %q is not writable; check permissions", filepath.Dir(asarPath))
		return res
	}
	bakPath := appBackupPath(asarPath)
	if !fileExists(bakPath) {
		res.Message = "no AgyConnect RTL backup found for app.asar"
		return res
	}
	if liveUtils, lErr := ReadASARFile(asarPath, "dist/utils.js"); lErr == nil {
		liveCode := string(liveUtils)
		if !strings.Contains(liveCode, appPatchStart) && !strings.Contains(liveCode, legacyAppPatchStart) {
			_ = os.Remove(bakPath)
			if _, plistPath, isMacBundle := findMacOSAppBundle(asarPath); isMacBundle {
				_ = os.Remove(plistPath + backupSuffix)
			}
			res.OK = true
			res.Changed = false
			res.Message = "app.asar is already unpatched (likely updated); removed stale backup without downgrading"
			return res
		}
	}
	rawBak, err := ReadASARFile(bakPath, "dist/utils.js")
	if err != nil {
		res.Message = fmt.Sprintf("backup verification failed: %v", err)
		return res
	}
	if strings.Contains(string(rawBak), appPatchStart) || strings.Contains(string(rawBak), legacyAppPatchStart) {
		res.Message = "backup appears to be patched already; refusing to overwrite app.asar"
		return res
	}
	if err := copyFileAtomic(bakPath, asarPath); err != nil {
		res.Message = fmt.Sprintf("failed to restore app.asar: %v", err)
		return res
	}

	appBundle, plistPath, isMacBundle := findMacOSAppBundle(asarPath)
	if isMacBundle {
		plistBak := plistPath + backupSuffix
		if fileExists(plistBak) {
			if err := copyFileAtomic(plistBak, plistPath); err != nil {
				res.Message = fmt.Sprintf("restored app.asar but failed to restore Info.plist: %v", err)
				return res
			}
			_ = os.Remove(plistBak)
		}
		if runtime.GOOS == "darwin" && isMacBundleSigned(appBundle) {
			if _, err := exec.LookPath("codesign"); err == nil {
				if err := exec.Command("codesign", "-v", appBundle).Run(); err != nil {
					if rErr := adhocResignMacBundle(appBundle); rErr != nil {
						res.Message = fmt.Sprintf("restored app.asar but failed to re-sign bundle: %v", rErr)
						return res
					}
				}
			}
		}
	}

	_ = os.Remove(bakPath)
	res.OK = true
	res.Changed = true
	res.Message = "restored original Antigravity Desktop app.asar"
	return res
}

func insertIDEHookImport(code string) string {
	if strings.HasPrefix(code, "#!") {
		if nl := strings.IndexByte(code, '\n'); nl >= 0 {
			return code[:nl+1] + ideHookImport + "\n" + code[nl+1:]
		}
		return code + "\n" + ideHookImport + "\n"
	}
	return ideHookImport + "\n" + code
}

func htmlNeedsCSPPatchContent(content string) bool {
	if !fontSrcDirectiveRe.MatchString(content) {
		return false
	}
	for _, directive := range fontSrcDirectiveRe.FindAllString(content, -1) {
		if !fontSrcDataRe.MatchString(directive) && singleQuoteSelfRe.MatchString(directive) {
			return true
		}
	}
	return false
}

func htmlHasFontSrcData(content string) bool {
	for _, directive := range fontSrcDirectiveRe.FindAllString(content, -1) {
		if fontSrcDataRe.MatchString(directive) {
			return true
		}
	}
	return false
}

func htmlNeedsCSPPatch(htmlPath string) bool {
	if !fileExists(htmlPath) {
		return false
	}
	raw, err := os.ReadFile(htmlPath)
	if err != nil {
		return false
	}
	return htmlNeedsCSPPatchContent(string(raw))
}

func patchIDE(appDir, configPath string) TargetResult {
	res := TargetResult{Kind: TargetIDE, Path: appDir}
	p := makeIDEPaths(appDir)
	if !isDirWritable(p.outDir) {
		res.Message = fmt.Sprintf("directory %q is not writable; check permissions", p.outDir)
		return res
	}
	mainRaw, err := os.ReadFile(p.mainJS)
	if err != nil {
		res.Message = fmt.Sprintf("failed to read out/main.js: %v", err)
		return res
	}
	mainCode := string(mainRaw)
	if strings.Contains(mainCode, legacyIDEHookImport) {
		res.Message = "another RTL patch is already installed in IDE; restore it first before enabling AgyConnect RTL"
		return res
	}

	alreadyHooked := strings.Contains(mainCode, ideHookImport)
	if alreadyHooked {
		if hookRaw, hErr := os.ReadFile(filepath.Join(p.outDir, ideMainJS)); hErr == nil && extractPatchRevision(string(hookRaw)) == currentPayloadRevision() {
			needsHTML := false
			for _, htmlPath := range []string{p.workbench, p.jetski} {
				if htmlNeedsCSPPatch(htmlPath) {
					needsHTML = true
					break
				}
			}
			if !needsHTML {
				res.OK = true
				res.Changed = false
				res.Message = "Antigravity IDE is already up to date"
				return res
			}
		}
	}

	fontBytes, err := loadAsset("Vazirmatn-Variable.woff2")
	if err != nil {
		res.Message = fmt.Sprintf("failed to load embedded font: %v", err)
		return res
	}
	clientBytes, err := renderIDEClient()
	if err != nil {
		res.Message = fmt.Sprintf("failed to render IDE client script: %v", err)
		return res
	}
	mainHookBytes, err := renderIDEMain(configPath)
	if err != nil {
		res.Message = fmt.Sprintf("failed to render IDE main hook: %v", err)
		return res
	}

	var createdMainBak bool
	var createdHTMLBaks [][2]string
	var patchedHTMLOrig = make(map[string][]byte)
	var writtenAssets []string
	var origAssets = make(map[string][]byte)
	var mainModified bool

	rollback := func() {
		for htmlPath, orig := range patchedHTMLOrig {
			_ = config.AtomicWriteFile(htmlPath, orig, 0o644)
		}
		if mainModified {
			_ = config.AtomicWriteFile(p.mainJS, mainRaw, 0o644)
		}
		for _, assetPath := range writtenAssets {
			if orig, existed := origAssets[assetPath]; existed {
				_ = config.AtomicWriteFile(assetPath, orig, 0o644)
			} else {
				_ = os.Remove(assetPath)
			}
		}
		for _, pair := range createdHTMLBaks {
			_ = os.Remove(pair[1])
		}
		if createdMainBak {
			_ = os.Remove(p.mainBak)
		}
	}

	if !alreadyHooked {
		if err := copyFileAtomic(p.mainJS, p.mainBak); err != nil {
			res.Message = fmt.Sprintf("failed to back up out/main.js: %v", err)
			return res
		}
		createdMainBak = true
	}

	for _, pair := range [][2]string{{p.workbench, p.workbenchBak}, {p.jetski, p.jetskiBak}} {
		if !fileExists(pair[0]) {
			continue
		}
		raw, rErr := os.ReadFile(pair[0])
		if rErr != nil {
			rollback()
			res.Message = fmt.Sprintf("failed to read %s: %v", filepath.Base(pair[0]), rErr)
			return res
		}
		content := string(raw)
		if htmlHasFontSrcData(content) {
			if !alreadyHooked && fileExists(pair[1]) {
				_ = os.Remove(pair[1])
			}
			continue
		}
		if htmlNeedsCSPPatchContent(content) {
			if err := copyFileAtomic(pair[0], pair[1]); err != nil {
				rollback()
				res.Message = fmt.Sprintf("failed to back up %s: %v", filepath.Base(pair[0]), err)
				return res
			}
			createdHTMLBaks = append(createdHTMLBaks, pair)
		} else if !alreadyHooked && fileExists(pair[1]) {
			_ = os.Remove(pair[1])
		}
	}

	assets := []struct {
		name string
		data []byte
	}{
		{ideFontFile, fontBytes},
		{ideClientJS, clientBytes},
		{ideMainJS, mainHookBytes},
	}
	for _, a := range assets {
		dst := filepath.Join(p.outDir, a.name)
		if prev, pErr := os.ReadFile(dst); pErr == nil {
			origAssets[dst] = prev
		}
		if err := config.AtomicWriteFile(dst, a.data, 0o644); err != nil {
			rollback()
			res.Message = fmt.Sprintf("failed to write %s: %v", a.name, err)
			return res
		}
		writtenAssets = append(writtenAssets, dst)
	}

	if !alreadyHooked {
		if err := config.AtomicWriteFile(p.mainJS, []byte(insertIDEHookImport(mainCode)), 0o644); err != nil {
			rollback()
			res.Message = fmt.Sprintf("failed to patch out/main.js: %v", err)
			return res
		}
		mainModified = true
	}

	for _, htmlPath := range []string{p.workbench, p.jetski} {
		if !fileExists(htmlPath) {
			continue
		}
		prev, _ := os.ReadFile(htmlPath)
		changed, err := patchCSPFontData(htmlPath)
		if err != nil {
			rollback()
			res.Message = fmt.Sprintf("failed to patch CSP in %s: %v", filepath.Base(htmlPath), err)
			return res
		}
		if changed {
			patchedHTMLOrig[htmlPath] = prev
		}
	}

	res.OK = true
	res.Changed = true
	res.Message = "patched Antigravity IDE"
	return res
}

func patchCSPFontData(htmlPath string) (bool, error) {
	if !fileExists(htmlPath) {
		return false, nil
	}
	raw, err := os.ReadFile(htmlPath)
	if err != nil {
		return false, err
	}
	content := string(raw)
	if !fontSrcDirectiveRe.MatchString(content) || htmlHasFontSrcData(content) {
		return false, nil
	}
	updated := fontSrcDirectiveRe.ReplaceAllStringFunc(content, func(directive string) string {
		if fontSrcDataRe.MatchString(directive) {
			return directive
		}
		loc := singleQuoteSelfRe.FindStringIndex(directive)
		if loc == nil {
			return directive
		}
		return directive[:loc[1]] + " data:" + directive[loc[1]:]
	})
	if updated == content {
		return false, nil
	}
	if err := config.AtomicWriteFile(htmlPath, []byte(updated), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func restoreIDE(appDir string) TargetResult {
	res := TargetResult{Kind: TargetIDE, Path: appDir}
	p := makeIDEPaths(appDir)
	hasAnyBak := fileExists(p.mainBak) || fileExists(p.workbenchBak) || fileExists(p.jetskiBak)
	if !hasAnyBak {
		res.Message = "no AgyConnect RTL backup found for Antigravity IDE"
		return res
	}
	if !isDirWritable(p.outDir) {
		res.Message = fmt.Sprintf("directory %q is not writable; check permissions", p.outDir)
		return res
	}

	if fileExists(p.mainBak) {
		if liveMain, lErr := os.ReadFile(p.mainJS); lErr == nil {
			liveCode := string(liveMain)
			if !strings.Contains(liveCode, ideHookImport) && !strings.Contains(liveCode, legacyIDEHookImport) {
				_ = os.Remove(p.mainBak)
				_ = os.Remove(p.workbenchBak)
				_ = os.Remove(p.jetskiBak)
				res.OK = true
				res.Changed = false
				res.Message = "Antigravity IDE is already unpatched (likely updated); removed stale backups without downgrading"
				return res
			}
		}
		bakRaw, err := os.ReadFile(p.mainBak)
		if err != nil {
			res.Message = fmt.Sprintf("backup verification failed: %v", err)
			return res
		}
		if strings.Contains(string(bakRaw), ideHookImport) || strings.Contains(string(bakRaw), legacyIDEHookImport) {
			res.Message = "IDE backup appears to be patched already; refusing to overwrite out/main.js"
			return res
		}
	}

	var mainRestored bool
	var origMainBeforeRestore []byte
	if fileExists(p.mainBak) {
		origMainBeforeRestore, _ = os.ReadFile(p.mainJS)
		if err := copyFileAtomic(p.mainBak, p.mainJS); err != nil {
			res.Message = fmt.Sprintf("failed to restore out/main.js: %v", err)
			return res
		}
		mainRestored = true
	} else if liveMain, lErr := os.ReadFile(p.mainJS); lErr == nil && (strings.Contains(string(liveMain), ideHookImport) || strings.Contains(string(liveMain), legacyIDEHookImport)) {
		res.Message = "out/main.js backup is missing while IDE hook is still imported; refusing to delete hook module"
		return res
	}

	htmlPairs := [][2]string{{p.workbenchBak, p.workbench}, {p.jetskiBak, p.jetski}}
	for _, pair := range htmlPairs {
		if !fileExists(pair[0]) {
			continue
		}
		if err := copyFileAtomic(pair[0], pair[1]); err != nil {
			if mainRestored && len(origMainBeforeRestore) > 0 {
				_ = config.AtomicWriteFile(p.mainJS, origMainBeforeRestore, 0o644)
			}
			res.Message = fmt.Sprintf("failed to restore %s: %v", filepath.Base(pair[1]), err)
			return res
		}
	}

	if fileExists(p.mainBak) {
		_ = os.Remove(p.mainBak)
	}
	for _, pair := range htmlPairs {
		if fileExists(pair[0]) {
			_ = os.Remove(pair[0])
		}
	}
	for _, name := range []string{ideMainJS, ideClientJS, ideFontFile} {
		_ = os.Remove(filepath.Join(p.outDir, name))
	}

	res.OK = true
	res.Changed = true
	res.Message = "restored original Antigravity IDE files"
	return res
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".agy-rtl-copy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFileAtomic(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
