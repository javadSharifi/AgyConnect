package rtl

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func buildSyntheticASAR(t *testing.T, path string, files map[string][]byte, unpacked []string) {
	t.Helper()
	root := &asarEntry{Files: make(map[string]*asarEntry)}
	var data []byte
	var offset int64

	// Deterministic sorted creation.
	insert := func(rel string, entry *asarEntry) {
		parts := strings.Split(rel, "/")
		cur := root
		for _, p := range parts[:len(parts)-1] {
			next, ok := cur.Files[p]
			if !ok {
				next = &asarEntry{Files: make(map[string]*asarEntry)}
				cur.Files[p] = next
			}
			cur = next
		}
		cur.Files[parts[len(parts)-1]] = entry
	}

	for rel, content := range files {
		e := &asarEntry{
			Size:      int64(len(content)),
			Offset:    itoa64(offset),
			Integrity: computeASARIntegrity(content),
		}
		insert(rel, e)
		data = append(data, content...)
		offset += int64(len(content))
	}
	for _, rel := range unpacked {
		insert(rel, &asarEntry{Size: 42, Unpacked: true})
	}
	insert("dist/symlink.txt", &asarEntry{Link: "other.txt"})

	hdrJSON, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	frame := buildASARHeaderFrame(hdrJSON)
	out := make([]byte, 0, len(frame)+len(data))
	out = append(out, frame...)
	out = append(out, data...)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatalf("write asar: %v", err)
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestConfigSanitizeAndRoundTrip(t *testing.T) {
	paths, err := config.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}

	bad := Config{
		Enabled:     true,
		ForceRTL:    true,
		FaFont:      "Vazirmatn'; } body { display:none }",
		EnFont:      "Inter",
		CodeFont:    "JetBrains Mono",
		LineHeight:  "9.9",
		FontSize:    "4",
		AutoRepatch: true,
	}
	saved, err := SaveConfig(paths, bad)
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if saved.FaFont != "" {
		t.Fatalf("expected unsafe font name to be stripped, got %q", saved.FaFont)
	}
	if saved.EnFont != "Inter" || saved.CodeFont != "JetBrains Mono" {
		t.Fatalf("unexpected valid fonts: en=%q code=%q", saved.EnFont, saved.CodeFont)
	}
	if saved.LineHeight != "2.2" {
		t.Fatalf("expected line-height clamped to 2.2, got %q", saved.LineHeight)
	}
	if saved.FontSize != "11" {
		t.Fatalf("expected font-size clamped to 11, got %q", saved.FontSize)
	}

	loaded := LoadConfig(paths)
	if loaded != saved {
		t.Fatalf("loaded=%+v != saved=%+v", loaded, saved)
	}
}

func TestASARRoundTripPreservesUnpackedAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	origUtils := []byte("function start(win, url) {\n  void loadHubWindowUrl(win, url, { skipBootstrapMint: false });\n}\n")
	origPkg := []byte(`{"name":"antigravity","version":"1.0.0"}`)
	buildSyntheticASAR(t, asarPath, map[string][]byte{
		"dist/utils.js": origUtils,
		"package.json":  origPkg,
	}, []string{"node_modules/native/addon.node"})

	newUtils := []byte("console.log('updated');\n")
	if err := PatchASARFiles(asarPath, map[string][]byte{
		"dist/utils.js": newUtils,
		"dist/new.bin":  {1, 2, 3, 4},
	}, nil); err != nil {
		t.Fatalf("PatchASARFiles: %v", err)
	}

	gotUtils, err := ReadASARFile(asarPath, "dist/utils.js")
	if err != nil || string(gotUtils) != string(newUtils) {
		t.Fatalf("dist/utils.js mismatch: got=%q err=%v", gotUtils, err)
	}
	gotPkg, err := ReadASARFile(asarPath, "package.json")
	if err != nil || string(gotPkg) != string(origPkg) {
		t.Fatalf("package.json mismatch: got=%q err=%v", gotPkg, err)
	}
	gotNew, err := ReadASARFile(asarPath, "dist/new.bin")
	if err != nil || len(gotNew) != 4 || gotNew[3] != 4 {
		t.Fatalf("dist/new.bin mismatch: got=%v err=%v", gotNew, err)
	}

	arch, err := parseASAR(asarPath)
	if err != nil {
		t.Fatalf("parseASAR: %v", err)
	}
	unpackedEntry, err := lookupASAREntry(arch.root, "node_modules/native/addon.node")
	if err != nil || !unpackedEntry.Unpacked {
		t.Fatalf("unpacked entry not preserved: %+v err=%v", unpackedEntry, err)
	}
	linkEntry, err := lookupASAREntry(arch.root, "dist/symlink.txt")
	if err != nil || linkEntry.Link != "other.txt" {
		t.Fatalf("symlink entry not preserved: %+v err=%v", linkEntry, err)
	}
	utilsEntry, err := lookupASAREntry(arch.root, "dist/utils.js")
	if err != nil || utilsEntry.Integrity == nil {
		t.Fatalf("missing integrity for updated utils.js: %v", err)
	}
	sum := sha256.Sum256(newUtils)
	if utilsEntry.Integrity.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("integrity hash mismatch: got %s", utilsEntry.Integrity.Hash)
	}
}

func TestAppEnableUpdateAndRestore(t *testing.T) {
	dir := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(dir, "state"))
	asarPath := filepath.Join(dir, "app.asar")
	origUtils := "function create(win, url) {\n    void loadHubWindowUrl(win, url, { skipBootstrapMint });\n    return win;\n}\n"
	buildSyntheticASAR(t, asarPath, map[string][]byte{
		"dist/utils.js": []byte(origUtils),
		"package.json":  []byte(`{"name":"test"}`),
	}, []string{"node_modules/foo.node"})

	opts := DetectOptions{AppAsarPath: asarPath, DisableAutoDetect: true}
	res, err := Enable(paths, TargetApp, opts)
	if err != nil {
		t.Fatalf("Enable failed: %v (results=%+v)", err, res.Results)
	}
	if !res.Status.App.Patched || res.Status.App.PatchKind != PatchAgyConnect || !res.Status.App.HasBackup {
		t.Fatalf("unexpected status after Enable: %+v", res.Status.App)
	}
	if res.Status.App.PatchRevision != currentPayloadRevision() || res.Status.App.NeedsUpgrade {
		t.Fatalf("expected current revision %q without upgrade needed, got rev=%q needsUpgrade=%v",
			currentPayloadRevision(), res.Status.App.PatchRevision, res.Status.App.NeedsUpgrade)
	}
	patched, err := ReadASARFile(asarPath, "dist/utils.js")
	if err != nil {
		t.Fatalf("read patched utils.js: %v", err)
	}
	if !strings.Contains(string(patched), appPatchStart) || !strings.Contains(string(patched), "agyconnect-vazirmatn.woff2") {
		t.Fatalf("patched utils.js missing marker")
	}
	if strings.Contains(string(patched), "devTools: true") {
		t.Fatalf("patch must not force-enable devTools")
	}
	font, err := ReadASARFile(asarPath, appFontEntry)
	if err != nil || len(font) < 1000 {
		t.Fatalf("embedded font missing or too small: len=%d err=%v", len(font), err)
	}

	// Re-applying (idempotent upgrade) must succeed and preserve the original backup.
	if _, err := Enable(paths, TargetApp, opts); err != nil {
		t.Fatalf("second Enable failed: %v", err)
	}

	// Restore must bring back exact original utils.js and remove backup.
	dis, err := Disable(paths, TargetApp, opts)
	if err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	if dis.Status.App.Patched || dis.Status.App.HasBackup {
		t.Fatalf("unexpected status after Disable: %+v", dis.Status.App)
	}
	restored, err := ReadASARFile(asarPath, "dist/utils.js")
	if err != nil || string(restored) != origUtils {
		t.Fatalf("restored utils.js mismatch: got=%q err=%v", restored, err)
	}
}

func TestAppRefusesLegacyExternalPatch(t *testing.T) {
	dir := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(dir, "state"))
	asarPath := filepath.Join(dir, "app.asar")
	buildSyntheticASAR(t, asarPath, map[string][]byte{
		"dist/utils.js": []byte(legacyAppPatchStart + "\nvoid win.loadURL(url);\n"),
	}, nil)

	opts := DetectOptions{AppAsarPath: asarPath, DisableAutoDetect: true}
	st := Inspect(paths, opts)
	if st.App.PatchKind != PatchLegacyExternal {
		t.Fatalf("expected PatchLegacyExternal, got %q", st.App.PatchKind)
	}
	if _, err := Enable(paths, TargetApp, opts); err == nil {
		t.Fatalf("expected Enable to refuse legacy external patch")
	}
}

func TestIDEEnableRestoreAndReconcile(t *testing.T) {
	dir := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(dir, "state"))
	appDir := filepath.Join(dir, "resources", "app")
	wbDir := filepath.Join(appDir, "out", "vs", "code", "electron-browser", "workbench")
	if err := os.MkdirAll(wbDir, 0o755); err != nil {
		t.Fatalf("mkdir wbDir: %v", err)
	}

	origMain := "import { app } from 'electron';\nconsole.log('main');\n"
	origHTML := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src 'self';" />`
	if err := os.WriteFile(filepath.Join(appDir, "out", "main.js"), []byte(origMain), 0o644); err != nil {
		t.Fatalf("write main.js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wbDir, "workbench.html"), []byte(origHTML), 0o644); err != nil {
		t.Fatalf("write workbench.html: %v", err)
	}

	opts := DetectOptions{IDEAppDir: appDir, DisableAutoDetect: true}

	// Reconcile must be a no-op when opt-in AutoRepatch is false.
	changed, err := ReconcileAutoRepatch(paths, false, opts)
	if err != nil || changed {
		t.Fatalf("expected no-op reconcile when disabled: changed=%v err=%v", changed, err)
	}

	// Opt in, but appRunning=true must skip patching.
	cfg := DefaultConfig()
	cfg.AutoRepatch = true
	if _, err := SaveConfig(paths, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	changed, err = ReconcileAutoRepatch(paths, true, opts)
	if err != nil || changed {
		t.Fatalf("expected no-op reconcile while app is running: changed=%v err=%v", changed, err)
	}

	// With appRunning=false, auto-repatch should patch the IDE.
	changed, err = ReconcileAutoRepatch(paths, false, opts)
	if err != nil || !changed {
		t.Fatalf("expected reconcile to patch IDE: changed=%v err=%v", changed, err)
	}
	mainAfter, _ := os.ReadFile(filepath.Join(appDir, "out", "main.js"))
	if !strings.HasPrefix(string(mainAfter), ideHookImport+"\n") {
		t.Fatalf("main.js missing hook import: %q", mainAfter)
	}
	htmlAfter, _ := os.ReadFile(filepath.Join(wbDir, "workbench.html"))
	if !strings.Contains(string(htmlAfter), "data:") {
		t.Fatalf("workbench.html CSP missing data: in font-src: %q", htmlAfter)
	}

	// Simulate an IDE update replacing main.js and workbench.html with new unpatched versions.
	updatedMain := "import { app } from 'electron';\nconsole.log('main-v2');\n"
	updatedHTML := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src 'self'; /* v2 */" />`
	_ = os.WriteFile(filepath.Join(appDir, "out", "main.js"), []byte(updatedMain), 0o644)
	_ = os.WriteFile(filepath.Join(wbDir, "workbench.html"), []byte(updatedHTML), 0o644)
	if _, err := Enable(paths, TargetIDE, opts); err != nil {
		t.Fatalf("Enable after update failed: %v", err)
	}

	// Simulate an outdated AgyConnect revision already installed and verify Inspect + Reconcile upgrades it.
	oldHook := "/* agy-rtl-rev:000000000000 */\nimport { app } from 'electron';\n"
	_ = os.WriteFile(filepath.Join(appDir, "out", ideMainJS), []byte(oldHook), 0o644)
	_ = os.WriteFile(filepath.Join(appDir, "out", "main.js"), []byte(ideHookImport+"\n"+updatedMain), 0o644)
	stOutdated := Inspect(paths, opts)
	if !stOutdated.IDE.NeedsUpgrade || stOutdated.IDE.PatchRevision != "000000000000" {
		t.Fatalf("expected IDE NeedsUpgrade=true for old revision, got %+v", stOutdated.IDE)
	}
	upgraded, err := ReconcileAutoRepatch(paths, false, opts)
	if err != nil || !upgraded {
		t.Fatalf("expected ReconcileAutoRepatch to upgrade old revision: upgraded=%v err=%v", upgraded, err)
	}
	stFresh := Inspect(paths, opts)
	if stFresh.IDE.NeedsUpgrade || stFresh.IDE.PatchRevision != currentPayloadRevision() {
		t.Fatalf("expected fresh revision after upgrade, got %+v", stFresh.IDE)
	}

	// Disable must restore v2 (not stale v1!).
	if _, err := Disable(paths, TargetIDE, opts); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	mainRestored, _ := os.ReadFile(filepath.Join(appDir, "out", "main.js"))
	if string(mainRestored) != updatedMain {
		t.Fatalf("expected updated main.js restored, got %q", mainRestored)
	}
	htmlRestored, _ := os.ReadFile(filepath.Join(wbDir, "workbench.html"))
	if string(htmlRestored) != updatedHTML {
		t.Fatalf("expected updated workbench.html restored, got %q", htmlRestored)
	}
	for _, f := range []string{ideMainJS, ideClientJS, ideFontFile} {
		if fileExists(filepath.Join(appDir, "out", f)) {
			t.Fatalf("expected %s to be cleaned up on restore", f)
		}
	}
}

func TestASAREmptyDirAndZeroByteFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	root := &asarEntry{Files: map[string]*asarEntry{
		"empty-dir": {Files: map[string]*asarEntry{}},
		"empty.txt": {Size: 0, Offset: "0", Integrity: computeASARIntegrity(nil)},
		"hello.txt": {Size: 5, Offset: "0", Integrity: computeASARIntegrity([]byte("hello"))},
	}}
	hdrJSON, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	frame := buildASARHeaderFrame(hdrJSON)
	payload := append(frame, []byte("hello")...)
	if err := os.WriteFile(asarPath, payload, 0o644); err != nil {
		t.Fatalf("write asar: %v", err)
	}

	if err := PatchASARFiles(asarPath, map[string][]byte{
		"added.txt": []byte("world"),
	}, nil); err != nil {
		t.Fatalf("PatchASARFiles: %v", err)
	}

	arch, err := parseASAR(asarPath)
	if err != nil {
		t.Fatalf("parseASAR: %v", err)
	}
	emptyDir, err := lookupASAREntry(arch.root, "empty-dir")
	if err != nil || emptyDir.Files == nil {
		t.Fatalf("empty directory lost after repack: entry=%+v err=%v", emptyDir, err)
	}
	emptyFile, err := lookupASAREntry(arch.root, "empty.txt")
	if err != nil || emptyFile.Size != 0 || emptyFile.Files != nil {
		t.Fatalf("zero-byte file corrupted: entry=%+v err=%v", emptyFile, err)
	}
	gotEmpty, err := ReadASARFile(asarPath, "empty.txt")
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("ReadASARFile empty.txt: got=%q err=%v", gotEmpty, err)
	}
	gotHello, err := ReadASARFile(asarPath, "hello.txt")
	if err != nil || string(gotHello) != "hello" {
		t.Fatalf("ReadASARFile hello.txt: got=%q err=%v", gotHello, err)
	}

	// Verify marshaled header explicitly contains "files":{} and "size":0.
	reMarshaled, err := json.Marshal(arch.root)
	if err != nil {
		t.Fatalf("remarshal: %v", err)
	}
	hdrStr := string(reMarshaled)
	if !strings.Contains(hdrStr, `"empty-dir":{"files":{}}`) {
		t.Fatalf("expected empty-dir to marshal with files:{}, got %s", hdrStr)
	}
	if !strings.Contains(hdrStr, `"empty.txt":{"size":0`) {
		t.Fatalf("expected empty.txt to marshal with size:0, got %s", hdrStr)
	}
}

func TestASARRejectsMalformedOverflowAndTruncatedEntries(t *testing.T) {
	dir := t.TempDir()

	// 1. Overflowing / inconsistent header dimensions.
	badHdr := filepath.Join(dir, "bad-hdr.asar")
	var prefix [16]byte
	binary.LittleEndian.PutUint32(prefix[0:4], 4)
	binary.LittleEndian.PutUint32(prefix[4:8], 0xfffffffc) // uint32 overflow if added to 8
	binary.LittleEndian.PutUint32(prefix[8:12], 0xfffffff8)
	binary.LittleEndian.PutUint32(prefix[12:16], 16)
	if err := os.WriteFile(badHdr, prefix[:], 0o644); err != nil {
		t.Fatalf("write badHdr: %v", err)
	}
	if _, err := parseASAR(badHdr); err == nil {
		t.Fatalf("expected overflowing ASAR header to be rejected")
	}

	// 2. Truncated header beyond fileSize.
	truncHdr := filepath.Join(dir, "trunc-hdr.asar")
	hdrJSON := []byte(`{"files":{"a.txt":{"size":10,"offset":"0"}}}`)
	frame := buildASARHeaderFrame(hdrJSON)
	if err := os.WriteFile(truncHdr, frame[:len(frame)-2], 0o644); err != nil {
		t.Fatalf("write truncHdr: %v", err)
	}
	if _, err := parseASAR(truncHdr); err == nil {
		t.Fatalf("expected truncated header to be rejected")
	}

	// 3. Entry extending beyond archive file size (rejected before allocation/OOM).
	truncEntry := filepath.Join(dir, "trunc-entry.asar")
	hugeHeader := []byte(`{"files":{"big.bin":{"size":50000000,"offset":"0"}}}`)
	hugeFrame := buildASARHeaderFrame(hugeHeader)
	if err := os.WriteFile(truncEntry, append(hugeFrame, []byte("tiny")...), 0o644); err != nil {
		t.Fatalf("write truncEntry: %v", err)
	}
	if _, err := ReadASARFile(truncEntry, "big.bin"); err == nil {
		t.Fatalf("expected out-of-bounds entry to be rejected")
	}
	if err := PatchASARFiles(truncEntry, map[string][]byte{"ok.txt": []byte("x")}, nil); err == nil {
		t.Fatalf("expected PatchASARFiles to reject truncated original entry")
	}
}

func TestPatchCSPFontDataDoesNotCrossDirectives(t *testing.T) {
	dir := t.TempDir()
	htmlPath := filepath.Join(dir, "workbench.html")
	orig := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src https://cdn.example.com; script-src 'self';" />`
	if err := os.WriteFile(htmlPath, []byte(orig), 0o644); err != nil {
		t.Fatalf("write html: %v", err)
	}
	changed, err := patchCSPFontData(htmlPath)
	if err != nil {
		t.Fatalf("patchCSPFontData error: %v", err)
	}
	if changed {
		t.Fatalf("expected no change when font-src lacks 'self'")
	}
	got, _ := os.ReadFile(htmlPath)
	if string(got) != orig {
		t.Fatalf("CSP must not widen script-src: got %q", got)
	}

	// When font-src does contain 'self', only font-src gets data:.
	htmlPath2 := filepath.Join(dir, "workbench2.html")
	orig2 := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src 'self'; script-src 'self';" />`
	if err := os.WriteFile(htmlPath2, []byte(orig2), 0o644); err != nil {
		t.Fatalf("write html2: %v", err)
	}
	changed2, err := patchCSPFontData(htmlPath2)
	if err != nil || !changed2 {
		t.Fatalf("expected change when font-src contains 'self': changed=%v err=%v", changed2, err)
	}
	got2, _ := os.ReadFile(htmlPath2)
	want2 := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src 'self' data:; script-src 'self';" />`
	if string(got2) != want2 {
		t.Fatalf("got %q, want %q", got2, want2)
	}
}

func TestIDEPreservesShebangAndNoOpWhenCurrent(t *testing.T) {
	dir := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(dir, "state"))
	appDir := filepath.Join(dir, "resources", "app")
	if err := os.MkdirAll(filepath.Join(appDir, "out"), 0o755); err != nil {
		t.Fatalf("mkdir out: %v", err)
	}
	origMain := "#!/usr/bin/env node\nimport { app } from 'electron';\n"
	if err := os.WriteFile(filepath.Join(appDir, "out", "main.js"), []byte(origMain), 0o644); err != nil {
		t.Fatalf("write main.js: %v", err)
	}

	opts := DetectOptions{IDEAppDir: appDir, DisableAutoDetect: true}
	res1, err := Enable(paths, TargetIDE, opts)
	if err != nil {
		t.Fatalf("Enable IDE failed: %v", err)
	}
	if !res1.Results[0].Changed {
		t.Fatalf("expected first Enable to report Changed=true")
	}
	patched, _ := os.ReadFile(filepath.Join(appDir, "out", "main.js"))
	wantPrefix := "#!/usr/bin/env node\n" + ideHookImport + "\n"
	if !strings.HasPrefix(string(patched), wantPrefix) {
		t.Fatalf("expected shebang preserved on line 1, got %q", patched)
	}

	// Second Enable at current revision must be a no-op (Changed=false).
	res2, err := Enable(paths, TargetIDE, opts)
	if err != nil {
		t.Fatalf("second Enable IDE failed: %v", err)
	}
	if res2.Results[0].Changed {
		t.Fatalf("expected second Enable at current revision to report Changed=false")
	}
}

func TestInvalidTargetReturnsErrInvalidTarget(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	opts := DetectOptions{DisableAutoDetect: true}
	if _, err := Enable(paths, TargetKind("bogus"), opts); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("Enable invalid target: got err=%v, want ErrInvalidTarget", err)
	}
	if _, err := Disable(paths, TargetKind("bogus"), opts); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("Disable invalid target: got err=%v, want ErrInvalidTarget", err)
	}
	if got, err := NormalizeTarget(""); err != nil || got != TargetAuto {
		t.Fatalf("NormalizeTarget(\"\"): got=%q err=%v", got, err)
	}
}

func TestAppAlreadyPatchedReturnsChangedFalseAndInspectDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	paths, _ := config.ResolvePaths(filepath.Join(dir, "state"))
	asarPath := filepath.Join(dir, "app.asar")
	origUtils := "function create(win, url) {\n    void loadHubWindowUrl(win, url, { skipBootstrapMint });\n    return win;\n}\n"
	buildSyntheticASAR(t, asarPath, map[string][]byte{
		"dist/utils.js": []byte(origUtils),
	}, nil)

	opts := DetectOptions{AppAsarPath: asarPath, DisableAutoDetect: true}
	beforeEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir before: %v", err)
	}
	_ = Inspect(paths, opts)
	afterEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir after: %v", err)
	}
	if len(beforeEntries) != len(afterEntries) {
		t.Fatalf("Inspect modified bundle dir: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}

	res1, err := Enable(paths, TargetApp, opts)
	if err != nil || !res1.Results[0].Changed {
		t.Fatalf("first Enable failed: res=%+v err=%v", res1.Results, err)
	}
	res2, err := Enable(paths, TargetApp, opts)
	if err != nil {
		t.Fatalf("second Enable failed: %v", err)
	}
	if res2.Results[0].Changed {
		t.Fatalf("expected second Enable at current revision to report Changed=false")
	}
}

func TestInspectSurfacesInvalidEnvPath(t *testing.T) {
	paths, _ := config.ResolvePaths(t.TempDir())
	t.Setenv("AGY_APP_PATH", filepath.Join(t.TempDir(), "does-not-exist.asar"))
	t.Setenv("AGY_IDE_PATH", filepath.Join(t.TempDir(), "no-ide"))

	st := Inspect(paths, DetectOptions{})
	if st.App.Detected || st.App.Error == "" {
		t.Fatalf("expected invalid AGY_APP_PATH error, got %+v", st.App)
	}
	if st.IDE.Detected || st.IDE.Error == "" {
		t.Fatalf("expected invalid AGY_IDE_PATH error, got %+v", st.IDE)
	}
}

func TestUpdatePlistASARHash(t *testing.T) {
	origHash := strings.Repeat("a", 64)
	newHash := strings.Repeat("b", 64)
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Antigravity</string>
  <key>ElectronAsarIntegrity</key>
  <dict>
    <key>Resources/app.asar</key>
    <dict>
      <key>algorithm</key><string>SHA256</string>
      <key>hash</key><string>` + origHash + `</string>
    </dict>
  </dict>
</dict></plist>`)
	updated, changed, err := updatePlistASARHash(plist, newHash)
	if err != nil || !changed {
		t.Fatalf("updatePlistASARHash: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(string(updated), newHash) || strings.Contains(string(updated), origHash) {
		t.Fatalf("plist hash not updated properly: %s", updated)
	}
}

func TestAtomicWriteFileAllowsDoubleDotFilename(t *testing.T) {
	target := filepath.Join(t.TempDir(), "report..v2.txt")
	if err := config.AtomicWriteFile(target, []byte("ok"), 0o600); err != nil {
		t.Fatalf("expected double-dot filename to be allowed, got err=%v", err)
	}
}
