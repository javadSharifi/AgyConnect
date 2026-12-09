package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// DetectMacAppBundle checks whether exePath resides inside `<Name>.app/Contents/MacOS/<bin>`
// and returns the `.app` bundle directory path if so.
func DetectMacAppBundle(exePath string) (string, bool) {
	if exePath == "" {
		return "", false
	}
	clean := filepath.Clean(exePath)
	macosDir := filepath.Dir(clean)
	if filepath.Base(macosDir) != "MacOS" {
		return "", false
	}
	contentsDir := filepath.Dir(macosDir)
	if filepath.Base(contentsDir) != "Contents" {
		return "", false
	}
	bundleDir := filepath.Dir(contentsDir)
	if !strings.HasSuffix(strings.ToLower(bundleDir), ".app") {
		return "", false
	}
	return bundleDir, true
}

// replaceMacAppBundle atomically swaps an existing `.app` bundle with a newly extracted `.app` bundle
// while preserving the `.old` backup until post-restart commit.
func replaceMacAppBundle(existingBundle, extractedBundle string) error {
	return replaceMacAppBundleWithHooks(existingBundle, extractedBundle, defaultMacXattrRemove, defaultMacCodesign)
}

func defaultMacXattrRemove(target string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	// Only remove com.apple.quarantine if present; ignore missing-attribute exit codes.
	if err := exec.Command("xattr", "-p", "com.apple.quarantine", target).Run(); err != nil {
		return nil
	}
	out, err := exec.Command("xattr", "-dr", "com.apple.quarantine", target).CombinedOutput()
	if err != nil {
		return fmt.Errorf("xattr remove quarantine: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultMacCodesign(target string, deep bool) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	args := []string{"--force"}
	if deep {
		args = append(args, "--deep")
	}
	args = append(args, "--sign", "-", target)
	out, err := exec.Command("codesign", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("codesign %s: %w (%s)", target, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func replaceMacAppBundleWithHooks(
	existingBundle, extractedBundle string,
	xattrFn func(string) error,
	codesignFn func(string, bool) error,
) error {
	binPath := filepath.Join(extractedBundle, "Contents", "MacOS", "agyconnect")
	infoPlist := filepath.Join(extractedBundle, "Contents", "Info.plist")

	linfo, err := os.Lstat(binPath)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() {
		return fmt.Errorf("invalid macOS bundle binary %q", binPath)
	}
	if _, err := os.Stat(infoPlist); err != nil {
		return fmt.Errorf("missing Info.plist in macOS bundle: %w", err)
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	if err := VerifyMagicHeader(binBytes, "darwin"); err != nil {
		return fmt.Errorf("macOS bundle binary invalid: %w", err)
	}

	parent := filepath.Dir(existingBundle)
	base := filepath.Base(existingBundle)
	stagedBundle := filepath.Join(parent, "."+base+".new")
	backupBundle := existingBundle + ".old"

	_ = os.RemoveAll(stagedBundle)
	_ = os.RemoveAll(backupBundle)

	if err := copyDirPreserve(extractedBundle, stagedBundle); err != nil {
		_ = os.RemoveAll(stagedBundle)
		return fmt.Errorf("stage macOS bundle: %w", err)
	}
	if xattrFn != nil {
		if err := xattrFn(stagedBundle); err != nil {
			_ = os.RemoveAll(stagedBundle)
			return err
		}
	}
	if codesignFn != nil {
		if err := codesignFn(stagedBundle, true); err != nil {
			_ = os.RemoveAll(stagedBundle)
			return err
		}
	}

	if err := os.Rename(existingBundle, backupBundle); err != nil {
		_ = os.RemoveAll(stagedBundle)
		return fmt.Errorf("backup existing macOS bundle: %w", err)
	}
	if err := os.Rename(stagedBundle, existingBundle); err != nil {
		_ = os.Rename(backupBundle, existingBundle)
		_ = os.RemoveAll(stagedBundle)
		return fmt.Errorf("swap macOS bundle: %w", err)
	}
	return nil
}

func copyDirPreserve(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink not allowed in app bundle: %q", path)
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm()|0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		return os.WriteFile(target, data, perm)
	})
}

var errNoAppBundleInArchive = errors.New("no .app bundle found in archive")

func findExtractedAppBundle(dir string) (string, error) {
	var found string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".app") {
			if _, statErr := os.Stat(filepath.Join(path, "Contents", "MacOS", "agyconnect")); statErr == nil {
				found = path
				return filepath.SkipAll
			}
		}
		return nil
	})
	if found == "" {
		return "", errNoAppBundleInArchive
	}
	return found, nil
}
