package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	txStateApplying      = "applying"
	txStatePendingCommit = "pending_commit"
	txStateCommitted     = "committed"
	txStateRolledBack    = "rolled_back"
)

var ErrHealthCheckFailed = errors.New("updated binary failed health verification")

// UpdateTransaction persists the in-flight update state to disk so interrupted updates
// or boot crashes can be recovered or rolled back on the next startup.
type UpdateTransaction struct {
	State           string `json:"state"`
	PreviousVersion string `json:"previous_version"`
	TargetVersion   string `json:"target_version"`
	TargetExe       string `json:"target_exe"`
	BackupPath      string `json:"backup_path"`
	StartedAt       string `json:"started_at"`
	Error           string `json:"error,omitempty"`
}

func txFilePath(paths *config.Paths) string {
	if paths == nil || paths.BaseDir == "" {
		return ""
	}
	return filepath.Join(paths.BaseDir, "update_tx.json")
}

func writeTx(paths *config.Paths, tx UpdateTransaction) error {
	p := txFilePath(paths)
	if p == "" {
		return nil
	}
	b, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(p, b, 0o600)
}

func readTxStrict(paths *config.Paths) (UpdateTransaction, bool, error) {
	p := txFilePath(paths)
	if p == "" {
		return UpdateTransaction{}, false, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateTransaction{}, false, nil
		}
		return UpdateTransaction{}, false, fmt.Errorf("read update transaction %q: %w", p, err)
	}
	var tx UpdateTransaction
	if err := json.Unmarshal(raw, &tx); err != nil || tx.State == "" {
		if err == nil {
			err = errors.New("missing state field")
		}
		return UpdateTransaction{}, false, fmt.Errorf("corrupted update transaction %q: %w", p, err)
	}
	return tx, true, nil
}

// RunPreSwapSelfTest executes the staged binary with `--self-test` and verifies exit 0
// and `{"ok":true,...}` JSON output within 5 seconds.
func RunPreSwapSelfTest(ctx context.Context, binaryPath, expectedVersion string) error {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, binaryPath, "--self-test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %v (%s)", ErrHealthCheckFailed, err, strings.TrimSpace(string(out)))
	}
	var res struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &res); err != nil || !res.OK {
		return fmt.Errorf("%w: invalid self-test output %q", ErrHealthCheckFailed, strings.TrimSpace(string(out)))
	}
	if expectedVersion != "" && res.Version != expectedVersion {
		return fmt.Errorf("%w: self-test version %q != expected %q", ErrHealthCheckFailed, res.Version, expectedVersion)
	}
	return nil
}

// RollbackBinary restores backupPath over targetExe, moving any broken target to targetExe.failed.
func RollbackBinary(targetExe, backupPath string) error {
	if targetExe == "" || backupPath == "" {
		return errors.New("rollback requires targetExe and backupPath")
	}
	if _, err := os.Stat(backupPath); err != nil {
		return fmt.Errorf("backup binary missing at %q: %w", backupPath, err)
	}
	failedPath := targetExe + ".failed"
	_ = os.RemoveAll(failedPath)
	if _, err := os.Stat(targetExe); err == nil {
		if err := os.Rename(targetExe, failedPath); err != nil {
			return fmt.Errorf("move failed binary aside: %w", err)
		}
	}
	if err := os.Rename(backupPath, targetExe); err != nil {
		_ = os.Rename(failedPath, targetExe)
		return fmt.Errorf("restore backup binary: %w", err)
	}
	_ = os.RemoveAll(failedPath)
	return nil
}

// HasPendingUpdateTx reports whether an update transaction is currently applying or pending commit,
// or if the transaction file is unreadable/corrupted (fail-safe: never delete backups in unknown state).
func HasPendingUpdateTx(paths *config.Paths) bool {
	tx, ok, err := readTxStrict(paths)
	if err != nil {
		return true
	}
	if !ok {
		return false
	}
	return tx.State == txStateApplying || tx.State == txStatePendingCommit
}

// RecoverInterruptedUpdate runs at early startup (e.g. PersistentPreRun) to recover any
// interrupted `applying` transaction by restoring its `.old` backup. It never commits or deletes
// `.old` for `pending_commit` transactions, so post-init startup failures can still roll back.
func RecoverInterruptedUpdate(paths *config.Paths, currentExe string) (string, error) {
	if paths == nil || paths.BaseDir == "" {
		return "", nil
	}
	unlock, err := AcquireUpdateLock(context.Background(), paths.BaseDir, false)
	if err != nil {
		return "", err
	}
	defer unlock()

	tx, ok, err := readTxStrict(paths)
	if err != nil {
		return "", err
	}
	if !ok || tx.State != txStateApplying {
		return "", nil
	}
	if tx.BackupPath == "" || tx.TargetExe == "" {
		return "", errors.New("interrupted update transaction missing backup or target path")
	}
	if _, err := os.Stat(tx.BackupPath); err != nil {
		return "", fmt.Errorf("interrupted update backup missing at %q: %w", tx.BackupPath, err)
	}
	if rbErr := RollbackBinary(tx.TargetExe, tx.BackupPath); rbErr != nil {
		return "", rbErr
	}
	tx.State = txStateRolledBack
	tx.Error = "interrupted during swap; restored previous binary"
	_ = writeTx(paths, tx)
	return txStateRolledBack, nil
}

// CommitUpdate commits a `pending_commit` transaction only after the new version has completed
// startup validation and matches tx.TargetVersion exactly. Only on commit is the `.old` backup removed.
func CommitUpdate(paths *config.Paths, currentExe, currentVersion string) (bool, error) {
	if paths == nil || paths.BaseDir == "" {
		return false, nil
	}
	unlock, err := AcquireUpdateLock(context.Background(), paths.BaseDir, false)
	if err != nil {
		return false, err
	}
	defer unlock()

	tx, ok, err := readTxStrict(paths)
	if err != nil {
		return false, err
	}
	if !ok || tx.State != txStatePendingCommit {
		return false, nil
	}
	if tx.TargetVersion == "" || currentVersion != tx.TargetVersion {
		return false, fmt.Errorf("update commit refused: running version %q != target %q", currentVersion, tx.TargetVersion)
	}
	tx.State = txStateCommitted
	if err := writeTx(paths, tx); err != nil {
		return false, err
	}
	if tx.BackupPath != "" {
		if err := os.RemoveAll(tx.BackupPath); err != nil {
			return false, fmt.Errorf("remove update backup %q: %w", tx.BackupPath, err)
		}
	}
	_ = os.Remove(txFilePath(paths))
	CleanupOldBinary(currentExe)
	return true, nil
}

// readVerifiedStagedBinary opens and reads the staged binary while preventing TOCTOU symlink swaps
// by comparing Lstat and opened-file Stat (os.SameFile), then verifying SHA-256 and OS magic header.
// Caller must hold AcquireUpdateLock.
func readVerifiedStagedBinary(paths *config.Paths, version, expectedAssetURL string, pubKeys []ed25519.PublicKey) ([]byte, StageManifest, error) {
	dir := stageDir(paths)
	if dir == "" {
		return nil, StageManifest{}, errors.New("paths not configured")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "staged_update.json"))
	if err != nil {
		return nil, StageManifest{}, err
	}
	var m StageManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.StagedPath == "" {
		return nil, StageManifest{}, errors.New("invalid staged_update.json")
	}
	if version != "" && m.Version != version {
		return nil, StageManifest{}, fmt.Errorf("staged version %q != %q", m.Version, version)
	}
	if expectedAssetURL != "" && m.AssetURL != expectedAssetURL {
		return nil, StageManifest{}, errors.New("staged asset_url mismatch")
	}
	if len(m.ManifestRaw) == 0 || m.ManifestSig == "" {
		return nil, StageManifest{}, ErrInvalidSignature
	}
	if _, err := VerifyManifest(m.ManifestRaw, m.ManifestSig, pubKeys...); err != nil {
		return nil, StageManifest{}, err
	}
	safePath, err := SafeStagedPath(paths, m.StagedPath)
	if err != nil {
		return nil, StageManifest{}, err
	}
	linfo, err := os.Lstat(safePath)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || linfo.Size() == 0 {
		return nil, StageManifest{}, ErrUnsafeStagedPath
	}
	f, err := os.Open(safePath)
	if err != nil {
		return nil, StageManifest{}, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return nil, StageManifest{}, fmt.Errorf("%w: file changed between stat and open", ErrUnsafeStagedPath)
	}
	data, err := readAllLimit(io.LimitReader(f, MaxArtifactBytes+1), MaxArtifactBytes)
	if err != nil {
		return nil, StageManifest{}, err
	}
	if err := VerifyBytesSHA256(data, m.BinarySHA256); err != nil {
		return nil, StageManifest{}, err
	}
	if err := VerifyMagicHeader(data, runtime.GOOS); err != nil {
		return nil, StageManifest{}, err
	}
	m.StagedPath = safePath
	return data, m, nil
}
