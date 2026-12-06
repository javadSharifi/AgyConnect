package accounts

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// BeginAddAccount snapshots the current session to a saved profile + .pending_add_rollback.json and clears stores.
func (m *Manager) BeginAddAccount(ctx context.Context, attachProxy bool) error {
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return err
	}
	defer unlock()

	if access := m.CheckStoreAccess(); !access.Accessible {
		first := access.Issues[0]
		return fmt.Errorf("cannot access Antigravity profile files (%s): %s", first.Path, first.Error)
	}

	prev := m.CaptureLiveState()
	if _, email, fp, _ := inspectLiveState(prev); fp != "" || email != "" {
		if _, err := m.saveStateAsProfileLocked(prev, "", true); err != nil {
			return fmt.Errorf("auto-save current account before add: %w", err)
		}
	}

	rbPath := filepath.Join(m.Paths.AccountsDir(), pendingAddRollbackFileName)
	if err := m.writeEncryptedState(rbPath, prev); err != nil {
		return fmt.Errorf("save pending-add rollback: %w", err)
	}
	if err := m.ClearActiveSession(); err != nil {
		_ = m.ApplyLiveState(prev, true)
		_ = os.Remove(rbPath)
		return fmt.Errorf("clear session for add account: %w", err)
	}
	if m.App != nil {
		if m.App.IsRunning() {
			_ = m.App.Quit(10 * time.Second)
		}
		_ = m.App.Relaunch(attachProxy)
	}
	return nil
}

// FinishAddAccount saves the newly signed-in session and removes .pending_add_rollback.json.
func (m *Manager) FinishAddAccount(ctx context.Context, name string) (*Profile, error) {
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return nil, err
	}
	defer unlock()

	prof, err := m.saveCurrentLocked(name)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(m.Paths.AccountsDir(), pendingAddRollbackFileName))
	return prof, nil
}

// CancelAddAccount restores the session saved by BeginAddAccount and cleans up the rollback file.
func (m *Manager) CancelAddAccount(ctx context.Context, attachProxy bool, restart bool) error {
	unlock, err := AcquireSwitchLock(ctx, m.Paths.AccountsDir())
	if err != nil {
		return err
	}
	defer unlock()

	rbPath := filepath.Join(m.Paths.AccountsDir(), pendingAddRollbackFileName)
	prev, err := m.readEncryptedState(rbPath)
	if err != nil {
		return fmt.Errorf("read pending-add rollback: %w", err)
	}
	if restart && m.App != nil && m.App.IsRunning() {
		_ = m.App.Quit(10 * time.Second)
	}
	if err := m.ApplyLiveState(prev, true); err != nil {
		return fmt.Errorf("restore pending-add rollback: %w", err)
	}
	_ = os.Remove(rbPath)
	if restart && m.App != nil {
		return m.App.Relaunch(attachProxy)
	}
	return nil
}

func (m *Manager) writeEncryptedState(path string, st LiveState) error {
	if err := config.EnsureDir(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	protected, err := ProtectState(st)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(protected, "", "  ")
	if err != nil {
		return err
	}
	return config.AtomicWriteFile(path, data, 0o600)
}

func (m *Manager) readEncryptedState(path string) (LiveState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LiveState{}, err
	}
	var st LiveState
	if err := json.Unmarshal(raw, &st); err != nil {
		return LiveState{}, err
	}
	return UnprotectState(st)
}
