package updater

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	innoLogDetailRE   = regexp.MustCompile(`(?i)(DeleteFile failed|MoveFile failed|CreateFile failed|\bcode 5\b|\bcode 32\b|Setup aborted|Exception|Error:|Failed)`)
	innoWin32Code32RE = regexp.MustCompile(`(?i)\bcode 32\b`)
	innoWin32Code5RE  = regexp.MustCompile(`(?i)\bcode 5\b`)
)

// ExtractInnoSetupLogDetail returns the last actionable error line from an Inno Setup log,
// truncated to 240 runes.
func ExtractInnoSetupLogDetail(logContent string) string {
	detail := ""
	for _, rawLine := range strings.Split(logContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line != "" && innoLogDetailRE.MatchString(line) {
			detail = line
		}
	}
	runes := []rune(detail)
	if len(runes) > 240 {
		return string(runes[:237]) + "..."
	}
	return detail
}

// FormatInnoSetupError translates an Inno Setup exit code, optional log content, and any
// holder PIDs into an actionable user-facing error message.
func FormatInnoSetupError(exitCode int, logContent string, holderPIDs []int) string {
	detail := ExtractInnoSetupLogDetail(logContent)
	var msg string
	switch exitCode {
	case 1:
		msg = "Installer failed to initialize (exit code 1). Restart Windows and retry the update."
	case 2:
		msg = "Update was canceled before installation started (exit code 2)."
	case 3:
		msg = "Installer failed to prepare temporary files (exit code 3). Try downloading and running the setup installer manually."
	case 4:
		msg = "A fatal error occurred during installation (exit code 4). Check free disk space and antivirus logs."
	case 5:
		switch {
		case len(holderPIDs) > 0:
			pidStrs := make([]string, len(holderPIDs))
			for i, pid := range holderPIDs {
				pidStrs[i] = strconv.Itoa(pid)
			}
			msg = fmt.Sprintf("Failed to overwrite agyconnect.exe because it is in use by running processes (PID: %s). Close AgyConnect and retry.", strings.Join(pidStrs, ", "))
		case innoWin32Code32RE.MatchString(detail):
			msg = "Failed to overwrite agyconnect.exe because the file is in use by another process (exit code 5 / Win32: 32). Close AgyConnect and retry."
		case innoWin32Code5RE.MatchString(detail):
			msg = "Access denied while replacing files (exit code 5 / Win32: 5). Check antivirus / Windows Defender and folder permissions."
		default:
			msg = "Installation was aborted while writing files (exit code 5). The executable may be locked by a running instance or blocked by antivirus."
		}
	case 6:
		msg = "Installer process was terminated externally (exit code 6). Check antivirus or Windows Defender quarantine."
	case 7:
		msg = "Installer could not prepare to replace files (exit code 7). Close AgyConnect and retry."
	case 8:
		msg = "A Windows restart is required to finish the update (exit code 8)."
	case 75:
		msg = "Some files remained in use during update (exit code 75). Restart Windows or close AgyConnect and retry."
	default:
		msg = fmt.Sprintf("Installer exited with error code %d. Close running AgyConnect instances, check antivirus, or run the installer manually.", exitCode)
	}
	if detail != "" {
		return msg + "\n\nSetup log detail: " + detail
	}
	return msg
}
