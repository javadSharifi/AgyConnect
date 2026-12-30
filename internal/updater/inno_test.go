package updater

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFormatInnoSetupError(t *testing.T) {
	holders := FormatInnoSetupError(5, "", []int{4242, 7373})
	if !strings.Contains(holders, "4242, 7373") || !strings.Contains(strings.ToLower(holders), "close") {
		t.Fatalf("unexpected holder PID message: %q", holders)
	}

	code5Access := FormatInnoSetupError(5, "2026-12-17 11:00:00   Dest filename: C:\\AgyConnect\\agyconnect.exe\n2026-12-17 11:00:00   DeleteFile failed; code 5.\n", nil)
	if !strings.Contains(strings.ToLower(code5Access), "antivirus") || !strings.Contains(code5Access, "DeleteFile failed; code 5.") {
		t.Fatalf("unexpected code 5 access message: %q", code5Access)
	}

	code5Locked := FormatInnoSetupError(5, "2026-12-17 11:00:00   DeleteFile failed; code 32.\n", nil)
	if !strings.Contains(strings.ToLower(code5Locked), "in use") || !strings.Contains(code5Locked, "DeleteFile failed; code 32.") {
		t.Fatalf("unexpected code 5 locked message: %q", code5Locked)
	}

	code75 := FormatInnoSetupError(75, "", nil)
	if !strings.Contains(strings.ToLower(code75), "restart") {
		t.Fatalf("unexpected code 75 message: %q", code75)
	}

	code6 := FormatInnoSetupError(6, "", nil)
	if !strings.Contains(strings.ToLower(code6), "antivirus") {
		t.Fatalf("unexpected code 6 message: %q", code6)
	}

	unknown := FormatInnoSetupError(99, "", nil)
	if !strings.Contains(unknown, "99") {
		t.Fatalf("unexpected unknown code message: %q", unknown)
	}

	longLine := "Error: " + strings.Repeat("a", 300)
	detail := ExtractInnoSetupLogDetail(longLine)
	if len(detail) > 240 || !strings.HasSuffix(detail, "...") {
		t.Fatalf("expected truncated detail <=240 chars ending with '...', got len=%d %q", len(detail), detail)
	}

	// Multi-byte UTF-8 lines must truncate cleanly on rune boundaries.
	utf8Line := "Error: " + strings.Repeat("خطا", 100)
	utf8Detail := ExtractInnoSetupLogDetail(utf8Line)
	if !utf8.ValidString(utf8Detail) || utf8.RuneCountInString(utf8Detail) > 240 || !strings.HasSuffix(utf8Detail, "...") {
		t.Fatalf("expected valid UTF-8 truncated detail <=240 runes, valid=%v runes=%d", utf8.ValidString(utf8Detail), utf8.RuneCountInString(utf8Detail))
	}

	// "code 50" must not be misclassified as Win32 error 5 (Access denied).
	code50 := FormatInnoSetupError(5, "2026-12-17 11:00:00   Failed; code 50.\n", nil)
	if strings.Contains(strings.ToLower(code50), "win32: 5") {
		t.Fatalf("expected code 50 not to match Win32 error 5, got %q", code50)
	}
}
