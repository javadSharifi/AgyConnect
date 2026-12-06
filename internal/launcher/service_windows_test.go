//go:build windows

package launcher

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func decodeUTF16LEWithBOM(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u16))
}

func TestWindowsServiceLifecycle(t *testing.T) {
	dir := t.TempDir()
	paths, err := config.ResolvePaths(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	vbsPath := filepath.Join(dir, "Startup", "AgyConnect Auto-Attach.vbs")
	legacyPath := filepath.Join(dir, "Startup", "AgyConnect Auto-Attach.cmd")

	if st := serviceStatusWindows(vbsPath, legacyPath); st.Kind != "windows-startup" || st.Installed || st.Enabled {
		t.Fatalf("initial status = %+v", st)
	}

	if err := enableServiceWindows(vbsPath, legacyPath, paths, `C:\Program Files\AgyConnect\agyconnect.exe`); err != nil {
		t.Fatalf("enableServiceWindows: %v", err)
	}
	if st := serviceStatusWindows(vbsPath, legacyPath); !st.Installed || !st.Enabled {
		t.Fatalf("after enable status = %+v", st)
	}
	raw, err := os.ReadFile(vbsPath)
	if err != nil {
		t.Fatalf("read vbs: %v", err)
	}
	if len(raw) < 2 || raw[0] != 0xFF || raw[1] != 0xFE {
		t.Fatalf("expected UTF-16 LE BOM in vbs file")
	}
	decoded := decodeUTF16LEWithBOM(raw)
	if !strings.Contains(decoded, "watch --dir") {
		t.Fatalf("unexpected vbs:\n%s", decoded)
	}

	// Verify non-ASCII (Persian) user directory path is preserved cleanly.
	unicodePaths, _ := config.ResolvePaths(`C:\Users\جواد\AppData\Roaming\AgyConnect`)
	if err := enableServiceWindows(vbsPath, legacyPath, unicodePaths, `C:\Users\جواد\agyconnect.exe`); err != nil {
		t.Fatalf("enableServiceWindows unicode: %v", err)
	}
	rawUni, err := os.ReadFile(vbsPath)
	if err != nil {
		t.Fatal(err)
	}
	decodedUni := decodeUTF16LEWithBOM(rawUni)
	if !strings.Contains(decodedUni, `جواد`) {
		t.Fatalf("expected unicode path preserved, got:\n%s", decodedUni)
	}

	if err := disableServiceWindows(vbsPath, legacyPath); err != nil {
		t.Fatalf("disableServiceWindows: %v", err)
	}
	if st := serviceStatusWindows(vbsPath, legacyPath); !st.Installed || st.Enabled {
		t.Fatalf("after disable status = %+v", st)
	}
}
