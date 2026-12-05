package sysproxy

import (
	"testing"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestStateRoundTrip(t *testing.T) {
	paths := &config.Paths{BaseDir: t.TempDir()}

	st, err := LoadState(paths)
	if err != nil {
		t.Fatalf("LoadState empty: %v", err)
	}
	if st.Enabled {
		t.Fatalf("expected disabled initial state")
	}

	want := State{
		Enabled:      true,
		Host:         "127.0.0.1",
		Port:         8899,
		PrevEnabled:  true,
		PrevServer:   "127.0.0.1:7890",
		PrevOverride: "localhost",
	}
	if err := SaveState(paths, want); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	got, err := LoadState(paths)
	if err != nil {
		t.Fatalf("LoadState saved: %v", err)
	}
	if got.Enabled != want.Enabled || got.Port != want.Port || got.PrevServer != want.PrevServer {
		t.Fatalf("LoadState mismatch: got %+v, want %+v", got, want)
	}
}
