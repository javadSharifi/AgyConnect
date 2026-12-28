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

func TestIsOwnProxyAddr(t *testing.T) {
	if !isOwnProxyAddr("127.0.0.1:8899", "127.0.0.1", 8899) {
		t.Fatal("expected default port to match own proxy")
	}
	if !isOwnProxyAddr("127.0.0.1:8905", "127.0.0.1", 8899) {
		t.Fatal("expected fallback port to match own proxy")
	}
	if !isOwnProxyAddr("127.0.0.1:19000", "127.0.0.1", 19000) {
		t.Fatal("expected explicit host:port to match own proxy")
	}
	if isOwnProxyAddr("127.0.0.1:7890", "127.0.0.1", 8899) {
		t.Fatal("did not expect unrelated proxy port 7890 to match own proxy")
	}
	if isOwnProxyAddr("", "127.0.0.1", 8899) {
		t.Fatal("did not expect empty address to match own proxy")
	}
}

func TestCancelPendingRestoreAndCorruptState(t *testing.T) {
	paths := &config.Paths{BaseDir: t.TempDir()}
	if err := SaveState(paths, State{Enabled: false, RestorePending: true, Port: 8899}); err != nil {
		t.Fatal(err)
	}
	if err := CancelPendingRestore(paths); err != nil {
		t.Fatalf("CancelPendingRestore: %v", err)
	}
	got, err := LoadState(paths)
	if err != nil {
		t.Fatal(err)
	}
	if got.RestorePending || got.Port != 0 {
		t.Fatalf("expected cleared state after cancel, got %+v", got)
	}
	if err := SaveState(paths, State{Enabled: true, RestorePending: true, Port: 8899}); err != nil {
		t.Fatal(err)
	}
	if err := CancelPendingRestore(paths); err != nil {
		t.Fatal(err)
	}
	got, err = LoadState(paths)
	if err != nil || got.RestorePending || !got.Enabled || got.Port != 8899 {
		t.Fatalf("expected Enabled=true preserved when canceling pending restore, got %+v (err=%v)", got, err)
	}
}
