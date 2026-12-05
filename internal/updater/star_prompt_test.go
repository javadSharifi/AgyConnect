package updater

import (
	"testing"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

func TestStarPromptLifecycle(t *testing.T) {
	paths := &config.Paths{BaseDir: t.TempDir()}
	t0 := time.Unix(1700000000, 0)

	// First call initializes first_seen_at and returns false.
	if ShouldShowStarPrompt(paths, t0) {
		t.Fatal("expected false on first run")
	}

	// Just before 2 days: still false.
	if ShouldShowStarPrompt(paths, t0.Add(StarPromptDelay-time.Minute)) {
		t.Fatal("expected false before 2 days")
	}

	// At or after 2 days: returns true.
	if !ShouldShowStarPrompt(paths, t0.Add(StarPromptDelay)) {
		t.Fatal("expected true after 2 days")
	}

	// Once completed, never shows again.
	if err := MarkStarPromptCompleted(paths, "starred", t0.Add(StarPromptDelay)); err != nil {
		t.Fatalf("MarkStarPromptCompleted failed: %v", err)
	}
	if ShouldShowStarPrompt(paths, t0.Add(10*24*time.Hour)) {
		t.Fatal("expected false after completion")
	}
}
