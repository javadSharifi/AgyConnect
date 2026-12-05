package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	// StarPromptDelay is the 2-day usage threshold before showing the one-time star prompt.
	StarPromptDelay = 2 * 24 * time.Hour

	// TelegramGroupURL is the official AgyConnect Telegram community link.
	TelegramGroupURL = "https://t.me/+oaiLS5lL1bk3OTk0"
)

// GitHubRepoURL returns the full GitHub repository URL for the configured repo.
func GitHubRepoURL() string {
	return "https://github.com/" + config.DefaultRepo
}

// StarPromptState persists the first-seen timestamp and completion state in star_prompt.json.
type StarPromptState struct {
	FirstSeenAt float64 `json:"first_seen_at"`
	Completed   bool    `json:"completed"`
	Action      string  `json:"action,omitempty"`
	CompletedAt float64 `json:"completed_at,omitempty"`
}

func starPromptPath(paths *config.Paths) string {
	if paths == nil || paths.BaseDir == "" {
		return ""
	}
	return filepath.Join(paths.BaseDir, "star_prompt.json")
}

func loadStarPromptState(path string) StarPromptState {
	if path == "" {
		return StarPromptState{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return StarPromptState{}
	}
	var state StarPromptState
	if err := json.Unmarshal(data, &state); err != nil {
		return StarPromptState{}
	}
	return state
}

func saveStarPromptState(path string, state StarPromptState) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ShouldShowStarPrompt reports whether the one-time star prompt should be shown
// (true once 2 days have elapsed since first_seen_at, until completed).
func ShouldShowStarPrompt(paths *config.Paths, now time.Time) bool {
	path := starPromptPath(paths)
	if path == "" {
		return false
	}
	nowSec := float64(now.Unix())
	state := loadStarPromptState(path)
	if state.Completed {
		return false
	}
	if state.FirstSeenAt <= 0 {
		state.FirstSeenAt = nowSec
		state.Completed = false
		_ = saveStarPromptState(path, state)
		return false
	}
	return (nowSec - state.FirstSeenAt) >= StarPromptDelay.Seconds()
}

// MarkStarPromptCompleted records that the user acted on or dismissed the star prompt.
func MarkStarPromptCompleted(paths *config.Paths, action string, now time.Time) error {
	path := starPromptPath(paths)
	if path == "" {
		return nil
	}
	nowSec := float64(now.Unix())
	state := loadStarPromptState(path)
	if state.FirstSeenAt <= 0 {
		state.FirstSeenAt = nowSec
	}
	if action == "" {
		action = "dismissed"
	}
	state.Completed = true
	state.Action = action
	state.CompletedAt = nowSec
	return saveStarPromptState(path, state)
}
