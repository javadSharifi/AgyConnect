package rtl

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// Config controls AgyConnect's Smart RTL direction, typography, and optional auto re-patch.
type Config struct {
	Enabled     bool   `json:"isRTL"`
	ForceRTL    bool   `json:"forceRTL"`
	FaFont      string `json:"faFont"`
	EnFont      string `json:"enFont"`
	CodeFont    string `json:"codeFont"`
	LineHeight  string `json:"lh"`
	FontSize    string `json:"fs"`
	AutoRepatch bool   `json:"autoRepatch"`
}

var safeFontNameRe = regexp.MustCompile(`^[\p{L}\p{N} ._-]{0,64}$`)

// DefaultConfig returns the default Smart RTL settings.
func DefaultConfig() Config {
	return Config{
		Enabled:     true,
		ForceRTL:    false,
		LineHeight:  "1.6",
		FontSize:    "16",
		AutoRepatch: false,
	}
}

// Sanitize clamps numeric values and rejects unsafe font names so values can safely reach CSS.
func Sanitize(in Config) Config {
	out := DefaultConfig()
	out.Enabled = in.Enabled
	out.ForceRTL = in.ForceRTL
	out.AutoRepatch = in.AutoRepatch

	out.FaFont = sanitizeFont(in.FaFont)
	out.EnFont = sanitizeFont(in.EnFont)
	out.CodeFont = sanitizeFont(in.CodeFont)

	if lh, err := strconv.ParseFloat(strings.TrimSpace(in.LineHeight), 64); err == nil && !math.IsNaN(lh) && !math.IsInf(lh, 0) {
		if lh < 1.2 {
			lh = 1.2
		} else if lh > 2.2 {
			lh = 2.2
		}
		out.LineHeight = strconv.FormatFloat(lh, 'f', -1, 64)
	}

	if fs, err := strconv.ParseFloat(strings.TrimSpace(in.FontSize), 64); err == nil && !math.IsNaN(fs) && !math.IsInf(fs, 0) {
		rounded := int(math.Round(fs))
		if rounded < 11 {
			rounded = 11
		} else if rounded > 24 {
			rounded = 24
		}
		out.FontSize = strconv.Itoa(rounded)
	}
	return out
}

func sanitizeFont(raw string) string {
	s := strings.TrimSpace(raw)
	if !safeFontNameRe.MatchString(s) {
		return ""
	}
	return s
}

// LoadConfig reads paths.RTLConfigFile(), returning defaults if missing or unreadable.
func LoadConfig(paths *config.Paths) Config {
	cfg := DefaultConfig()
	if paths == nil {
		return cfg
	}
	raw, err := os.ReadFile(paths.RTLConfigFile())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			config.LogError("rtl", "read config: %v", err)
		}
		return cfg
	}
	var parsed Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		config.LogError("rtl", "parse config: %v", err)
		return cfg
	}
	return Sanitize(parsed)
}

// SaveConfig validates and atomically writes cfg to paths.RTLConfigFile().
func SaveConfig(paths *config.Paths, cfg Config) (Config, error) {
	if paths == nil {
		return Config{}, fmt.Errorf("paths is required")
	}
	clean := Sanitize(cfg)
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return Config{}, fmt.Errorf("marshal rtl config: %w", err)
	}
	data = append(data, '\n')
	if err := config.AtomicWriteFile(paths.RTLConfigFile(), data, 0o600); err != nil {
		return Config{}, fmt.Errorf("save rtl config: %w", err)
	}
	return clean, nil
}
