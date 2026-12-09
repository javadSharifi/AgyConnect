package updater

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

var (
	ErrNoUpdate           = errors.New("already on latest version")
	ErrDowngradeBlocked   = errors.New("downgrade blocked")
	ErrInvalidVersion     = errors.New("invalid semantic version")
	ErrUnsupportedVersion = errors.New("current version is below minimum supported version")
)

// SemVer represents a parsed Semantic Version (MAJOR.MINOR.PATCH[-PRERELEASE]).
type SemVer struct {
	Major int
	Minor int
	Patch int
	Pre   string
}

// ParseSemVer strictly parses a SemVer 2.0.0 string (with optional leading 'v' and '+build' metadata).
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if s == "" {
		return SemVer{}, fmt.Errorf("%w: empty", ErrInvalidVersion)
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build := s[idx+1:]
		if build == "" {
			return SemVer{}, fmt.Errorf("%w: empty build metadata in %q", ErrInvalidVersion, raw)
		}
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if pre == "" {
			return SemVer{}, fmt.Errorf("%w: empty prerelease in %q", ErrInvalidVersion, raw)
		}
		for _, id := range strings.Split(pre, ".") {
			if id == "" {
				return SemVer{}, fmt.Errorf("%w: empty prerelease identifier in %q", ErrInvalidVersion, raw)
			}
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("%w: %q", ErrInvalidVersion, raw)
	}
	maj, err1 := parseStrictNonNegInt(parts[0])
	min, err2 := parseStrictNonNegInt(parts[1])
	pat, err3 := parseStrictNonNegInt(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return SemVer{}, fmt.Errorf("%w: %q", ErrInvalidVersion, raw)
	}
	return SemVer{Major: maj, Minor: min, Patch: pat, Pre: pre}, nil
}

func parseStrictNonNegInt(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit")
		}
	}
	return strconv.Atoi(s)
}

// CompareSemVer returns -1 if a < b, 0 if a == b, +1 if a > b per SemVer 2.0.0 precedence.
func CompareSemVer(a, b SemVer) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.Pre == "" && b.Pre == "" {
		return 0
	}
	if a.Pre == "" {
		return 1
	}
	if b.Pre == "" {
		return -1
	}
	return comparePrerelease(a.Pre, b.Pre)
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, erra := parseStrictNonNegInt(pa[i])
		nb, errb := parseStrictNonNegInt(pb[i])
		switch {
		case erra == nil && errb == nil:
			return cmpInt(na, nb)
		case erra == nil:
			return -1 // numeric identifiers have lower precedence than non-numeric
		case errb == nil:
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) == len(pb) {
		return 0
	}
	return cmpInt(len(pa), len(pb))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	return 1
}

// ValidateVersionTransition enforces SemVer validity, channel rules, and downgrade protection.
func ValidateVersionTransition(current, target, channel string, allowDowngrade bool) error {
	cur, err := ParseSemVer(current)
	if err != nil {
		return err
	}
	tgt, err := ParseSemVer(target)
	if err != nil {
		return err
	}
	if channel == "" {
		channel = ChannelStable
	}
	if channel == ChannelStable && tgt.Pre != "" {
		return ErrNoUpdate
	}
	cmp := CompareSemVer(tgt, cur)
	if cmp == 0 {
		return ErrNoUpdate
	}
	if cmp < 0 && !allowDowngrade {
		return fmt.Errorf("%w: %s < %s", ErrDowngradeBlocked, target, current)
	}
	return nil
}
