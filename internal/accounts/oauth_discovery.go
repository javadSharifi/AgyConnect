package accounts

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	googleClientIDRe     = regexp.MustCompile(`[0-9]{10,}-[a-z0-9]+\.apps\.googleusercontent\.com`)
	googleClientSecretRe = regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{20,64}`)
)

type oauthClientPair struct {
	ClientID     string
	ClientSecret string
}

const (
	localOAuthEmptyRetryTTL = 5 * time.Minute
	maxLocalOAuthPairs      = 32
)

var (
	localOAuthMu       sync.Mutex
	localOAuthLastScan time.Time
	localOAuthClients  []oauthClientPair

	winningPairMu sync.RWMutex
	winningPair   *oauthClientPair
)

func getWinningOAuthPair() (oauthClientPair, bool) {
	winningPairMu.RLock()
	defer winningPairMu.RUnlock()
	if winningPair == nil {
		return oauthClientPair{}, false
	}
	return *winningPair, true
}

func setWinningOAuthPair(p oauthClientPair) {
	if p.ClientID == "" || p.ClientSecret == "" {
		return
	}
	winningPairMu.Lock()
	winningPair = &p
	winningPairMu.Unlock()
}

func discoverLocalOAuthPairs() []oauthClientPair {
	localOAuthMu.Lock()
	defer localOAuthMu.Unlock()

	if len(localOAuthClients) > 0 {
		return localOAuthClients
	}
	if !localOAuthLastScan.IsZero() && time.Since(localOAuthLastScan) < localOAuthEmptyRetryTTL {
		return nil
	}
	localOAuthLastScan = time.Now()

	pairs := discoverOAuthPairsFromDirs(antigravityResourceDirs())
	if len(pairs) == 0 {
		return nil
	}
	localOAuthClients = pairs
	return localOAuthClients
}

// discoverOAuthPairsFromDirs scans Antigravity resource directories for OAuth client IDs and secrets.
// It prioritizes client IDs found in language_server binaries (alongside client secrets) before app.asar IDs.
func discoverOAuthPairsFromDirs(resDirs []string) []oauthClientPair {
	var asarCIDs, lsCIDs, secrets []string
	seenAsarCID := make(map[string]bool)
	seenLSCID := make(map[string]bool)
	seenSec := make(map[string]bool)

	addUnique := func(dst *[]string, seen map[string]bool, found []string) {
		for _, item := range found {
			if !seen[item] {
				seen[item] = true
				*dst = append(*dst, item)
			}
		}
	}

	for _, resDir := range resDirs {
		asarPath := filepath.Join(resDir, "app.asar")
		if found, err := scanFileRegex(asarPath, googleClientIDRe); err == nil {
			addUnique(&asarCIDs, seenAsarCID, found)
		}
		if found, err := scanFileRegex(asarPath, googleClientSecretRe); err == nil {
			addUnique(&secrets, seenSec, found)
		}
		for _, binDir := range []string{
			filepath.Join(resDir, "bin"),
			filepath.Join(resDir, "app", "extensions", "antigravity", "bin"),
		} {
			entries, err := os.ReadDir(binDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasPrefix(strings.ToLower(e.Name()), "language_server") {
					continue
				}
				p := filepath.Join(binDir, e.Name())
				if found, err := scanFileRegex(p, googleClientIDRe); err == nil {
					addUnique(&lsCIDs, seenLSCID, found)
				}
				if found, err := scanFileRegex(p, googleClientSecretRe); err == nil {
					addUnique(&secrets, seenSec, found)
				}
			}
		}
		if (len(lsCIDs) > 0 || len(asarCIDs) > 0) && len(secrets) > 0 {
			break
		}
	}

	// Prioritize client IDs co-located in language_server binaries, then append any additional IDs from app.asar.
	cids := make([]string, 0, len(lsCIDs)+len(asarCIDs))
	seenCID := make(map[string]bool, len(lsCIDs)+len(asarCIDs))
	addUnique(&cids, seenCID, lsCIDs)
	addUnique(&cids, seenCID, asarCIDs)

	orderedSecrets := normalizeDiscoveredSecrets(secrets)
	if len(cids) == 0 || len(orderedSecrets) == 0 {
		return nil
	}
	pairs := make([]oauthClientPair, 0, min(len(cids)*len(orderedSecrets), maxLocalOAuthPairs))
	for _, cid := range cids {
		for _, sec := range orderedSecrets {
			pairs = append(pairs, oauthClientPair{ClientID: cid, ClientSecret: sec})
			if len(pairs) >= maxLocalOAuthPairs {
				return pairs
			}
		}
	}
	return pairs
}

const standardGOCSPXSecretLen = 35 // "GOCSPX-" (7) + 28 characters

// normalizeDiscoveredSecrets splits packed Go binary string literals where googleClientSecretRe
// greedily matched characters from an adjacent string literal after the 35-char GOCSPX- secret.
func normalizeDiscoveredSecrets(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw)*2)
	seen := make(map[string]bool, len(raw)*2)
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range raw {
		if len(s) > standardGOCSPXSecretLen && strings.HasPrefix(s, "GOCSPX-") {
			add(s[:standardGOCSPXSecretLen])
		} else {
			add(s)
		}
	}
	for _, s := range raw {
		add(s)
	}
	return out
}

func antigravityResourceDirs() []string {
	var dirs []string
	seen := make(map[string]bool)
	add := func(d string) {
		if d == "" || seen[d] {
			return
		}
		if info, err := os.Stat(d); err == nil && info.IsDir() {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}

	home, _ := os.UserHomeDir()
	if env := strings.TrimSpace(os.Getenv("AGY_APP_PATH")); env != "" {
		if runtime.GOOS == "darwin" && strings.HasSuffix(strings.ToLower(env), ".app") {
			add(filepath.Join(env, "Contents", "Resources"))
		} else {
			add(filepath.Join(filepath.Dir(env), "resources"))
		}
	}

	switch runtime.GOOS {
	case "darwin":
		add("/Applications/Antigravity.app/Contents/Resources")
		if home != "" {
			add(filepath.Join(home, "Applications", "Antigravity.app", "Contents", "Resources"))
		}
	case "windows":
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			add(filepath.Join(local, "Programs", "Antigravity", "resources"))
		}
		if pf := strings.TrimSpace(os.Getenv("ProgramFiles")); pf != "" {
			add(filepath.Join(pf, "Antigravity", "resources"))
		}
	default:
		add("/usr/share/antigravity/resources")
		add("/opt/Antigravity/resources")
		if home != "" {
			add(filepath.Join(home, ".local", "share", "antigravity", "resources"))
		}
	}
	return dirs
}

// scanFileRegex scans a potentially large binary file in 2 MB chunks with overlap
// so regex matches never miss across chunk boundaries while keeping memory bounded.
func scanFileRegex(path string, re *regexp.Regexp) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	const chunkSize = 2 * 1024 * 1024
	const overlap = 256
	buf := make([]byte, chunkSize+overlap)
	tailLen := 0
	var matches []string
	seen := make(map[string]bool)

	for {
		n, rErr := f.Read(buf[tailLen : tailLen+chunkSize])
		if n > 0 {
			window := buf[:tailLen+n]
			for _, m := range re.FindAll(window, -1) {
				s := string(bytes.TrimSpace(m))
				if s != "" && !seen[s] {
					seen[s] = true
					matches = append(matches, s)
				}
			}
			if len(window) >= overlap {
				tailLen = copy(buf[:overlap], window[len(window)-overlap:])
			} else {
				tailLen = copy(buf[:overlap], window)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return matches, rErr
		}
	}
	return matches, nil
}
