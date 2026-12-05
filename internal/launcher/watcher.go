package launcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

// WatchOptions configures the auto-attach background watcher.
type WatchOptions struct {
	Paths               *config.Paths
	PreferredPort       int
	ExePath             string
	PollInterval        time.Duration
	AccountSyncInterval time.Duration
	OnAccountSync       func(context.Context)
}

// WatchStep checks for unattached Antigravity processes and relaunches them with proxy env.
func WatchStep(ctx context.Context, opts WatchOptions) (bool, error) {
	unattached := FindUnattachedAntigravity(opts.Paths)
	if len(unattached) == 0 {
		return false, nil
	}
	appPath := FindAntigravityApp()
	if appPath == "" {
		return false, fmt.Errorf("Antigravity executable not found")
	}

	port, err := StartProxyDaemon(ctx, opts.Paths, opts.PreferredPort, opts.ExePath)
	if err != nil {
		return false, err
	}
	var certFile string
	if opts.Paths != nil {
		certFile = opts.Paths.CABundle()
	}
	env := ProxyEnvForPort(port, false, certFile)

	QuitAntigravity(5 * time.Second)
	if err := LaunchAntigravity(appPath, env, opts.Paths); err != nil {
		return false, err
	}
	return true, nil
}

// RunWatch runs the auto-attach watcher loop until ctx is canceled.
func RunWatch(ctx context.Context, opts WatchOptions) error {
	if opts.Paths == nil {
		return fmt.Errorf("RunWatch requires non-nil paths")
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.AccountSyncInterval <= 0 {
		opts.AccountSyncInterval = 10 * time.Second
	}

	watchPIDPath := filepath.Join(opts.Paths.BaseDir, "watch.pid")
	if existing := ReadPIDFile(watchPIDPath); existing > 0 && existing != os.Getpid() && PIDAlive(existing) {
		return fmt.Errorf("watcher already running (pid %d)", existing)
	}
	if err := config.AtomicWriteFile(watchPIDPath, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		return err
	}
	defer func() { _ = os.Remove(watchPIDPath) }()

	pollTicker := time.NewTicker(opts.PollInterval)
	defer pollTicker.Stop()
	syncTicker := time.NewTicker(opts.AccountSyncInterval)
	defer syncTicker.Stop()

	var recentRelaunches []time.Time
	var cooldownUntil time.Time

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-syncTicker.C:
			if opts.OnAccountSync != nil {
				opts.OnAccountSync(ctx)
			}
		case <-pollTicker.C:
			now := time.Now()
			if now.Before(cooldownUntil) {
				continue
			}
			relaunched, err := WatchStep(ctx, opts)
			if err != nil || !relaunched {
				continue
			}
			recentRelaunches = append(pruneOldTimes(recentRelaunches, now.Add(-60*time.Second)), now)
			if len(recentRelaunches) >= 3 {
				cooldownUntil = now.Add(60 * time.Second)
			} else {
				cooldownUntil = now.Add(6 * time.Second)
			}
		}
	}
}

func pruneOldTimes(times []time.Time, cutoff time.Time) []time.Time {
	var out []time.Time
	for _, t := range times {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}
