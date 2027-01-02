package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/rtl"
	"github.com/spf13/cobra"
)

func newRTLCmd(opts *rootOpts) *cobra.Command {
	var jsonOut bool
	var appPath, idePath string

	cmd := &cobra.Command{
		Use:   "rtl",
		Short: "Manage optional Smart RTL & typography patch for Antigravity",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRTLStatus(opts, jsonOut, rtl.DetectOptions{AppAsarPath: appPath, IDEAppDir: idePath})
		},
	}
	cmd.PersistentFlags().BoolVar(&jsonOut, "json", false, "Output result as JSON")
	cmd.PersistentFlags().StringVar(&appPath, "app-path", "", "Override path to Antigravity.app or app.asar")
	cmd.PersistentFlags().StringVar(&idePath, "ide-path", "", "Override path to Antigravity IDE or resources/app")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show Smart RTL detection, patch status, and settings",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRTLStatus(opts, jsonOut, rtl.DetectOptions{AppAsarPath: appPath, IDEAppDir: idePath})
		},
	}

	cmd.AddCommand(
		statusCmd,
		newRTLEnableCmd(opts, &jsonOut, &appPath, &idePath),
		newRTLDisableCmd(opts, &jsonOut, &appPath, &idePath),
		newRTLConfigCmd(opts, &jsonOut),
	)
	return cmd
}

func runRTLStatus(opts *rootOpts, jsonOut bool, detectOpts rtl.DetectOptions) error {
	paths, err := resolvePaths(opts)
	if err != nil {
		return err
	}
	st := rtl.Inspect(paths, detectOpts)
	if jsonOut {
		return printJSON(st)
	}
	printRTLTarget("App", st.App)
	printRTLTarget("IDE", st.IDE)
	fmt.Printf("Revision     : %s\n", st.Revision)
	fmt.Printf("RTL Mode     : %v (force=%v, auto-repatch=%v)\n", st.Config.Enabled, st.Config.ForceRTL, st.Config.AutoRepatch)
	fmt.Printf("Typography   : size=%spx  line-height=%s  fa=%q  en=%q  code=%q\n",
		st.Config.FontSize, st.Config.LineHeight, st.Config.FaFont, st.Config.EnFont, st.Config.CodeFont)
	fmt.Printf("Config File  : %s\n", st.ConfigPath)
	return nil
}

func printRTLTarget(label string, ts rtl.TargetStatus) {
	if !ts.Detected {
		fmt.Printf("%-12s : not detected\n", label)
		return
	}
	state := "unpatched"
	if ts.Patched {
		state = "patched (" + string(ts.PatchKind)
		if ts.PatchRevision != "" {
			state += " @" + ts.PatchRevision
		}
		if ts.NeedsUpgrade {
			state += ", update available"
		}
		state += ")"
	}
	fmt.Printf("%-12s : %s | %s (backup=%v writable=%v)\n", label, state, ts.Path, ts.HasBackup, ts.Writable)
	if ts.Error != "" {
		fmt.Printf("               error: %s\n", ts.Error)
	}
}

func newRTLEnableCmd(opts *rootOpts, jsonOut *bool, appPath, idePath *string) *cobra.Command {
	var target string
	var relaunch bool
	var autoRepatch bool

	cmd := &cobra.Command{
		Use:   "enable",
		Short: "Apply Smart RTL patch to Antigravity Desktop and/or IDE",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			normTarget, err := rtl.NormalizeTarget(rtl.TargetKind(target))
			if err != nil {
				return err
			}
			lockCtx, lockCancel := context.WithTimeout(cmd.Context(), 5*time.Second)
			unlock, lErr := accounts.AcquireSwitchLock(lockCtx, paths.AccountsDir())
			lockCancel()
			if lErr != nil {
				return fmt.Errorf("another account or app operation is in progress: %w", lErr)
			}
			defer unlock()

			exe, _ := os.Executable()
			ctrl := &launcher.AppControllerAdapter{Paths: paths, PreferredPort: opts.port, ExePath: exe}
			wasRunning := ctrl.IsRunning()
			if relaunch && wasRunning {
				if !launcher.QuitAntigravity(10 * time.Second) {
					return fmt.Errorf("failed to quit Antigravity cleanly before patching")
				}
			}
			res, opErr := rtl.Enable(paths, normTarget, rtl.DetectOptions{AppAsarPath: *appPath, IDEAppDir: *idePath})
			if opErr == nil && cmd.Flags().Changed("auto-repatch") {
				cfg := rtl.LoadConfig(paths)
				cfg.AutoRepatch = autoRepatch
				if saved, sErr := rtl.SaveConfig(paths, cfg); sErr != nil {
					opErr = sErr
				} else {
					res.Status.Config = saved
				}
			}
			if relaunch && wasRunning {
				if rErr := ctrl.Relaunch(launcher.FindHealthyPort(opts.port, paths, true) > 0); rErr != nil && opErr == nil {
					opErr = fmt.Errorf("patch applied, but relaunch failed: %w", rErr)
				}
			}
			if *jsonOut {
				if jErr := printJSON(res); jErr != nil && opErr == nil {
					return jErr
				}
				return opErr
			}
			anyChanged := false
			for _, r := range res.Results {
				if r.OK && r.Changed {
					anyChanged = true
				}
				mark := "OK"
				if !r.OK {
					mark = "ERR"
				}
				fmt.Printf("[%s] %s: %s\n", mark, r.Kind, r.Message)
			}
			if wasRunning && !relaunch && anyChanged {
				fmt.Println("Restart Antigravity to load the Smart RTL patch.")
			}
			return opErr
		},
	}
	cmd.Flags().StringVar(&target, "target", "auto", "Target to patch: auto, app, or ide")
	cmd.Flags().BoolVar(&relaunch, "relaunch", false, "Quit Antigravity before patching and relaunch afterward")
	cmd.Flags().BoolVar(&autoRepatch, "auto-repatch", false, "Opt in to auto re-patching when watch daemon detects an unpatched update")
	return cmd
}

func newRTLDisableCmd(opts *rootOpts, jsonOut *bool, appPath, idePath *string) *cobra.Command {
	var target string
	var relaunch bool

	cmd := &cobra.Command{
		Use:   "disable",
		Short: "Restore original Antigravity files and remove Smart RTL patch",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			normTarget, err := rtl.NormalizeTarget(rtl.TargetKind(target))
			if err != nil {
				return err
			}
			lockCtx, lockCancel := context.WithTimeout(cmd.Context(), 5*time.Second)
			unlock, lErr := accounts.AcquireSwitchLock(lockCtx, paths.AccountsDir())
			lockCancel()
			if lErr != nil {
				return fmt.Errorf("another account or app operation is in progress: %w", lErr)
			}
			defer unlock()

			exe, _ := os.Executable()
			ctrl := &launcher.AppControllerAdapter{Paths: paths, PreferredPort: opts.port, ExePath: exe}
			wasRunning := ctrl.IsRunning()
			if relaunch && wasRunning {
				if !launcher.QuitAntigravity(10 * time.Second) {
					return fmt.Errorf("failed to quit Antigravity cleanly before restoring")
				}
			}
			res, opErr := rtl.Disable(paths, normTarget, rtl.DetectOptions{AppAsarPath: *appPath, IDEAppDir: *idePath})
			if opErr == nil {
				cfg := rtl.LoadConfig(paths)
				if cfg.AutoRepatch {
					cfg.AutoRepatch = false
					if saved, sErr := rtl.SaveConfig(paths, cfg); sErr != nil {
						opErr = sErr
					} else {
						res.Status.Config = saved
					}
				}
			}
			if relaunch && wasRunning {
				if rErr := ctrl.Relaunch(launcher.FindHealthyPort(opts.port, paths, true) > 0); rErr != nil && opErr == nil {
					opErr = fmt.Errorf("restore completed, but relaunch failed: %w", rErr)
				}
			}
			if *jsonOut {
				if jErr := printJSON(res); jErr != nil && opErr == nil {
					return jErr
				}
				return opErr
			}
			for _, r := range res.Results {
				mark := "OK"
				if !r.OK {
					mark = "ERR"
				}
				fmt.Printf("[%s] %s: %s\n", mark, r.Kind, r.Message)
			}
			if wasRunning && !relaunch && opErr == nil {
				fmt.Println("Restart Antigravity to finish removing the Smart RTL patch.")
			}
			return opErr
		},
	}
	cmd.Flags().StringVar(&target, "target", "auto", "Target to restore: auto, app, or ide")
	cmd.Flags().BoolVar(&relaunch, "relaunch", false, "Quit Antigravity before restoring and relaunch afterward")
	return cmd
}

func newRTLConfigCmd(opts *rootOpts, jsonOut *bool) *cobra.Command {
	var isRTL, forceRTL, autoRepatch bool
	var faFont, enFont, codeFont, lineHeight, fontSize string

	cmd := &cobra.Command{
		Use:   "config",
		Short: "Update Smart RTL typography and behavior settings",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			cfg := rtl.LoadConfig(paths)
			flags := cmd.Flags()
			if flags.Changed("rtl") {
				cfg.Enabled = isRTL
			}
			if flags.Changed("force-rtl") {
				cfg.ForceRTL = forceRTL
			}
			if flags.Changed("auto-repatch") {
				cfg.AutoRepatch = autoRepatch
			}
			if flags.Changed("fa-font") {
				cfg.FaFont = faFont
			}
			if flags.Changed("en-font") {
				cfg.EnFont = enFont
			}
			if flags.Changed("code-font") {
				cfg.CodeFont = codeFont
			}
			if flags.Changed("line-height") {
				cfg.LineHeight = lineHeight
			}
			if flags.Changed("font-size") {
				cfg.FontSize = fontSize
			}
			saved, err := rtl.SaveConfig(paths, cfg)
			if err != nil {
				return err
			}
			if *jsonOut {
				return printJSON(saved)
			}
			fmt.Printf("Saved Smart RTL config: enabled=%v force=%v auto-repatch=%v size=%spx lh=%s\n",
				saved.Enabled, saved.ForceRTL, saved.AutoRepatch, saved.FontSize, saved.LineHeight)
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&isRTL, "rtl", true, "Enable RTL detection inside Antigravity")
	f.BoolVar(&forceRTL, "force-rtl", false, "Force RTL alignment on all prose blocks")
	f.BoolVar(&autoRepatch, "auto-repatch", false, "Auto re-patch after Antigravity updates when watch daemon runs")
	f.StringVar(&faFont, "fa-font", "", "Optional local Persian/Arabic/Hebrew font family name")
	f.StringVar(&enFont, "en-font", "", "Optional local English UI font family name")
	f.StringVar(&codeFont, "code-font", "", "Optional local code monospace font family name")
	f.StringVar(&lineHeight, "line-height", "1.6", "Line height (1.2 to 2.2)")
	f.StringVar(&fontSize, "font-size", "16", "Font size in pixels (11 to 24)")
	return cmd
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func (m *menuRunner) rtlMenu() {
	for {
		if m.ctx.Err() != nil {
			return
		}
		m.printHeader("Smart RTL & Typography")
		st := rtl.Inspect(m.paths, rtl.DetectOptions{})
		printRTLTargetTo(m.out, "App", st.App)
		printRTLTargetTo(m.out, "IDE", st.IDE)
		fmt.Fprintf(m.out, "Settings     : force=%v  auto-repatch=%v  size=%spx  lh=%s\n\n",
			st.Config.ForceRTL, st.Config.AutoRepatch, st.Config.FontSize, st.Config.LineHeight)
		fmt.Fprintln(m.out, "  1. Enable / Update Smart RTL Patch")
		fmt.Fprintln(m.out, "  2. Restore Original Files (Disable)")
		fmt.Fprintf(m.out, "  3. Toggle Force RTL [%v]\n", st.Config.ForceRTL)
		fmt.Fprintf(m.out, "  4. Toggle Auto Re-Patch on Update [%v]\n", st.Config.AutoRepatch)
		fmt.Fprintln(m.out, "  0. Back")
		fmt.Fprintln(m.out)

		choice, ok := m.readLine("Select [0-4]: ")
		if !ok || choice == "0" || choice == "b" || choice == "B" {
			return
		}
		switch choice {
		case "1":
			m.runAction(func() error {
				res, err := rtl.Enable(m.paths, rtl.TargetAuto, rtl.DetectOptions{})
				for _, r := range res.Results {
					fmt.Fprintf(m.out, "  %s: %s\n", r.Kind, r.Message)
				}
				return err
			})
		case "2":
			m.runAction(func() error {
				res, err := rtl.Disable(m.paths, rtl.TargetAuto, rtl.DetectOptions{})
				for _, r := range res.Results {
					fmt.Fprintf(m.out, "  %s: %s\n", r.Kind, r.Message)
				}
				if err == nil {
					cfg := rtl.LoadConfig(m.paths)
					if cfg.AutoRepatch {
						cfg.AutoRepatch = false
						if _, sErr := rtl.SaveConfig(m.paths, cfg); sErr != nil {
							return sErr
						}
					}
				}
				return err
			})
		case "3":
			m.runAction(func() error {
				cfg := rtl.LoadConfig(m.paths)
				cfg.ForceRTL = !cfg.ForceRTL
				_, err := rtl.SaveConfig(m.paths, cfg)
				return err
			})
		case "4":
			m.runAction(func() error {
				cfg := rtl.LoadConfig(m.paths)
				cfg.AutoRepatch = !cfg.AutoRepatch
				_, err := rtl.SaveConfig(m.paths, cfg)
				return err
			})
		}
	}
}

func printRTLTargetTo(w interface{ Write([]byte) (int, error) }, label string, ts rtl.TargetStatus) {
	if !ts.Detected {
		fmt.Fprintf(w, "%-12s : not detected\n", label)
		return
	}
	state := "unpatched"
	if ts.Patched {
		state = "patched (" + string(ts.PatchKind)
		if ts.NeedsUpgrade {
			state += ", update available"
		}
		state += ")"
	}
	fmt.Fprintf(w, "%-12s : %s\n", label, state)
}
