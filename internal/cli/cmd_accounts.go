package cli

import (
	"fmt"
	"os"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/spf13/cobra"
)

func newAccountCmd(opts *rootOpts) *cobra.Command {
	acctCmd := &cobra.Command{Use: "account", Short: "Manage saved Antigravity accounts"}

	makeMgr := func() (*accounts.Manager, error) {
		paths, err := resolvePaths(opts)
		if err != nil {
			return nil, err
		}
		exe, _ := os.Executable()
		ctrl := &launcher.AppControllerAdapter{Paths: paths, PreferredPort: opts.port, ExePath: exe}
		return accounts.NewManager(paths, nil, nil, ctrl)
	}

	acctCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List saved accounts and active session",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := makeMgr()
			if err != nil {
				return err
			}
			active, list, err := mgr.ListAccounts()
			if err != nil {
				return err
			}
			fmt.Printf("Active: signed_in=%v email=%q profile=%q\n", active.SignedIn, active.Email, active.ProfileName)
			for _, a := range list {
				mark := " "
				if a.Active {
					mark = "*"
				}
				fmt.Printf(" %s %-20s %s\n", mark, a.Name, a.Email)
			}
			return nil
		},
	})

	acctCmd.AddCommand(&cobra.Command{
		Use:   "save [name]",
		Short: "Save the active Antigravity session",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := makeMgr()
			if err != nil {
				return err
			}
			name := ""
			if len(args) > 0 {
				name = args[0]
			}
			prof, err := mgr.SaveCurrentAccount(cmd.Context(), name)
			if err != nil {
				return err
			}
			fmt.Printf("Saved profile %q (%s)\n", prof.Name, prof.Email)
			return nil
		},
	})

	var noRestart bool
	swCmd := &cobra.Command{
		Use:   "switch <name>",
		Short: "Switch to a saved account profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := makeMgr()
			if err != nil {
				return err
			}
			res, err := mgr.SwitchAccount(cmd.Context(), args[0], !noRestart, true)
			if err != nil {
				return err
			}
			fmt.Printf("Switched to %q (%s, restarted=%v)\n", res.SwitchedTo, res.Email, res.Restarted)
			return nil
		},
	}
	swCmd.Flags().BoolVar(&noRestart, "no-restart", false, "Do not quit/relaunch Antigravity")
	acctCmd.AddCommand(swCmd)

	acctCmd.AddCommand(&cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a saved account profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := makeMgr()
			if err != nil {
				return err
			}
			if err := mgr.DeleteAccount(args[0]); err != nil {
				return err
			}
			fmt.Printf("Deleted profile %q\n", args[0])
			return nil
		},
	})

	acctCmd.AddCommand(&cobra.Command{
		Use:   "doctor",
		Short: "Check credential stores for identity conflicts",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := makeMgr()
			if err != nil {
				return err
			}
			rep, err := mgr.DoctorAccounts()
			if err != nil {
				return err
			}
			fmt.Printf("Healthy: %v\n", rep.Healthy)
			for _, c := range rep.Conflicts {
				fmt.Printf("  CONFLICT: %s\n", c)
			}
			for _, id := range rep.Identities {
				fmt.Printf("  %-28s email=%-25s token=%v\n", id.Store, id.Email, id.HasToken)
			}
			return nil
		},
	})

	return acctCmd
}
