package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/api"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/sysproxy"
	"github.com/spf13/cobra"
)

func newWebCmd(opts *rootOpts) *cobra.Command {
	var listenAddr, password string
	var noBrowser bool

	cmd := &cobra.Command{
		Use:   "web",
		Short: "Start the embedded Web UI server",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := resolvePaths(opts)
			if err != nil {
				return err
			}
			if err := launcher.AcquireSingleInstance(cmd.Context(), paths, opts.port); err != nil {
				return err
			}
			defer launcher.ReleaseSingleInstance()
			exe, _ := os.Executable()
			shutdownCh := make(chan struct{}, 1)
			srv, err := api.NewServer(api.Options{
				Paths:         paths,
				PreferredPort: opts.port,
				ListenAddr:    listenAddr,
				Password:      password,
				ExePath:       exe,
				ShutdownCh:    shutdownCh,
			})
			if err != nil {
				return err
			}
			uiURL, err := srv.Start(cmd.Context())
			if err != nil {
				return err
			}
			defer func() {
				_ = sysproxy.DisableIfActive(paths)
				shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = srv.Close(shCtx)
			}()

			fmt.Printf("AgyConnect Web UI: %s\n", uiURL)
			host, port, _ := net.SplitHostPort(listenAddr)
			if config.IsHeadless() && netutil.IsLoopbackHost(host) {
				fmt.Printf("SSH Tunnel Hint: ssh -N -L %s:127.0.0.1:%s user@your-vps\n", port, port)
			}
			if !noBrowser && !config.IsHeadless() {
				_ = api.OpenBrowser(uiURL)
			}

			select {
			case <-cmd.Context().Done():
			case <-shutdownCh:
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:8990", "Address to bind Web UI")
	cmd.Flags().StringVar(&password, "password", "", "Password required when binding non-loopback addresses")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Do not open browser automatically")
	return cmd
}
