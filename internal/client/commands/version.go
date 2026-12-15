package commands

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

func (a *app) newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the client version and built date",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(a.opts.Out,
				"gophkeeper version %s\bbuild date: %s\nplatform: %s/%s\n",
				a.opts.Info.Version, a.opts.Info.BuildDate, runtime.GOOS, runtime.GOARCH)
			return err
		},
	}
}
