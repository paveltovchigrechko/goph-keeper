// Package main is the entry point for the GophKeeper CLI client binary.
package main

import (
	"fmt"
	"os"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/commands"
	"github.com/paveltovchigrechko/goph-keeper/internal/client/prompt"
)

var Version = "dev"

var BuildDate = "unknown"

func main() {
	root, err := commands.NewRootCommand(commands.Options{
		Info:     commands.BuildInfo{Version: Version, BuildDate: BuildDate},
		Out:      os.Stdout,
		Prompter: prompt.NewTerminal(os.Stdin, os.Stderr),
	})

	if err != nil {
		fmt.Fprintln(os.Stderr, "error: ", err)
		os.Exit(1)
	}

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error: ", err)
		os.Exit(1)
	}
}
