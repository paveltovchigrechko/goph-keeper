// Package commands miplements the GphKeeper CLI command tree.
// Dependencies are injected via Options, so the package can be tested
// without a terminal or a real server.
package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
	"github.com/paveltovchigrechko/goph-keeper/internal/client/config"
	"github.com/spf13/cobra"
)

// DefaultServerURL is used when no flag or config provides a server address.
const DefaultServerURL = "https://localhost:8443"

// BuildInfo describes the client binary.
type BuildInfo struct {
	Version   string
	BuildDate string
}

// Prompter collects interactive input for user.
type Prompter interface {
	// ReadLine returns a line of visible input after showing prompt.
	ReadLine(prompt string) (string, error)
	// ReadPassword return a line of secret input (as password) after showing prompt.
	ReadPassword(prompt string) (string, error)
}

// Options configures the command tree.
type Options struct {
	// Info is reported by the version command.
	Info BuildInfo
	// Out receives commend output. Defaults to os.Stdout.
	Out io.Writer
	// Prompter collects interactive input.
	Prompter Prompter
	// ConfigPath overrides the configuration file location. Defaults to ~/.gophkeeper/config.json.
	ConfigPath string
	// HTTPClient is used for server calls.
	HTTPClient *http.Client
}

type app struct {
	opts       Options
	configPath string
	serverFlag string
}

// NewRootCommand builds the gophkeeper command tree.
func NewRootCommand(opts Options) (*cobra.Command, error) {
	if opts.Prompter == nil {
		return nil, errors.New("prompter is required")
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}

	configPath := opts.ConfigPath
	if configPath == "" {
		p, err := config.DefaultPath()
		if err != nil {
			return nil, err
		}
		configPath = p
	}

	a := &app{opts: opts, configPath: configPath}
	root := &cobra.Command{
		Use:           "gophkeeper",
		Short:         "GophKeeper is a client for storing logins, passwords, and private data",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&a.configPath, "config", configPath, "path to the client config file")
	root.PersistentFlags().StringVar(&a.serverFlag, "server", "",
		fmt.Sprintf("server base URL (default: saved value or %s)", DefaultServerURL))

	root.AddCommand(
		a.newVersionCommand(),
		a.newRegisterCommand(),
		a.newLoginCommand(),
		a.newAddCommand(),
		a.newListCommand(),
		a.newGetCommand(),
		a.newUpdateCommand(),
		a.newDeleteCommand(),
	)
	return root, nil
}

// loadConfig returns the saved config, or an empty config if none exists yet.
func (a *app) loadConfig() (config.Config, error) {
	cfg, err := config.NewStore(a.configPath).Load()
	if errors.Is(err, config.ErrNotFound) {
		return config.Config{}, nil
	}
	return cfg, err
}

// serverURL resolves the server address: the --server flag, then the saved config, then the default.
func (a *app) serverURL(cfg config.Config) string {
	switch {
	case a.serverFlag != "":
		return a.serverFlag
	case cfg.ServerURL != "":
		return cfg.ServerURL
	default:
		return DefaultServerURL
	}
}

// saveSession persists the session returned by the server.
func (a *app) saveSession(serverURL string, res *api.AuthResult, encKey []byte) error {
	err := config.NewStore(a.configPath).Save(config.Config{
		ServerURL:     serverURL,
		Login:         res.Login,
		UserID:        res.UserID,
		Token:         res.Token,
		EncryptionKey: append([]byte(nil), encKey...),
	})
	if err != nil {
		return fmt.Errorf("save session: %w", err)
	}
	return nil
}

// contextOf returns the command context, falling back to context.Background.
func contextOf(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
