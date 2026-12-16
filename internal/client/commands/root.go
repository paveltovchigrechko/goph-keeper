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

const DefaultServerURL = "https://localhost:8443"

type BuildInfo struct {
	Version   string
	BuildDate string
}

type Prompter interface {
	ReadLine(prompt string) (string, error)
	ReadPassword(prompt string) (string, error)
}

type Options struct {
	Info       BuildInfo
	Out        io.Writer
	Prompter   Prompter
	ConfigPath string
	HTTPClient *http.Client
}

type app struct {
	opts       Options
	configPath string
	serverFlag string
}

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
