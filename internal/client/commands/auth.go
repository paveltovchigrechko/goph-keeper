package commands

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/spf13/cobra"
)

// errInvalidCredentials is used for both unknown logins and wrong master passwords,
// so the CLI does not reveal which of them failed.
var errInvalidCredentials = errors.New("invalid login or master password")

func (a *app) newRegisterCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "register",
		Short: "Create a new account and log in",
		Args:  cobra.NoArgs,
		RunE:  a.runRegister,
	}
}

func (a *app) newLoginCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Log in to an existing account",
		Args:  cobra.NoArgs,
		RunE:  a.runLogin,
	}
}

// runRegister prompts for a login and master password, derives keys locally, and registers
// the account. The master password and encryption key never leave the client.
func (a *app) runRegister(cmd *cobra.Command, _ []string) error {
	login, err := a.promptLogin()
	if err != nil {
		return err
	}
	password, err := a.readMasterPassword("Master password: ")
	if err != nil {
		return err
	}
	confirm, err := a.opts.Prompter.ReadPassword("Confirm master password: ")
	if err != nil {
		return fmt.Errorf("read master password: %w", err)
	}
	if password != confirm {
		return errors.New("master passwords do not match")
	}

	salt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}
	keys, err := crypto.DeriveKeys(password, salt)
	if err != nil {
		return fmt.Errorf("derive keys: %w", err)
	}
	defer keys.Zero()

	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	serverURL := a.serverURL(cfg)
	client, err := api.New(serverURL, a.opts.HTTPClient)
	if err != nil {
		return err
	}

	res, err := client.Register(contextOf(cmd), login, keys.AuthSecret, salt)
	if err != nil {
		if api.IsStatus(err, http.StatusConflict) {
			return fmt.Errorf("login %q is already taken", login)
		}
		return fmt.Errorf("register: %w", err)
	}

	if err := a.saveSession(serverURL, res, keys.EncryptionKey); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.opts.Out, "Registered and logged in as %s\n", res.Login)
	return err
}

// runLogin fetches the account's KDF salt, derives keys from the master password,
// and exchanges the derived authSecret for a session token.
func (a *app) runLogin(cmd *cobra.Command, _ []string) error {
	login, err := a.promptLogin()
	if err != nil {
		return err
	}
	password, err := a.readMasterPassword("Master password: ")
	if err != nil {
		return err
	}

	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	serverURL := a.serverURL(cfg)
	client, err := api.New(serverURL, a.opts.HTTPClient)
	if err != nil {
		return err
	}
	ctx := contextOf(cmd)

	salt, err := client.Salt(ctx, login)
	if err != nil {
		if api.IsStatus(err, http.StatusNotFound) {
			return errInvalidCredentials
		}
		return fmt.Errorf("fetch key salt: %w", err)
	}

	keys, err := crypto.DeriveKeys(password, salt)
	if err != nil {
		return errInvalidCredentials
	}
	defer keys.Zero()

	res, err := client.Login(ctx, login, keys.AuthSecret)
	if err != nil {
		if api.IsStatus(err, http.StatusUnauthorized) {
			return errInvalidCredentials
		}
		return fmt.Errorf("login: %w", err)
	}

	if err := a.saveSession(serverURL, res, keys.EncryptionKey); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.opts.Out, "Logged in as %s\n", res.Login)
	return err
}

// promptLogin asks for a login name and validates it before any network call.
func (a *app) promptLogin() (string, error) {
	raw, err := a.opts.Prompter.ReadLine("Login: ")
	if err != nil {
		return "", fmt.Errorf("read login: %w", err)
	}
	login := strings.TrimSpace(raw)
	if err := domain.ValidateLogin(login); err != nil {
		return "", err
	}
	return login, nil
}

// readMasterPassword asks for the master password and rejects an empty value.
func (a *app) readMasterPassword(prompt string) (string, error) {
	password, err := a.opts.Prompter.ReadPassword(prompt)
	if err != nil {
		return "", fmt.Errorf("read master password: %w", err)
	}
	if password == "" {
		return "", errors.New("master password must not be empty")
	}
	return password, nil
}
