package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
	"github.com/paveltovchigrechko/goph-keeper/internal/client/cache"
	"github.com/paveltovchigrechko/goph-keeper/internal/client/config"
	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/spf13/cobra"
)

// MaxBinaryFileBytes is the maximum raw binary file size accepted by CLI (6 MiB).
const MaxBinaryFileBytes = 6 << 20

func (a *app) authenticatedClient() (*api.Client, config.Config, error) {
	cfg, err := a.loadConfig()
	if err != nil {
		return nil, config.Config{}, err
	}

	if !cfg.LoggenIn() {
		return nil, config.Config{}, errors.New("not logged in: run 'gophkeeper login' or 'gophkeeper register' first")
	}

	client, err := api.New(a.serverURL(cfg), a.opts.HTTPClient)
	if err != nil {
		return nil, config.Config{}, err
	}

	client.SetToken(cfg.Token)
	return client, cfg, nil
}

func (a *app) deriveEncryptionKey(ctx context.Context, client *api.Client, cfg config.Config) (*crypto.DerivedKeys, error) {
	if cfg.Login == "" {
		return nil, errors.New("saved session is missing login: run 'gophkeeper login' again")
	}

	password, err := a.readMasterPassword("Master password: ")
	if err != nil {
		return nil, err
	}

	salt := cfg.KDFSalt
	if len(salt) < crypto.SaltLength {
		if client == nil {
			return nil, errors.New("saved session is missing KDF salt for offline decryption: run 'gophkeeper login' online first")
		}
		salt, err = client.Salt(ctx, cfg.Login)
		if err != nil {
			return nil, fmt.Errorf("fetch key salt: %w", err)
		}
	}

	keys, err := crypto.DeriveKeys(password, salt)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}

	return keys, nil
}

func (a *app) loadUserCache(userID string) (*cache.Store, cache.Data, error) {
	store := cache.NewStore(cache.DefaultPathForConfig(a.configPath))
	data, err := store.Load()
	if err != nil {
		return nil, cache.Data{}, err
	}
	if data.UserID != "" && userID != "" && data.UserID != userID {
		data = cache.Data{UserID: userID, Secrets: make(map[string]api.Secret)}
	} else if data.UserID == "" {
		data.UserID = userID
	}
	return store, data, nil
}

func isAPIError(err error) bool {
	var apiErr *api.APIError
	return errors.As(err, &apiErr)
}

func (a *app) newAddCommand() *cobra.Command {
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "Encrypt and store a new secret",
	}
	addCmd.AddCommand(
		a.newAddCredentialsCommand(),
		a.newAddTextCommand(),
		a.newAddBinaryCommand(),
		a.newAddCardCommand(),
	)
	return addCmd
}

func (a *app) newAddCredentialsCommand() *cobra.Command {
	var login, password string
	var metaFlags []string

	cmd := &cobra.Command{
		Use:   "credentials",
		Short: "Store a login/password pair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if password == "" {
				pw, err := a.opts.Prompter.ReadPassword("Secret password: ")
				if err != nil {
					return fmt.Errorf("read secret password: %w", err)
				}
				password = pw
			}
			meta, err := parseMetadataFlags(metaFlags)
			if err != nil {
				return err
			}
			payload, err := domain.NewCredentialsPayload(domain.CredentialsData{
				Login:    login,
				Password: password,
			}, meta)
			if err != nil {
				return err
			}
			return a.uploadNewPayload(cmd, payload)
		},
	}
	cmd.Flags().StringVar(&login, "login", "", "account login or username")
	cmd.Flags().StringVar(&password, "password", "", "account password (prompted if omitted)")
	cmd.Flags().StringArrayVar(&metaFlags, "meta", nil, "metadata entry in key=value format (repeatable)")
	return cmd
}

func (a *app) newAddTextCommand() *cobra.Command {
	var content string
	var metaFlags []string

	cmd := &cobra.Command{
		Use:   "text",
		Short: "Store arbitrary text data",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			meta, err := parseMetadataFlags(metaFlags)
			if err != nil {
				return err
			}
			payload, err := domain.NewTextPayload(domain.TextData{Content: content}, meta)
			if err != nil {
				return err
			}
			return a.uploadNewPayload(cmd, payload)
		},
	}
	cmd.Flags().StringVar(&content, "content", "", "text content to store")
	cmd.Flags().StringArrayVar(&metaFlags, "meta", nil, "metadata entry in key=value format (repeatable)")
	return cmd
}

func (a *app) newAddBinaryCommand() *cobra.Command {
	var filePath string
	var metaFlags []string

	cmd := &cobra.Command{
		Use:   "binary",
		Short: "Store arbitrary binary data from a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if filePath == "" {
				return errors.New("--file is required")
			}
			data, err := readBinaryFile(filePath)
			if err != nil {
				return err
			}
			meta, err := parseMetadataFlags(metaFlags)
			if err != nil {
				return err
			}
			payload, err := domain.NewBinaryPayload(domain.BinaryData{
				Filename: filepath.Base(filePath),
				Data:     data,
			}, meta)
			if err != nil {
				return err
			}
			return a.uploadNewPayload(cmd, payload)
		},
	}
	cmd.Flags().StringVar(&filePath, "file", "", "path to binary file")
	cmd.Flags().StringArrayVar(&metaFlags, "meta", nil, "metadata entry in key=value format (repeatable)")
	return cmd
}

func (a *app) newAddCardCommand() *cobra.Command {
	var number, holder, expiry, cvv string
	var metaFlags []string

	cmd := &cobra.Command{
		Use:   "card",
		Short: "Store bank card details",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			meta, err := parseMetadataFlags(metaFlags)
			if err != nil {
				return err
			}
			payload, err := domain.NewCardPayload(domain.CardData{
				Number: number,
				Holder: holder,
				Expiry: expiry,
				CVV:    cvv,
			}, meta)
			if err != nil {
				return err
			}
			return a.uploadNewPayload(cmd, payload)
		},
	}
	cmd.Flags().StringVar(&number, "number", "", "card number (12-19 digits)")
	cmd.Flags().StringVar(&holder, "holder", "", "cardholder name")
	cmd.Flags().StringVar(&expiry, "expiry", "", "expiration date in MM/YY format")
	cmd.Flags().StringVar(&cvv, "cvv", "", "3-4 digit security code")
	cmd.Flags().StringArrayVar(&metaFlags, "meta", nil, "metadata entry in key=value format (repeatable)")
	return cmd
}

func (a *app) uploadNewPayload(cmd *cobra.Command, payload *domain.SecretPayload) error {
	client, cfg, err := a.authenticatedClient()
	if err != nil {
		return err
	}

	ctx := contextOf(cmd)
	keys, err := a.deriveEncryptionKey(ctx, client, cfg)
	if err != nil {
		return err
	}

	plaintext, err := payload.Marshal()
	if err != nil {
		return err
	}
	ciphertext, err := crypto.Encrypt(keys.EncryptionKey, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt secret: %w", err)
	}
	created, err := client.CreateSecret(ctx, payload.Type, ciphertext)
	if err != nil {
		return fmt.Errorf("create secret: %w", err)
	}
	if store, data, cacheErr := a.loadUserCache(cfg.UserID); cacheErr == nil {
		data.Put(*created)
		_ = store.Save(data)
	}
	_, err = fmt.Fprintf(a.opts.Out, "Stored %s secret %s (version %d)\n", created.Type, created.ID, created.Version)
	return err
}

func (a *app) newListCommand() *cobra.Command {
	var sinceFlag string
	var offlineFlag bool

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"sync"},
		Short:   "List and synchronize secrets from the server",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, cfg, err := a.authenticatedClient()
			if err != nil {
				return err
			}

			var since *time.Time
			if sinceFlag != "" {
				parsed, err := time.Parse(time.RFC3339Nano, sinceFlag)
				if err != nil {
					return fmt.Errorf("parse --since timestamp (expected RFC3339): %w", err)
				}
				since = &parsed
			}

			store, cached, cacheErr := a.loadUserCache(cfg.UserID)

			var secrets []api.Secret
			if offlineFlag {
				if cacheErr != nil {
					return cacheErr
				}
				secrets = cached.List()
			} else if since != nil {
				secrets, err = client.ListSecrets(contextOf(cmd), since)
				if err != nil {
					return fmt.Errorf("list secrets: %w", err)
				}
				if cacheErr == nil {
					if cached.SnapshotComplete && !since.After(cached.LastSyncedAt) {
						cached.Apply(secrets)
					} else {
						cached.Merge(secrets)
					}
					_ = store.Save(cached)
				}
			} else {
				var querySince *time.Time
				if cacheErr == nil {
					querySince = cached.SyncSince()
				}

				fetched, fetchErr := client.ListSecrets(contextOf(cmd), querySince)
				if fetchErr != nil {
					if isAPIError(fetchErr) || cacheErr != nil || len(cached.Secrets) == 0 {
						return fmt.Errorf("list secrets: %w", fetchErr)
					}

					_, _ = fmt.Fprintln(a.opts.Out, "(offline: showing cached secrets)")
					secrets = cached.List()
				} else {
					if cacheErr == nil {
						if querySince == nil {
							cached.ReplaceAll(fetched)
						} else {
							cached.Apply(fetched)
						}
						_ = store.Save(cached)
						secrets = cached.List()
					} else {
						secrets = fetched
					}
				}
			}

			if len(secrets) == 0 {
				_, err = fmt.Fprintln(a.opts.Out, "No secrets found.")
				return err
			}

			tw := tabwriter.NewWriter(a.opts.Out, 0, 0, 2, ' ', 0)
			if since != nil {
				_, _ = fmt.Fprintln(tw, "ID\tTYPE\tVERSION\tUPDATED\tSTATUS")
			} else {
				_, _ = fmt.Fprintln(tw, "ID\tTYPE\tVERSION\tUPDATED")
			}
			for _, s := range secrets {
				if since != nil {
					status := "active"
					if s.Deleted {
						status = "deleted"
					}
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n",
						s.ID, s.Type, s.Version, s.UpdatedAt.UTC().Format(time.RFC3339), status)
				} else {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n",
						s.ID, s.Type, s.Version, s.UpdatedAt.UTC().Format(time.RFC3339))
				}
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&sinceFlag, "since", "", "fetch changes updated after this RFC3339 timestamp (includes deletions)")
	cmd.Flags().BoolVar(&offlineFlag, "offline", false, "read directly from the local encrypted cache without connecting the server")
	return cmd
}

func (a *app) newGetCommand() *cobra.Command {
	var outPath string
	var offlineFlag bool

	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Fetch and decrypt a secret by ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, cfg, err := a.authenticatedClient()
			if err != nil {
				return err
			}

			ctx := contextOf(cmd)
			id := args[0]

			store, cached, cacheErr := a.loadUserCache(cfg.UserID)

			var rec *api.Secret
			if offlineFlag {
				if cacheErr != nil {
					return cacheErr
				}
				found, ok := cached.Secrets[id]
				if !ok {
					return fmt.Errorf("secret %q not found in local cache", id)
				}
				rec = &found
			} else {
				fetched, fetchErr := client.GetSecret(ctx, id)
				if fetchErr != nil {
					if api.IsStatus(fetchErr, http.StatusNotFound) {
						return fmt.Errorf("secret %q not found", id)
					}
					if !isAPIError(fetchErr) && cacheErr == nil {
						if found, ok := cached.Secrets[id]; ok {
							_, _ = fmt.Fprintln(a.opts.Out, "(offline: reading from local cache)")
							rec = &found
						}
					}
					if rec == nil {
						return fmt.Errorf("get secret %w", fetchErr)
					}
				} else {
					rec = fetched
					if cacheErr == nil {
						cached.Put(*rec)
						_ = store.Save(cached)
					}
				}
			}

			var saltClient *api.Client
			if !offlineFlag {
				saltClient = client
			}

			keys, err := a.deriveEncryptionKey(ctx, saltClient, cfg)
			if err != nil {
				return err
			}
			plaintext, err := crypto.Decrypt(keys.EncryptionKey, rec.Ciphertext)
			if err != nil {
				return fmt.Errorf("decrypt secret: %w", err)
			}
			payload, err := domain.UnmarshalSecretPayload(plaintext)
			if err != nil {
				return fmt.Errorf("decode secret payload: %w", err)
			}

			return a.printSecret(rec, payload, outPath)
		},
	}
	cmd.Flags().StringVar(&outPath, "out", "", "write decrypted binary secret to this file path")
	cmd.Flags().BoolVar(&offlineFlag, "offline", false, "read directly from the local encrypted cache without contacting the server")
	return cmd
}

func (a *app) printSecret(rec *api.Secret, payload *domain.SecretPayload, outPath string) error {
	_, _ = fmt.Fprintf(a.opts.Out, "ID: %s\nType: %s\nVersion: %d\nUpdated: %s\n",
		rec.ID, rec.Type, rec.Version, rec.UpdatedAt.UTC().Format(time.RFC3339))

	switch payload.Type {
	case domain.SecretTypeCredentials:
		_, _ = fmt.Fprintf(a.opts.Out, "Login: %s\nPassword: %s\n",
			payload.Credentials.Login, payload.Credentials.Password)
	case domain.SecretTypeText:
		_, _ = fmt.Fprintf(a.opts.Out, "Content: %s\n", payload.Text.Content)
	case domain.SecretTypeBinary:
		_, _ = fmt.Fprintf(a.opts.Out, "Filename: %s\nSize: %d bytes\n",
			payload.Binary.Filename, len(payload.Binary.Data))
		if outPath != "" {
			if err := os.WriteFile(outPath, payload.Binary.Data, 0o600); err != nil {
				return fmt.Errorf("write binary output: %w", err)
			}
			_, _ = fmt.Fprintf(a.opts.Out, "Saved binary data to %s\n", outPath)
		}
	case domain.SecretTypeCard:
		_, _ = fmt.Fprintf(a.opts.Out, "Number: %s\nHolder: %s\nExpiry: %s\nCVV: %s\n",
			payload.Card.Number, payload.Card.Holder, payload.Card.Expiry, payload.Card.CVV)
	}

	if len(payload.Metadata) > 0 {
		keys := make([]string, 0, len(payload.Metadata))
		for k := range payload.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = fmt.Fprintln(a.opts.Out, "Metadata:")
		for _, k := range keys {
			_, _ = fmt.Fprintf(a.opts.Out, "  %s: %s\n", k, payload.Metadata[k])
		}
	}
	return nil
}

func (a *app) newUpdateCommand() *cobra.Command {
	var (
		versionFlag int64
		login       string
		password    string
		content     string
		filePath    string
		number      string
		holder      string
		expiry      string
		cvv         string
		metaFlags   []string
	)

	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Encrypt and update an existing secret with optimistic version checking",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, cfg, err := a.authenticatedClient()
			if err != nil {
				return err
			}
			ctx := contextOf(cmd)
			id := args[0]

			current, err := client.GetSecret(ctx, id)
			if err != nil {
				if api.IsStatus(err, http.StatusNotFound) {
					return fmt.Errorf("secret %q not found", id)
				}
				return fmt.Errorf("fetch current secret: %w", err)
			}

			version := current.Version
			if versionFlag > 0 {
				version = versionFlag
			}

			meta, err := parseMetadataFlags(metaFlags)
			if err != nil {
				return err
			}

			var payload *domain.SecretPayload
			switch current.Type {
			case domain.SecretTypeCredentials:
				if password == "" {
					pw, readErr := a.opts.Prompter.ReadPassword("Secret password: ")
					if readErr != nil {
						return fmt.Errorf("read secret password: %w", readErr)
					}
					password = pw
				}
				payload, err = domain.NewCredentialsPayload(domain.CredentialsData{
					Login:    login,
					Password: password,
				}, meta)
			case domain.SecretTypeText:
				payload, err = domain.NewTextPayload(domain.TextData{Content: content}, meta)
			case domain.SecretTypeBinary:
				if filePath == "" {
					return errors.New("--file is required when updating a binary secret")
				}
				data, readErr := readBinaryFile(filePath)
				if readErr != nil {
					return readErr
				}
				payload, err = domain.NewBinaryPayload(domain.BinaryData{
					Filename: filepath.Base(filePath),
					Data:     data,
				}, meta)
			case domain.SecretTypeCard:
				payload, err = domain.NewCardPayload(domain.CardData{
					Number: number,
					Holder: holder,
					Expiry: expiry,
					CVV:    cvv,
				}, meta)
			default:
				return fmt.Errorf("unsupported secret type %q", current.Type)
			}
			if err != nil {
				return err
			}

			plaintext, err := payload.Marshal()
			if err != nil {
				return err
			}

			keys, err := a.deriveEncryptionKey(ctx, client, cfg)
			if err != nil {
				return err
			}
			ciphertext, err := crypto.Encrypt(keys.EncryptionKey, plaintext)
			if err != nil {
				return fmt.Errorf("encrypt secret: %w", err)
			}

			updated, err := client.UpdateSecret(ctx, id, version, payload.Type, ciphertext)
			if err != nil {
				if api.IsStatus(err, http.StatusConflict) {
					return errors.New("version conflict: secret was modified on another client; run 'gophkeeper sync' and retry")
				}
				return fmt.Errorf("update secret: %w", err)
			}
			if store, data, cacheErr := a.loadUserCache(cfg.UserID); cacheErr == nil {
				data.Put(*updated)
				_ = store.Save(data)
			}
			_, err = fmt.Fprintf(a.opts.Out, "Updated %s secret %s (version %d)\n", updated.Type, updated.ID, updated.Version)
			return err
		},
	}
	cmd.Flags().Int64Var(&versionFlag, "version", 0, "expected current version (defaults to latest fetched version)")
	cmd.Flags().StringVar(&login, "login", "", "updated login (for credentials)")
	cmd.Flags().StringVar(&password, "password", "", "updated password (for credentials, prompted if omitted)")
	cmd.Flags().StringVar(&content, "content", "", "updated content (for text)")
	cmd.Flags().StringVar(&filePath, "file", "", "updated file path (for binary)")
	cmd.Flags().StringVar(&number, "number", "", "updated card number (for card)")
	cmd.Flags().StringVar(&holder, "holder", "", "updated cardholder name (for card)")
	cmd.Flags().StringVar(&expiry, "expiry", "", "updated card expiry MM/YY (for card)")
	cmd.Flags().StringVar(&cvv, "cvv", "", "updated card CVV (for card)")
	cmd.Flags().StringArrayVar(&metaFlags, "meta", nil, "metadata entry in key=value format (repeatable)")
	return cmd
}

func (a *app) newDeleteCommand() *cobra.Command {
	var versionFlag int64

	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a secret on the server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, cfg, err := a.authenticatedClient()
			if err != nil {
				return err
			}
			ctx := contextOf(cmd)
			id := args[0]

			version := versionFlag
			if version <= 0 {
				current, err := client.GetSecret(ctx, id)
				if err != nil {
					if api.IsStatus(err, http.StatusNotFound) {
						return fmt.Errorf("secret %q not found", id)
					}
					return fmt.Errorf("fetch current secret: %w", err)
				}
				version = current.Version
			}

			if err := client.DeleteSecret(ctx, id, version); err != nil {
				if api.IsStatus(err, http.StatusConflict) {
					return errors.New("version conflict: secret was modified on another client; run 'gophkeeper sync' and retry")
				}
				if api.IsStatus(err, http.StatusNotFound) {
					return fmt.Errorf("secret %q not found", id)
				}
				return fmt.Errorf("delete secret: %w", err)
			}
			if store, data, cacheErr := a.loadUserCache(cfg.UserID); cacheErr == nil {
				data.Remove(id)
				_ = store.Save(data)
			}
			_, err = fmt.Fprintf(a.opts.Out, "Deleted secret %s\n", id)
			return err
		},
	}
	cmd.Flags().Int64Var(&versionFlag, "version", 0, "expected current version (defaults to latest fetched version)")
	return cmd
}

func parseMetadataFlags(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	meta := make(map[string]string, len(entries))
	for _, entry := range entries {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --meta %q: expected key=value", entry)
		}
		meta[strings.TrimSpace(k)] = v
	}
	return meta, nil
}

func readBinaryFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat binary file: %w", err)
	}

	if info.Size() > MaxBinaryFileBytes {
		return nil, fmt.Errorf("binary file exceeds maximum size of %d bytes", MaxBinaryFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open binary file: %w", err)
	}

	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, MaxBinaryFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read binary file: %w", err)
	}

	if len(data) > MaxBinaryFileBytes {
		return nil, fmt.Errorf("binary file exceeds maximum size of %d bytes", MaxBinaryFileBytes)
	}

	return data, nil
}
