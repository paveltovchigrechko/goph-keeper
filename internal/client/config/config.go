package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	dirName  = ".gophkeeper"
	fileName = "config.json"
	dirPerm  = 0o700
	filePerm = 0o600
)

var ErrNotFound = errors.New("client config not found")

type Config struct {
	ServerURL     string `json:"server_url"`
	Login         string `json:"login"`
	UserID        string `json:"iser_id"`
	Token         string `json:"token"`
	EncryptionKey []byte `json:"encryption_key,omitempty"`
}

func (c Config) LoggenIn() bool {
	return c.Token != ""
}

func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()

	if err != nil {
		return "", fmt.Errorf("resolve home directory: %v", err)
	}

	return filepath.Join(home, dirName, fileName), nil
}

type Store struct {
	path string
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Path() string {
	return s.path
}

func (s *Store) Load() (Config, error) {
	raw, err := os.ReadFile(s.path)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, ErrNotFound
		}

		return Config{}, fmt.Errorf("read config: %w", err)
	}

	var cfg Config

	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", s.path, err)
	}

	return cfg, err
}

func (s *Store) Save(cfg Config) error {
	dir := filepath.Dir(s.path)

	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}

	tmpName := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}

	if _, err := tmp.Write(raw); err != nil {
		return fail(fmt.Errorf("write temp config: %w", err))
	}

	if err := tmp.Chmod(filePerm); err != nil {
		return fail(fmt.Errorf("set config permissions: %w", err))
	}

	if err := tmp.Close(); err != nil {
		return fail(fmt.Errorf("close temp config: %w", err))
	}

	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace config: %w", err)
	}

	return nil
}
