package server

import (
	"fmt"
	"os"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
)

// DefaultAddr is the default TCP address for the GophKeeper server
const DefaultAddr = ":8443"

// Config holds runtime configuration for the GophKeeper HTTP/TLS server.
type Config struct {
	Addr        string
	DatabaseDSN string
	JWTSecret   string
	TokenTTL    time.Duration
	TLSCertFile string
	TLSKeyFile  string
}

// LoadConfigFromEnv populates a Config from environment variables with some sensible defaults.
func LoadConfigFromEnv() (Config, error) {
	cfg := Config{
		Addr:        envOrDefault("GOPHKEEPER_ADDR", DefaultAddr),
		DatabaseDSN: os.Getenv("GOPHKEEPER_DATABASE_DSN"),
		JWTSecret:   os.Getenv("GOPHKEEPER_JWT_SECRET"),
		TokenTTL:    auth.DefaultTokenTTL,
		TLSCertFile: os.Getenv("GOPHKEEPER_TLS_CERT"),
		TLSKeyFile:  os.Getenv("GOPHKEEPER_TLS_KEY"),
	}

	if rawTTL := os.Getenv("GOPHKEEPER_TOKEN_TTL"); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil {
			return Config{}, fmt.Errorf("parse GOPHKEEPER_TOKEN_TTL: %w", err)
		}

		cfg.TokenTTL = d
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks that required configuration fields are present and consistent.
func (c Config) Validate() error {
	if c.Addr == "" {
		return fmt.Errorf("server address is required")
	}

	if c.DatabaseDSN == "" {
		return fmt.Errorf("GOPHKEEPER_DATABASE_DSN is required")
	}

	if len(c.JWTSecret) < 16 {
		return fmt.Errorf("GOPHKEEPER_JWT_SECRET must be at least 16 bytes")
	}

	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("both GOPHKEEPER_TLS_CERT and GOPHKEEPER_TLS_KEY must be set to enable TLS")
	}

	return nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}

	return fallback
}
