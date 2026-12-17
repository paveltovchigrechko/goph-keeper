package domain

import (
	"fmt"
	"strings"
	"time"
)

const (
	// MinLoginLength is the minimum allowed character length for a user login.
	MinLoginLength = 3
	// MaxLoginLength is the maximum allowed character length for a user login.
	MaxLoginLength = 64
)

// User represents a registered GophKeeper account on the server.
// The server stores only the bcrypt hash of the client-derived authentication secret
// and the per-user KDF salt.
type User struct {
	ID        string    `json:"id"`
	Login     string    `json:"login"`
	AuthHash  string    `json:"-"`
	Salt      []byte    `json:"salt"`
	CreatedAt time.Time `json:"created_at"`
}

// ValidateLogin checks whether a user login meets length and whitespace constraints.
func ValidateLogin(login string) error {
	trimmed := strings.TrimSpace(login)
	if trimmed != login || len(trimmed) < MinLoginLength || len(trimmed) > MaxLoginLength {
		return fmt.Errorf("%w: login must be %d-%d characters without leading or trailing whitespace", ErrInvalidInput, MinLoginLength, MaxLoginLength)
	}

	if strings.ContainsAny(login, " \t\r\n") {
		return fmt.Errorf("%w: login must not contain whitespace", ErrInvalidInput)
	}
	return nil
}
