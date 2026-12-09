package domain

import (
	"fmt"
	"strings"
	"time"
)

const (
	MinLoginLength = 3
	MaxLoginLength = 64
)

type User struct {
	ID        string    `json:"id"`
	Login     string    `json:"login"`
	AuthHash  string    `json:"-"`
	Salt      []byte    `json:"salt"`
	CreatedAt time.Time `json:"created_at"`
}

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
