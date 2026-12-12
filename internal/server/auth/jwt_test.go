package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestTokenManagerGenerateAndValidate(t *testing.T) {
	if _, err := NewTokenManager([]byte("short"), time.Hour); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short secret, got %v", err)
	}

	tm, err := NewTokenManager([]byte("super-secret-signing-key-32bytes"), 0)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	if tm.ttl != DefaultTokenTTL {
		t.Fatalf("expected default TTL %v, got %v", DefaultTokenTTL, tm.ttl)
	}

	token, err := tm.Generate("user-123")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	gotID, err := tm.Validate(token)
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	if gotID != "user-123" {
		t.Fatalf("expected user-123, got %q", gotID)
	}

	// Wrong secret rejects token.
	other, _ := NewTokenManager([]byte("different-secret-signing-key-32b"), time.Hour)
	if _, err := other.Validate(token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized with wrong secret, got %v", err)
	}

	// Empty or malformed token rejected.
	if _, err := tm.Validate(""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty token, got %v", err)
	}

	if _, err := tm.Validate("not.a.jwt"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for malformedtoken, got %v", err)
	}
}

func TestTokenManagerExpiration(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager([]byte("super-secret-signing-key-32bytes"), time.Minute)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	tm.now = func() time.Time { return now }

	token, err := tm.Generate("user-exp")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Advance clock past TTL.
	tm.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := tm.Validate(token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}
}
