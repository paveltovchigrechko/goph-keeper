package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

type memUserRepo struct {
	byLogin map[string]*domain.User
	byID    map[string]*domain.User
	nextID  int
}

func newMemUserRepo() *memUserRepo {
	return &memUserRepo{
		byLogin: make(map[string]*domain.User),
		byID:    make(map[string]*domain.User),
	}
}

func (m *memUserRepo) Create(_ context.Context, u *domain.User) (*domain.User, error) {
	if _, exists := m.byLogin[u.Login]; exists {
		return nil, domain.ErrAlreadyExists
	}

	m.nextID++
	cp := *u
	cp.ID = "user-" + string(rune('0'+m.nextID))
	cp.CreatedAt = time.Now()
	cp.Salt = append([]byte(nil), u.Salt...)
	m.byLogin[cp.Login] = &cp
	m.byID[cp.ID] = &cp

	return &cp, nil
}

func (m *memUserRepo) GetByLogin(_ context.Context, login string) (*domain.User, error) {
	u, ok := m.byLogin[login]
	if !ok {
		return nil, domain.ErrNotFound
	}

	cp := *u
	return &cp, nil
}

func (m *memUserRepo) GetByID(_ context.Context, id string) (*domain.User, error) {
	u, ok := m.byID[id]
	if !ok {
		return nil, domain.ErrNotFound
	}

	cp := *u
	return &cp, nil
}

func newTestService(t *testing.T) (*Service, *TokenManager) {
	t.Helper()
	tm, err := NewTokenManager([]byte("test-jwt-secret-key-at-least-16b"), time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	svc := NewService(newMemUserRepo(), tm)
	svc.bcryptCost = bcrypt.DefaultCost

	return svc, tm
}

func TestServiceRegisterSaltAndLogin(t *testing.T) {
	svc, tm := newTestService(t)
	ctx := context.Background()

	salt := bytes.Repeat([]byte{0xAA}, crypto.SaltLength)
	authSecret := bytes.Repeat([]byte{0xBB}, crypto.KeyLength)

	reg, err := svc.Register(ctx, "alice", authSecret, salt)
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	if reg.Login != "alice" || reg.UserID == "" || reg.Token == "" {
		t.Fatalf("unexpected register result: %+v", reg)
	}

	if uid, err := tm.Validate(reg.Token); err != nil || uid != reg.UserID {
		t.Fatalf("registered token invalid: uid=%q err=%v", uid, err)
	}

	// Duplicate registration returns ErrAlreadyExists.
	if _, err := svc.Register(ctx, "alice", authSecret, salt); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// GetSalt returns stored salt.
	gotSalt, err := svc.GetSalt(ctx, "alice")
	if err != nil || !bytes.Equal(gotSalt, salt) {
		t.Fatalf("GetSalt failed: salt=%x, err=%v", gotSalt, err)
	}

	if _, err := svc.GetSalt(ctx, "unknown"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Login with valid sercet succeeds.
	loginRes, err := svc.Login(ctx, "alice", authSecret)
	if err != nil || loginRes.UserID != reg.UserID || loginRes.Token == "" {
		t.Fatalf("Login failed: res=%+v, err=%v", loginRes, err)
	}

	// Wrong secret returns ErrUnauthorized.
	wrongSecret := bytes.Repeat([]byte{0xCC}, crypto.KeyLength)
	if _, err := svc.Login(ctx, "alice", wrongSecret); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong secret, got %v", err)
	}

	// Non-existent user returns ErrUnauthorized, not ErrNotFound.
	if _, err := svc.Login(ctx, "nobody", authSecret); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-existent user, got %v", err)
	}
}

func TestServiceValidation(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	validSecret := bytes.Repeat([]byte{0x11}, crypto.KeyLength)
	validSalt := bytes.Repeat([]byte{0x22}, crypto.SaltLength)

	// Short login in Register
	if _, err := svc.Register(ctx, "a", validSecret, validSalt); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short login, got %v", err)
	}
	// Short secret in Register
	if _, err := svc.Register(ctx, "alice", []byte("short"), validSalt); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short auth_secret, got %v", err)
	}
	// Short salt in Register
	if _, err := svc.Register(ctx, "alice", validSecret, []byte("short")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short auth_secret, got %v", err)
	}
	// Short login in GetSalt
	if _, err := svc.GetSalt(ctx, "a"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short auth_secret, got %v", err)
	}
	// Short login in Login
	if _, err := svc.Login(ctx, "a", validSecret); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short auth_secret, got %v", err)
	}
	// Short secret in Login
	if _, err := svc.Login(ctx, "a", []byte("short")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short auth_secret, got %v", err)
	}
}
