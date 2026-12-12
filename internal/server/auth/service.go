package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

// AuthResult contains the authenticated user and issued JWT access token.
type AuthResult struct {
	Token  string
	UserID string
	Login  string
}

// Service implements user registration, KDF salt lookup, and credential verification.
type Service struct {
	users      storage.UserRepostirory
	tokens     *TokenManager
	bcryptCost int
}

func NewService(users storage.UserRepostirory, tokens *TokenManager) *Service {
	return &Service{
		users:      users,
		tokens:     tokens,
		bcryptCost: bcrypt.DefaultCost,
	}
}

func (s *Service) Register(ctx context.Context, login string, authSecret, kdfSalt []byte) (*AuthResult, error) {
	if err := domain.ValidateLogin(login); err != nil {
		return nil, err
	}

	if len(authSecret) != crypto.KeyLength {
		return nil, fmt.Errorf("%w: auth_secret must be %d bytes", domain.ErrInvalidInput, crypto.KeyLength)
	}

	if len(kdfSalt) < crypto.SaltLength {
		return nil, fmt.Errorf("%w: kdf_salt must be at least %d bytes", domain.ErrInvalidInput, crypto.SaltLength)
	}

	hash, err := bcrypt.GenerateFromPassword(authSecret, s.bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hash auth secret: %w", err)
	}

	created, err := s.users.Create(ctx, &domain.User{
		Login:    login,
		AuthHash: string(hash),
		Salt:     append([]byte(nil), kdfSalt...),
	})
	if err != nil {
		return nil, err
	}

	token, err := s.tokens.Generate(created.ID)
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}

	return &AuthResult{
		Token:  token,
		UserID: created.ID,
		Login:  created.Login,
	}, nil
}

func (s *Service) GetSalt(ctx context.Context, login string) ([]byte, error) {
	if err := domain.ValidateLogin(login); err != nil {
		return nil, err
	}

	user, err := s.users.GetByLogin(ctx, login)
	if err != nil {
		return nil, err
	}

	return append([]byte(nil), user.Salt...), nil
}

func (s *Service) Login(ctx context.Context, login string, authSecret []byte) (*AuthResult, error) {
	if err := domain.ValidateLogin(login); err != nil {
		return nil, err
	}

	if len(authSecret) != crypto.KeyLength {
		return nil, fmt.Errorf("%w: auth_secret must be %d bytes", domain.ErrInvalidInput, crypto.KeyLength)
	}

	user, err := s.users.GetByLogin(ctx, login)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.AuthHash), authSecret); err != nil {
		return nil, domain.ErrUnauthorized
	}

	token, err := s.tokens.Generate(user.ID)
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}

	return &AuthResult{
		Token:  token,
		UserID: user.ID,
		Login:  login,
	}, nil
}
