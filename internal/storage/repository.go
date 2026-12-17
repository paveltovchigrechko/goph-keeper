package storage

import (
	"context"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

type UserRepostirory interface {
	Create(ctx context.Context, user *domain.User) (*domain.User, error)
	GetByLogin(ctx context.Context, login string) (*domain.User, error)
	GetByID(ctx context.Context, id string) (*domain.User, error)
}

type SecretRepository interface {
	Create(ctx context.Context, record *domain.SecretRecord) (*domain.SecretRecord, error)
	GetByID(ctx context.Context, ownerID, id string) (*domain.SecretRecord, error)
	ListByOwner(ctx context.Context, ownerID string) ([]*domain.SecretRecord, error)
	ListUpdatedSince(ctx context.Context, ownerID string, since time.Time) ([]*domain.SecretRecord, error)
	Update(ctx context.Context, record *domain.SecretRecord) (*domain.SecretRecord, error)
	Delete(ctx context.Context, ownerID, id string, expectedVersion int64) error
}
