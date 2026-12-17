package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
)

const pgUniqueViolationCode = "23505"

// UserRepo implements storage.UserRepository interface.
type UserRepo struct {
	db DB
}

var _ storage.UserRepostirory = (*UserRepo)(nil)

// NewUserRepo constructs a PostgreSQL UserRepo.
func NewUserRepo(db DB) *UserRepo {
	return &UserRepo{db: db}
}

// Create inserts a new user record and returns the created user.
// Returns domain.ErrAlreadyExists when the login is not unique.
func (r *UserRepo) Create(ctx context.Context, user *domain.User) (*domain.User, error) {
	if user == nil {
		return nil, fmt.Errorf("%w: user is required", domain.ErrInvalidInput)
	}

	if err := domain.ValidateLogin(user.Login); err != nil {
		return nil, err
	}

	if user.AuthHash == "" || len(user.Salt) == 0 {
		return nil, fmt.Errorf("%w: auth hash and kdf salt are required", domain.ErrInvalidInput)
	}

	const query = `
		INSERT INTO users (login, auth_hash, kdf_salt)
		VALUES ($1, $2, $3)
		RETURNING id::text, login, auth_hash, kdf_salt, created_at`

	created := &domain.User{}

	err := r.db.QueryRow(ctx, query, user.Login, user.AuthHash, user.Salt).Scan(
		&created.ID,
		&created.Login,
		&created.AuthHash,
		&created.Salt,
		&created.CreatedAt,
	)

	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolationCode {
			return nil, domain.ErrAlreadyExists
		}
		return nil, fmt.Errorf("create user: %w", err)
	}

	return created, nil
}

// GetByLogin fetches a user by unique login.
// Returns domain.ErrNotFound when no matching user exists.
func (r *UserRepo) GetByLogin(ctx context.Context, login string) (*domain.User, error) {
	const query = `
		SELECT id::text, login, auth_hash, kdf_salt, created_at
		FROM users
		WHERE login = $1`

	u := &domain.User{}

	err := r.db.QueryRow(ctx, query, login).Scan(
		&u.ID,
		&u.Login,
		&u.AuthHash,
		&u.Salt,
		&u.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get user by login: %w", err)
	}

	return u, nil
}

// GetbyID fetches a user by unique identifier.
// Returns domain.ErrNotFound when no matching user exists.
func (r *UserRepo) GetByID(ctx context.Context, id string) (*domain.User, error) {
	const query = `
		SELECT id::text, login, auth_hash, kdf_salt, created_at
		FROM users
		WHERE id = $1::uuid`

	u := &domain.User{}

	err := r.db.QueryRow(ctx, query, id).Scan(
		&u.ID,
		&u.Login,
		&u.AuthHash,
		&u.Salt,
		&u.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get user by id: %w", err)
	}

	return u, nil
}
