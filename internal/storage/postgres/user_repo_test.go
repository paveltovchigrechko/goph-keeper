package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestUserRepoCreate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	salt := []byte("0123456789abcdef")

	db := &fakeDB{
		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if !containsSQL(sql, "INSERT INTO users") {
				t.Fatalf("unexpected query: %s", sql)
			}

			return &fakeRow{values: []any{"11111111-1111-1111-1111-111111111111", args[0], args[1], args[2], now}}
		},
	}

	repo := NewUserRepo(db)

	created, err := repo.Create(context.Background(), &domain.User{
		Login:    "alice",
		AuthHash: "bcrypt-hash",
		Salt:     salt,
	})

	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if created.ID != "11111111-1111-1111-1111-111111111111" || created.Login != "alice" {
		t.Fatalf("unexpected created user: %+v", created)
	}
}

func TestUserRepoCreateDuplicateAndValidation(t *testing.T) {
	salt := []byte("0123456789abcdef")

	db := &fakeDB{
		queryRowFn: func(_ context.Context, _ string, _ ...any) pgx.Row {
			return &fakeRow{err: &pgconn.PgError{Code: pgUniqueViolationCode}}
		},
	}

	repo := NewUserRepo(db)

	if _, err := repo.Create(context.Background(), nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil user, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.User{Login: "a", AuthHash: "h", Salt: salt}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short login, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.User{Login: "alice", AuthHash: "", Salt: salt}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty auth hash, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.User{
		Login:    "alice",
		AuthHash: "bcrypt-hash",
		Salt:     salt,
	}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreaadyExists, got %v", err)
	}
}

func TestUserRepoGetByLoginAndID(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	salt := []byte("0123456789abcdef")

	db := &fakeDB{
		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if containsSQL(sql, "WHERE login = $1") && args[0] == "alice" {
				return &fakeRow{values: []any{"11111111-1111-1111-1111-111111111111", "alice", "hash", salt, now}}
			}

			if containsSQL(sql, "WHERE id = $1::uuid") && args[0] == "11111111-1111-1111-1111-111111111111" {
				return &fakeRow{values: []any{"11111111-1111-1111-1111-111111111111", "alice", "hash", salt, now}}
			}

			return &fakeRow{err: pgx.ErrNoRows}
		},
	}

	repo := NewUserRepo(db)

	u, err := repo.GetByLogin(context.Background(), "alice")

	if err != nil || u.Login != "alice" {
		t.Fatalf("GetByLogin failed: user=%+v, err=%v", u, err)
	}

	if _, err := repo.GetByLogin(context.Background(), "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	uByID, err := repo.GetByID(context.Background(), "11111111-1111-1111-1111-111111111111")
	if err != nil || uByID.ID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("GetByID failed: user=%+v, err=%v", uByID, err)
	}

	if _, err := repo.GetByID(context.Background(), "00000000-0000-0000-0000-000000000000"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
