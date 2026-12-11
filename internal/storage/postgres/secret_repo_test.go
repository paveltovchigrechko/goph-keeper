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

func TestSecretRepoCreateAndValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	db := &fakeDB{
		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if !containsSQL(sql, "INSERT INTO secrets") {
				t.Fatalf("unexpected query: %s", sql)
			}

			return &fakeRow{values: []any{"s1", args[0], args[1], args[2], int64(1), now, false}}
		},
	}

	repo := NewSecretRepo(db)

	// Invalid cases
	if _, err := repo.Create(context.Background(), nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrinvalidInput for nil record, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.SecretRecord{Type: domain.SecretTypeText, CipherText: []byte("x")}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrinvalidInput for empty ownerID, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.SecretRecord{OwnerID: "u1", Type: "bad", CipherText: []byte("x")}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrinvalidInput for invalid type, got %v", err)
	}

	if _, err := repo.Create(context.Background(), &domain.SecretRecord{OwnerID: "u1", Type: domain.SecretTypeText}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty ciphertext, got %v", err)
	}

	// Valid cases
	rec, err := repo.Create(context.Background(), &domain.SecretRecord{
		OwnerID:    "u1",
		Type:       domain.SecretTypeCredentials,
		CipherText: []byte("cipher"),
	})

	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if rec.ID != "s1" || rec.Version != 1 || rec.Type != domain.SecretTypeCredentials {
		t.Fatalf("unexpected created secret: %+v", rec)
	}
}

func TestSecretRepoGetAndList(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	db := &fakeDB{
		queryRowFn: func(_ context.Context, _ string, args ...any) pgx.Row {
			if args[0] == "s1" && args[1] == "u1" {
				return &fakeRow{values: []any{"s1", "u1", "text", []byte("ct"), int64(2), now, false}}
			}

			return &fakeRow{err: pgx.ErrNoRows}
		},
		queryFn: func(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
			if containsSQL(sql, "updated_at > $2") {
				return &fakeRows{
					rows: [][]any{
						{"s2", "u2", "card", []byte(nil), int64(4), now, true},
					},
				}, nil
			}

			return &fakeRows{
				rows: [][]any{
					{"s1", "u1", "text", []byte("ct1"), int64(1), now, false},
					{"s2", "u2", "card", []byte("ct2"), int64(3), now, false},
				},
			}, nil
		},
	}

	repo := NewSecretRepo(db)

	rec, err := repo.GetByID(context.Background(), "u1", "s1")

	if err != nil || rec.ID != "s1" || rec.Version != 2 {
		t.Fatalf("GetByID failed: rec=%+v, err=%v", rec, err)
	}

	if _, err := repo.GetByID(context.Background(), "u1", "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing record, got %v", err)
	}

	list, err := repo.ListByOwner(context.Background(), "u1")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListByOwner failed: len=%d, err=%v", len(list), err)
	}

	synced, err := repo.ListUpdatedSince(context.Background(), "u1", now.Add(-time.Hour))
	if err != nil || len(synced) != 1 || !synced[0].Deleted {
		t.Fatalf("ListUpdatedSince failed: synced=%+v, err=%v", synced, err)
	}
}

func TestSecretRepoUpdateOptimisticConcurrency(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	db := &fakeDB{
		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if containsSQL(sql, "UPDATE secrets") {
				id := args[2].(string)
				ver := args[4].(int64)
				if id == "s1" && ver == 1 {
					return &fakeRow{values: []any{"s1", "u1", "text", []byte("new-ct"), int64(2), now, false}}
				}

				return &fakeRow{err: pgx.ErrNoRows}
			}

			if containsSQL(sql, "SELECT EXISTS") {
				id := args[0].(string)
				return &fakeRow{values: []any{id == "s1"}}
			}

			return &fakeRow{err: pgx.ErrNoRows}
		},
	}

	repo := NewSecretRepo(db)

	// Invalid inputs
	if _, err := repo.Update(context.Background(), nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil record, got %v", err)
	}

	if _, err := repo.Update(context.Background(), &domain.SecretRecord{
		Type:       domain.SecretTypeText,
		CipherText: []byte("ct"),
		Version:    1,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing id/owner_id, got %v", err)
	}

	// Valid case
	updated, err := repo.Update(context.Background(), &domain.SecretRecord{
		ID:         "s1",
		OwnerID:    "u1",
		Type:       domain.SecretTypeText,
		CipherText: []byte("new-ct"),
		Version:    1,
	})

	if err != nil || updated.Version != 2 {
		t.Fatalf("Update failed: updated=%+v, err=%v", updated, err)
	}

	// Version conflict -> ErrConflict
	if _, err := repo.Update(context.Background(), &domain.SecretRecord{
		ID:         "s1",
		OwnerID:    "u1",
		Type:       domain.SecretTypeText,
		CipherText: []byte("stale-ct"),
		Version:    99,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// // Missing record path -> ErrNotFound
	if _, err := repo.Update(context.Background(), &domain.SecretRecord{
		ID:         "missing",
		OwnerID:    "u1",
		Type:       domain.SecretTypeText,
		CipherText: []byte("ct"),
		Version:    1,
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSecretRepoDeleteOptimisticConcurrency(t *testing.T) {
	db := &fakeDB{
		execFn: func(_ context.Context, _ string, args ...any) (pgconn.CommandTag, error) {
			id := args[0].(string)
			ver := args[2].(int64)
			if id == "s1" && ver == 2 {
				return pgconn.NewCommandTag("UPDATE 1"), nil
			}

			return pgconn.NewCommandTag("UPDATE 0"), nil
		},

		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if containsSQL(sql, "SELECT EXISTS") {
				return &fakeRow{values: []any{args[0].(string) == "s1"}}
			}

			return &fakeRow{err: pgx.ErrNoRows}
		},
	}

	repo := NewSecretRepo(db)

	if err := repo.Delete(context.Background(), "u1", "s1", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for version 0, got %v", err)
	}

	if err := repo.Delete(context.Background(), "u1", "s1", 2); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if err := repo.Delete(context.Background(), "u1", "s1", 1); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	if err := repo.Delete(context.Background(), "u1", "missing", 1); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
