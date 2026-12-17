package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMigrateAppliesPendingMigration(t *testing.T) {
	var recordedVersion string
	tx := &fakeTx{
		execFn: func(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			if containsSQL(sql, "INSERT INTO schema_migrations") && len(args) == 1 {
				recordedVersion = args[0].(string)
			}

			return pgconn.NewCommandTag("OK"), nil
		},
	}

	db := &fakeDB{
		queryRowFn: func(_ context.Context, sql string, args ...any) pgx.Row {
			if containsSQL(sql, "SELECT EXISTS") {
				return &fakeRow{values: []any{false}}
			}

			return &fakeRow{err: pgx.ErrNoRows}
		},
		beginFn: func(context.Context) (pgx.Tx, error) {
			return tx, nil
		},
	}

	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}

	if !tx.committed {
		t.Fatalf("expected migration transaction to be committed")
	}

	if recordedVersion != "001_init.sql" {
		t.Fatalf("expected recorded migration 001_init.sql, got %q", recordedVersion)
	}
}
func TestMigrateSkipsAlreadyAppliedMigration(t *testing.T) {
	beginCalled := false
	db := &fakeDB{
		queryRowFn: func(_ context.Context, _ string, _ ...any) pgx.Row {
			return &fakeRow{values: []any{true}}
		},
		beginFn: func(context.Context) (pgx.Tx, error) {
			beginCalled = true
			return &fakeTx{}, nil
		},
	}

	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}

	if beginCalled {
		t.Fatalf("did not expected transaction to begin for alreaady-applied migration")
	}
}

func TestMigrateRollsBackOnSQLFailure(t *testing.T) {
	tx := &fakeTx{
		execFn: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, errors.New("syntax error")
		},
	}

	db := &fakeDB{
		queryRowFn: func(_ context.Context, _ string, _ ...any) pgx.Row {
			return &fakeRow{values: []any{false}}
		},
		beginFn: func(context.Context) (pgx.Tx, error) {
			return tx, nil
		},
	}

	if err := Migrate(context.Background(), db); err == nil {
		t.Fatalf("expected error from Migrate, got nil")
	}

	if !tx.rolledBack || tx.committed {
		t.Fatalf("expected transaction rollback, got committed=%v, rolledBack=%v", tx.committed, tx.rolledBack)
	}
}

func TestNewPoolEmptyDSN(t *testing.T) {
	if _, err := NewPool(context.Background(), ""); err == nil {
		t.Fatalf("expected error for empty DSN")
	}
}
