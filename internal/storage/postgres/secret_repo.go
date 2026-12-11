package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
)

type SecretRepo struct {
	db DB
}

var _ storage.SecretRepository = (*SecretRepo)(nil)

func NewSecretRepo(db DB) *SecretRepo {
	return &SecretRepo{db: db}
}

func (r *SecretRepo) Create(ctx context.Context, record *domain.SecretRecord) (*domain.SecretRecord, error) {
	if record == nil {
		return nil, fmt.Errorf("%w: secret record is required", domain.ErrInvalidInput)
	}

	if record.OwnerID == "" {
		return nil, fmt.Errorf("%w: owner_id is required", domain.ErrInvalidInput)
	}

	if !record.Type.IsValid() {
		return nil, fmt.Errorf("%w: invalid secret type %q", domain.ErrInvalidInput, record.Type)
	}

	if len(record.CipherText) == 0 {
		return nil, fmt.Errorf("%w: cophertext is required", domain.ErrInvalidInput)
	}

	const query = `
		INSERT INTO secrets (owner_id, type, ciphertext, version)
		VALUES ($1::uuid, $2, $3, 1)
		RETURNING id::text, owner_id::text, type, ciphertext, version, updated_at, deleted`

	return scanSecretRow(r.db.QueryRow(ctx, query, record.OwnerID, string(record.Type), record.CipherText))
}

func (r *SecretRepo) GetByID(ctx context.Context, ownerID, id string) (*domain.SecretRecord, error) {
	const query = `
		SELECT id::text, owner_id::text, type, ciphertext, version, updated_at, deleted
		FROM secrets
		WHERE id = $1::uuid AND owner_id = $2::uuid AND deleted = FALSE`

	rec, err := scanSecretRow(r.db.QueryRow(ctx, query, id, ownerID))

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}

		return nil, fmt.Errorf("get secret by id: %w", err)
	}

	return rec, nil
}

func (r *SecretRepo) ListByOwner(ctx context.Context, ownerID string) ([]*domain.SecretRecord, error) {
	const query = `
		SELECT id::text, owner_id::text, type, ciphertext, version, updated_at, deleted
		FROM secrets
		WHERE owner_id = $1::uuid AND deleted = FALSE
		ORDER BY updated_at ASC`

	rows, err := r.db.Query(ctx, query, ownerID)

	if err != nil {
		return nil, fmt.Errorf("list secrets by owner: %w", err)
	}
	defer rows.Close()

	return collectSecrets(rows)
}

func (r *SecretRepo) ListUpdatedSince(ctx context.Context, ownerID string, since time.Time) ([]*domain.SecretRecord, error) {
	const query = `
		SELECT id::text, owner_id::text, type, ciphertext, version, updated_at, deleted
		FROM secrets
		WHERE owner_id = $1::uuid AND updated_at > $2
		ORDER BY updated_at ASC`

	rows, err := r.db.Query(ctx, query, ownerID, since)

	if err != nil {
		return nil, fmt.Errorf("list secrets updated since: %w", err)
	}
	defer rows.Close()

	return collectSecrets(rows)
}

func (r *SecretRepo) Update(ctx context.Context, record *domain.SecretRecord) (*domain.SecretRecord, error) {
	if record == nil {
		return nil, fmt.Errorf("%w: secret record is required", domain.ErrInvalidInput)
	}

	if err := record.Validate(); err != nil {
		return nil, err
	}

	if record.ID == "" || record.OwnerID == "" {
		return nil, fmt.Errorf("%w: id and owner_id are required", domain.ErrInvalidInput)
	}

	const query = `
		UPDATE secrets
		SET type = $1, ciphertext = $2, version = version + 1, updated_at = NOW()
		WHERE id = $3::uuid AND owner_id = $4::uuid AND version = $5 AND deleted = FALSE
		RETURNING id::text, owner_id::text, type, ciphertext, version, updated_at, deleted`

	updated, err := scanSecretRow(r.db.QueryRow(
		ctx,
		query,
		string(record.Type),
		record.CipherText,
		record.ID,
		record.OwnerID,
		record.Version,
	))

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, r.conflictOrNotFound(ctx, record.OwnerID, record.ID)
		}

		return nil, fmt.Errorf("update secret: %w", err)
	}

	return updated, nil
}

func (r *SecretRepo) Delete(ctx context.Context, ownerID, id string, expectedVersion int64) error {
	if expectedVersion < 1 {
		return fmt.Errorf("%w: expected version must be greater or equal to 1", domain.ErrInvalidInput)
	}

	const query = `
		UPDATE secrets
		SET deleted = TRUE, ciphertext = NULL, version = version + 1, updated_at = NOW()
		WHERE id = $1::uuid AND owner_id = $2::uuid AND version = $3 AND deleted = FALSE`

	tag, err := r.db.Exec(ctx, query, id, ownerID, expectedVersion)
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return r.conflictOrNotFound(ctx, ownerID, id)
	}

	return nil
}

func (r *SecretRepo) conflictOrNotFound(ctx context.Context, ownerID, id string) error {
	var exists bool

	err := r.db.QueryRow(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM secrets WHERE id = $1::uuid AND owner_id = $2::uuid AND deleted = FALSE)`,
		id,
		ownerID,
	).Scan(&exists)

	if err != nil {
		return fmt.Errorf("check secret existence: %w", err)
	}

	if exists {
		return domain.ErrConflict
	}

	return domain.ErrNotFound
}

func scanSecretRow(row pgx.Row) (*domain.SecretRecord, error) {
	var rec domain.SecretRecord
	var secretType string

	if err := row.Scan(
		&rec.ID,
		&rec.OwnerID,
		&secretType,
		&rec.CipherText,
		&rec.Version,
		&rec.UpdatedAt,
		&rec.Deleted,
	); err != nil {
		return nil, err
	}

	rec.Type = domain.SecretType(secretType)
	return &rec, nil
}

func collectSecrets(rows pgx.Rows) ([]*domain.SecretRecord, error) {
	var secrets []*domain.SecretRecord

	for rows.Next() {
		rec, err := scanSecretRow(rows)

		if err != nil {
			return nil, fmt.Errorf("scan secrets row: %w", err)
		}

		secrets = append(secrets, rec)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate secret rows: %w", err)
	}

	return secrets, nil
}
