package secrets

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
)

// MaxCiphertextBytes is the maximum size of a single encrypted secret payload (10 MiB).
const MaxCiphertextBytes = 10 << 20

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Service implements owner-scoped logic over a storage.SecretRepository.
type Service struct {
	repo storage.SecretRepository
}

// NewService constructs a secrets Service backed by repo.
func NewService(repo storage.SecretRepository) *Service {
	return &Service{
		repo: repo,
	}
}

// Create stores a new encrypted secret for ownerID with version 1.
func (s *Service) Create(ctx context.Context, ownerID string, secretType domain.SecretType, ciphertext []byte) (*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	rec := &domain.SecretRecord{
		OwnerID:    ownerID,
		Type:       secretType,
		CipherText: ciphertext,
		Version:    1,
	}

	if err := validateRecord(rec); err != nil {
		return nil, err
	}

	return s.repo.Create(ctx, rec)
}

// Get returns an active secret owned by ownerID.
// Returns domain.ErrNotFound if the secret is missing, deleted, or owned by another user.
func (s *Service) Get(ctx context.Context, ownerID, id string) (*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	if err := validateID(id); err != nil {
		return nil, err
	}

	return s.repo.GetByID(ctx, ownerID, id)
}

// List returns all active secrets owned by ownerID.
func (s *Service) List(ctx context.Context, ownerId string) ([]*domain.SecretRecord, error) {
	if err := validateOwner(ownerId); err != nil {
		return nil, err
	}

	return s.repo.ListByOwner(ctx, ownerId)
}

// ListUpdatedSince returns all secrets owned by ownerID modified after since,
// including deletion marks for applying remote deletions from the client side.
func (s *Service) ListUpdatedSince(ctx context.Context, ownerID string, since time.Time) ([]*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	return s.repo.ListUpdatedSince(ctx, ownerID, since)
}

// Update replaces the type and ciphertext of an owned secret if version matches the stored version.
// Returns domain.ErrConflict on a stale version or domain.ErrNotfound if the secret is not found for ownerID.
func (s *Service) Update(ctx context.Context, ownerID, id string, version int64, secretType domain.SecretType, ciphertext []byte) (*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	if err := validateID(id); err != nil {
		return nil, err
	}

	rec := &domain.SecretRecord{
		ID:         id,
		OwnerID:    ownerID,
		Type:       secretType,
		CipherText: ciphertext,
		Version:    version,
	}

	if err := validateRecord(rec); err != nil {
		return nil, err
	}

	return s.repo.Update(ctx, rec)
}

// Delete deletes an owned secret if expectedVersion matches the stored version.
// Returns domain.ErrConflict on a stale version or domain.ErrNotfound if the secret is not found for ownerID.
func (s *Service) Delete(ctx context.Context, ownerID, id string, expectedVersion int64) error {
	if err := validateOwner(ownerID); err != nil {
		return err
	}

	if err := validateID(id); err != nil {
		return err
	}

	if expectedVersion < 1 {
		return fmt.Errorf("%w: version must be greater or equal to 1", domain.ErrInvalidInput)
	}

	return s.repo.Delete(ctx, ownerID, id, expectedVersion)
}

func validateOwner(ownerID string) error {
	if ownerID == "" {
		return domain.ErrUnauthorized
	}

	return nil
}

func validateID(id string) error {
	if !uuidPattern.MatchString(id) {
		return fmt.Errorf("%w: secret id must be a UUID", domain.ErrInvalidInput)
	}

	return nil
}

func validateRecord(rec *domain.SecretRecord) error {
	if err := rec.Validate(); err != nil {
		return err
	}

	if len(rec.CipherText) > MaxCiphertextBytes {
		return fmt.Errorf("%w: ciphertext exceeds %d bytes", domain.ErrInvalidInput, MaxCiphertextBytes)
	}

	return nil
}
