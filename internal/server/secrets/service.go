package secrets

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
)

const MaxCiphertextBytes = 10 << 20

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type Service struct {
	repo storage.SecretRepository
}

func NewService(repo storage.SecretRepository) *Service {
	return &Service{
		repo: repo,
	}
}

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

func (s *Service) Get(ctx context.Context, ownerID, id string) (*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	if err := validateID(id); err != nil {
		return nil, err
	}

	return s.repo.GetByID(ctx, ownerID, id)
}

func (s *Service) List(ctx context.Context, ownerId string) ([]*domain.SecretRecord, error) {
	if err := validateOwner(ownerId); err != nil {
		return nil, err
	}

	return s.repo.ListByOwner(ctx, ownerId)
}

func (s *Service) ListUpdatedSince(ctx context.Context, ownerID string, since time.Time) ([]*domain.SecretRecord, error) {
	if err := validateOwner(ownerID); err != nil {
		return nil, err
	}

	return s.repo.ListUpdatedSince(ctx, ownerID, since)
}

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
