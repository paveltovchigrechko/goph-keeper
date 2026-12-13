package secrets

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage"
)

var _ storage.SecretRepository = (*fakeRepo)(nil)

type fakeRepo struct {
	records map[string]*domain.SecretRecord
	seq     int
	tick    int
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{records: make(map[string]*domain.SecretRecord)}
}

func (f *fakeRepo) stamp() time.Time {
	f.tick++
	return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC).Add(time.Duration(f.tick) * time.Second)
}

func cloneRecord(r *domain.SecretRecord) *domain.SecretRecord {
	cp := *r
	cp.CipherText = append([]byte(nil), r.CipherText...)
	return &cp
}

func (f *fakeRepo) Create(_ context.Context, rec *domain.SecretRecord) (*domain.SecretRecord, error) {
	f.seq++
	stored := cloneRecord(rec)
	stored.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", f.seq)
	stored.Version = 1
	stored.UpdatedAt = f.stamp()
	stored.Deleted = false
	f.records[stored.ID] = stored

	return cloneRecord(stored), nil
}

func (f *fakeRepo) activeOwned(ownerID, id string) (*domain.SecretRecord, error) {
	rec, ok := f.records[id]
	if !ok || rec.OwnerID != ownerID || rec.Deleted {
		return nil, domain.ErrNotFound
	}

	return rec, nil
}

func (f *fakeRepo) GetByID(_ context.Context, ownerID, id string) (*domain.SecretRecord, error) {
	rec, err := f.activeOwned(ownerID, id)
	if err != nil {
		return nil, err
	}

	return cloneRecord(rec), nil
}

func (f *fakeRepo) ListByOwner(_ context.Context, ownerID string) ([]*domain.SecretRecord, error) {
	var out []*domain.SecretRecord

	for _, rec := range f.records {
		if rec.OwnerID == ownerID && !rec.Deleted {
			out = append(out, cloneRecord(rec))
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.Before(out[j].UpdatedAt) })

	return out, nil
}

func (f *fakeRepo) ListUpdatedSince(_ context.Context, ownerID string, since time.Time) ([]*domain.SecretRecord, error) {
	var out []*domain.SecretRecord

	for _, rec := range f.records {
		if rec.OwnerID == ownerID && rec.UpdatedAt.After(since) {
			out = append(out, cloneRecord(rec))
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.Before(out[i].UpdatedAt) })

	return out, nil
}

func (f *fakeRepo) Update(_ context.Context, rec *domain.SecretRecord) (*domain.SecretRecord, error) {
	cur, err := f.activeOwned(rec.OwnerID, rec.ID)
	if err != nil {
		return nil, err
	}

	if cur.Version != rec.Version {
		return nil, domain.ErrConflict
	}

	cur.Type = rec.Type
	cur.CipherText = append([]byte(nil), rec.CipherText...)
	cur.Version++
	cur.UpdatedAt = f.stamp()

	return cloneRecord(cur), nil
}

func (f *fakeRepo) Delete(_ context.Context, ownerID, id string, expectedVersion int64) error {
	cur, err := f.activeOwned(ownerID, id)
	if err != nil {
		return err
	}

	if cur.Version != expectedVersion {
		return domain.ErrConflict
	}

	cur.Deleted = true
	cur.CipherText = nil
	cur.Version++
	cur.UpdatedAt = f.stamp()

	return nil
}
