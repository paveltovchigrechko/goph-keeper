package secrets

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestCreateValidation(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	tests := []struct {
		name       string
		owner      string
		secretType domain.SecretType
		ciphertext []byte
		want       error
	}{
		{name: "epmty owner", owner: "", secretType: domain.SecretTypeText, ciphertext: []byte("ct"), want: domain.ErrUnauthorized},
		{name: "invalid type", owner: "alice", secretType: "otp", ciphertext: []byte("ct"), want: domain.ErrInvalidInput},
		{name: "empty ciphertext", owner: "alice", secretType: domain.SecretTypeText, ciphertext: nil, want: domain.ErrInvalidInput},
		{name: "oversized ciphertext", owner: "alice", secretType: domain.SecretTypeText, ciphertext: make([]byte, MaxCiphertextBytes+1), want: domain.ErrInvalidInput},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := svc.Create(ctx, test.owner, test.secretType, test.ciphertext); !errors.Is(err, test.want) {
				t.Fatalf("expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestCreateAndGetOwnerIsolation(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	rec, err := svc.Create(ctx, "alice", domain.SecretTypeCredentials, []byte("ct-1"))
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if rec.ID == "" || rec.Version != 1 || rec.OwnerID != "alice" {
		t.Fatalf("unexpected created record: %+v", rec)
	}

	got, err := svc.Get(ctx, "alice", rec.ID)
	if err != nil || !bytes.Equal(got.CipherText, []byte("ct-1")) {
		t.Fatalf("owner Get failed: rec=%+v, err=%v", rec, err)
	}

	if _, err := svc.Get(ctx, "bob", rec.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for other owner, got %v", err)
	}

}

func TestListAndSync(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	a, err := svc.Create(ctx, "alice", domain.SecretTypeText, []byte("a1"))
	if err != nil {
		t.Fatalf("Create a failed: %v", err)
	}

	b, err := svc.Create(ctx, "alice", domain.SecretTypeText, []byte("b1"))
	if err != nil {
		t.Fatalf("Create b failed: %v", err)
	}

	if _, err := svc.Create(ctx, "bob", domain.SecretTypeText, []byte("bob-secret")); err != nil {
		t.Fatalf("Create bob failed: %v", err)
	}

	list, err := svc.List(ctx, "alice")
	if err != nil || len(list) != 2 {
		t.Fatalf("List alice: len=%d err=%v", len(list), err)
	}

	// Checkpoint; only later changes should be returned.
	checkpoint := b.UpdatedAt
	if _, err := svc.Update(ctx, "alice", a.ID, 1, domain.SecretTypeText, []byte("a2")); err != nil {
		t.Fatalf("Update a failed: %v", err)
	}

	changed, err := svc.ListUpdatedSince(ctx, "alice", checkpoint)
	if err != nil || len(changed) != 1 || changed[0].ID != a.ID {
		t.Fatalf("ListUpdateSince: changed=%+v err=%v", changed, err)
	}

	// Deleting b hides it from the active list, but keeps a mark for sync clients.
	if err := svc.Delete(ctx, "alice", b.ID, 1); err != nil {
		t.Fatalf("Delete b failed: %v", err)
	}

	list, err = svc.List(ctx, "alice")
	if err != nil || len(list) != 1 {
		t.Fatalf("List after delete: len=%d, err=%v", len(list), err)
	}

	all, err := svc.ListUpdatedSince(ctx, "alice", time.Time{})
	if err != nil || len(all) != 2 {
		t.Fatalf("ListUpdatedSince aero time: len=%d, err=%v", len(list), err)
	}

	var marks int
	for _, rec := range all {
		if rec.Deleted {
			marks++
			if rec.ID != b.ID || rec.CipherText != nil {
				t.Fatalf("unexpected mark: %+v", rec)
			}
		}
	}

	if marks != 1 {
		t.Fatalf("expected 1 mark, got %d", marks)
	}
}

func TestUpdateOptimisticConcurrency(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	rec, err := svc.Create(ctx, "alice", domain.SecretTypeText, []byte("v1"))
	if err != nil {
		t.Fatalf("Created failed: %v", err)
	}

	updated, err := svc.Update(ctx, "alice", rec.ID, 1, domain.SecretTypeText, []byte("v2"))
	if err != nil || updated.Version != 2 || !bytes.Equal(updated.CipherText, []byte("v2")) {
		t.Fatalf("Update failed: rec=%+v, err=%v", updated, err)
	}

	if _, err := svc.Update(ctx, "alice", rec.ID, 1, domain.SecretTypeText, []byte("stale")); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for stale version, got %v", err)
	}

	if _, err := svc.Update(ctx, "bob", rec.ID, 2, domain.SecretTypeText, []byte("x")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for other owner, got %v", err)
	}

	if _, err := svc.Update(ctx, "alice", "not-a-uuid", 2, domain.SecretTypeText, []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad id, got %v", err)
	}

	if _, err := svc.Update(ctx, "alice", rec.ID, 0, domain.SecretTypeText, []byte("stale")); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for stale version, got %v", err)
	}

	if _, err := svc.Update(ctx, "alice", rec.ID, 2, domain.SecretTypeText, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for stale version, got %v", err)
	}
}

func TestDeleteMark(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	rec, err := svc.Create(ctx, "alice", domain.SecretTypeText, []byte("ct"))
	if err != nil {
		t.Fatalf("Created failed: %v", err)
	}

	if err := svc.Delete(ctx, "alice", rec.ID, 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for version 0, got %v", err)
	}

	if err := svc.Delete(ctx, "alice", rec.ID, 5); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for stale version, got %v", err)
	}

	if err := svc.Delete(ctx, "bob", rec.ID, 1); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for other owner, got %v", err)
	}

	if err := svc.Delete(ctx, "alice", "bad-id", 1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad id, got %v", err)
	}

	if err := svc.Delete(ctx, "alice", rec.ID, 1); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if _, err := svc.Get(ctx, "alice", rec.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrnotFound after delete, got %v", err)
	}

	if err := svc.Delete(ctx, "alice", rec.ID, 2); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
}

func TestGetValidation(t *testing.T) {
	svc := NewService(newFakeRepo())
	ctx := context.Background()

	if _, err := svc.Get(ctx, "", "00000000-0000-4000-8000-000000000001"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty owner, got %v", err)
	}

	if _, err := svc.Get(ctx, "alice", "bad"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad id, got %v", err)
	}

	if _, err := svc.List(ctx, ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for List with empty owner, got %v", err)
	}

	if _, err := svc.ListUpdatedSince(ctx, "", time.Time{}); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for ListUpdatedSince with empty owner, got %v", err)
	}

	if err := svc.Delete(ctx, "", "00000000-0000-4000-8000-000000000001", 1); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for DElete with empty owner, got %v", err)
	}
}
