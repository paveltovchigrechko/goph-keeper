package cache

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestStoreLoadMissingAndSaveRoundTrip(t *testing.T) {
	path := DefaultPathForConfig(filepath.Join(t.TempDir(), "config.json"))
	store := NewStore(path)

	// Missing file returns empty cache without error.
	d, err := store.Load()
	if err != nil {
		t.Fatalf("Load missing failed: %v", err)
	}

	if len(d.Secrets) != 0 {
		t.Fatalf("expected empty secrets, got %d", len(d.Secrets))
	}

	t1 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	d.UserID = "user-1"
	d.Apply([]api.Secret{
		{ID: "s2", Type: domain.SecretTypeText, Ciphertext: []byte("ct2"), Version: 1, UpdatedAt: t2},
		{ID: "s1", Type: domain.SecretTypeCredentials, Ciphertext: []byte("ct1"), Version: 1, UpdatedAt: t1},
	})

	if err := store.Save(d); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat cache: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", mode)
		}
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.UserID != "user-1" || !loaded.LastSyncedAt.Equal(t2) {
		t.Fatalf("unexpected cache metadata: %+v", loaded)
	}

	list := loaded.List()
	if len(list) != 2 || list[0].ID != "s1" || list[1].ID != "s2" {
		t.Fatalf("unexpected sorted list: %+v", list)
	}

	// Applying a tombstone removes s1 and advances LastSyncedAt.
	t3 := t2.Add(time.Minute)
	loaded.Apply([]api.Secret{{ID: "s1", Version: 2, UpdatedAt: t3, Deleted: true}})
	if len(loaded.Secrets) != 1 || !loaded.LastSyncedAt.Equal(t3) {
		t.Fatalf("tombstone apply failed: %+v", loaded)
	}

	// Put and Remove helpers.
	loaded.Put(api.Secret{ID: "s3", Type: domain.SecretTypeCard, Ciphertext: []byte("ct3"), Version: 1, UpdatedAt: t3})
	if len(loaded.Secrets) != 2 {
		t.Fatalf("expected 2 secrets after Put, got %d", len(loaded.Secrets))
	}
	loaded.Remove("s3")
	if len(loaded.Secrets) != 1 {
		t.Fatalf("expected 1 secret after Remove, got %d", len(loaded.Secrets))
	}
}

func TestSyncSinceRequiresFullSnapshot(t *testing.T) {
	t1 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)

	var d Data
	d.Put(api.Secret{ID: "s2", UpdatedAt: t2})
	if !d.LastSyncedAt.IsZero() || d.SyncSince() != nil {
		t.Fatalf("Put must not mark sync progress")
	}

	d.ReplaceAll([]api.Secret{{ID: "s1", UpdatedAt: t1}})
	if since := d.SyncSince(); since == nil || !since.Equal(t1) {
		t.Fatalf("expected mark %v after snapshot, got %v", t1, since)
	}

	if _, ok := d.Secrets["s2"]; ok {
		t.Fatalf("ReplaceAll must drop records missing from the snapshot")
	}

	d.Put(api.Secret{ID: "s3", UpdatedAt: t2})
	if since := d.SyncSince(); since == nil || !since.Equal(t1) {
		t.Fatalf("Put must not move snapshot mark, got %v", since)
	}

	// Cache files written before snapshot_complete existed must be fully refreshed.
	path := filepath.Join(t.TempDir(), "cache.json")
	legacy := `{"user_id":"u","last_synced_at":"2026-12-21T10:00:00Z","secrets":{}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed legacy cache: %v", err)
	}

	loaded, err := NewStore(path).Load()
	if err != nil {
		t.Fatalf("load legacy cache failed: %v", err)
	}

	if loaded.SyncSince() != nil {
		t.Fatalf("legacy cache must require a full download")
	}
}
func TestStoreLoadMalformedFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if _, err := NewStore(path).Load(); err == nil {
		t.Fatalf("expected parse error for malformed cache")
	}
}
