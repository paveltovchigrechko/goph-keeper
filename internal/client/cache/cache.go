// Package cache persists an encrypted local copy of synced Gophkeeper secrets
// so the CLI can list and decrypt secrets offline.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
)

const (
	fileName = "cache.json"
	dirPerm  = 0o700
	filePerm = 0o600
)

// Data holds the cached encrypted secrets and sync time for a single user.
type Data struct {
	UserID string `json:"user_id"`
	// LastSyncedAt is used to sync the local secrets with ones stored on the server.
	LastSyncedAt time.Time             `json:"last_synced_at,omitempty"`
	Secrets      map[string]api.Secret `json:"secrets"`
	// SnapshotComplete reports whether Secrets were built from a full server listing.
	// It is flase in older cache files.
	SnapshotComplete bool `json:"snapshot_complete"`
}

// SyncSince returns the boundary for an incremental sync or nil when a full
// doanload is required because the cache doesn't hold a complete snapshot.
func (d *Data) SyncSince() *time.Time {
	if !d.SnapshotComplete || d.LastSyncedAt.IsZero() {
		return nil
	}

	since := d.LastSyncedAt
	return &since
}

// ReplaceAll replaces all cache records with a full server listing.
// Replacing drops secrets deleted on other clients.
func (d *Data) ReplaceAll(records []api.Secret) {
	d.Secrets = make(map[string]api.Secret, len(records))
	d.LastSyncedAt = time.Time{}
	d.Apply(records)
	d.SnapshotComplete = true
}

// Merge applies a batch of record to d.Secrets without advancing d.LastSyncedAt.
func (d *Data) Merge(records []api.Secret) {
	for _, rec := range records {
		if rec.Deleted {
			d.Remove(rec.ID)
			continue
		}
		d.Put(rec)
	}
}

// Apply merges a batch of server records into d, removing deleted marks
// and advancing LastSyncedAt to the newest UpdatedAt timestamp.
func (d *Data) Apply(records []api.Secret) {
	d.Merge(records)
	for _, rec := range records {
		if rec.UpdatedAt.After(d.LastSyncedAt) {
			d.LastSyncedAt = rec.UpdatedAt
		}
	}
}

// Put inserts or updates a single active secret in d.
func (d *Data) Put(rec api.Secret) {
	if d.Secrets == nil {
		d.Secrets = make(map[string]api.Secret)
	}

	d.Secrets[rec.ID] = rec
}

// Remove deletes a secret by ID from d.
func (d *Data) Remove(id string) {
	delete(d.Secrets, id)
}

// List returns all cached secrets ordered by UpdatedAt ascending.
func (d *Data) List() []api.Secret {
	out := make([]api.Secret, 0, len(d.Secrets))
	for _, rec := range d.Secrets {
		out = append(out, rec)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].ID < out[j].ID
		}

		return out[i].UpdatedAt.Before(out[j].UpdatedAt)
	})

	return out
}

// DefaultPathForConfig returns the cache file path alongside configPath.
func DefaultPathForConfig(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), fileName)
}

// Store reads and writes the local ciphertext cache at a fixed path.
type Store struct {
	path string
}

// NewStore constructs a cache Store for path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Load reads the cache file. If the file doesn't exist, it returns an empty Data value.
func (s *Store) Load() (Data, error) {
	raw, err := os.ReadFile(s.path)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Data{Secrets: make(map[string]api.Secret)}, nil
		}

		return Data{}, fmt.Errorf("read cache: %w", err)
	}

	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		return Data{}, fmt.Errorf("parse cache: %w", err)
	}

	if d.Secrets == nil {
		d.Secrets = make(map[string]api.Secret)
	}

	return d, nil
}

// Save atomically writes d to the cache file.
func (s *Store) Save(d Data) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create cache directory: %w", err)
	}

	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("encode cache: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".cache-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache: %w", err)
	}

	tmpName := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}

	if _, err := tmp.Write(raw); err != nil {
		return fail(fmt.Errorf("write temp cache: %w", err))
	}

	if err := tmp.Chmod(filePerm); err != nil {
		return fail(fmt.Errorf("set cache permissions: %w", err))
	}

	if err := tmp.Close(); err != nil {
		return fail(fmt.Errorf("close temp cache: %w", err))
	}

	if err := os.Rename(tmpName, s.path); err != nil {
		return fail(fmt.Errorf("replace cache: %w", err))
	}

	return nil
}
