package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadMissingFileReturnsErrNotFound(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "config.json"))
	if _, err := store.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expectred ErrNotFound, got %v", err)
	}
}

func TestSaveLoadRoundTripCreateDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", ".gophkeeper", "config.json")
	store := NewStore(path)

	want := Config{
		ServerURL:     "https://example.com:8443",
		Login:         "alice",
		UserID:        "user-1",
		Token:         "jwt-token",
		EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if got.ServerURL != want.ServerURL || got.Login != want.Login || got.UserID != want.UserID || got.Token != want.Token ||
		string(got.EncryptionKey) != string(want.EncryptionKey) {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}

	if !got.LoggenIn() {
		t.Fatalf("expected LoggedIn to be true when token is set")
	}

	if (Config{}).LoggenIn() {
		t.Fatalf("expected empty config to be logged out")
	}

	if store.Path() != path {
		t.Fatalf("Path mismatch: %s", store.Path())
	}
}

func TestSaveRestrictsPermissionsEvenWhenReplacingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions are not enforced on Windows")
	}

	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	if err := NewStore(path).Save(Config{Token: "secret"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", mode)
	}
}

func TestMalformedFileFailes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "congif.json")
	if err := os.WriteFile(path, []byte("{not json}"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	_, err := NewStore(path).Load()
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected parse error, got %v", err)
	}
}

func TestSaveFailsWhenDirectoryIsAFile(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	if err := NewStore(filepath.Join(blocker, "config.json")).Save(Config{}); err == nil {
		t.Fatalf("expected error when parent path is a regular file")
	}
}

func TestDefaultPathUnderHomeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	path, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath failed: %v", err)
	}

	want := filepath.Join(home, ".gophkeeper", "config.json")
	if path != want {
		t.Fatalf("expected %s, got %s", want, path)
	}

	if !strings.HasSuffix(path, filepath.Join(".gophkeeper", "config.json")) {
		t.Fatalf("unexpected default path: %s", path)
	}
}
