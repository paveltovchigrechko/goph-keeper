package crypto

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestGenerateSalt(t *testing.T) {
	salt1, err := GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt failed: %v", err)
	}

	if len(salt1) != SaltLength {
		t.Fatalf("expected salt length %d, got %d", SaltLength, len(salt1))
	}

	salt2, err := GenerateSalt()
	if err != nil {
		t.Fatalf("second GenerateSalt failed: %v", err)
	}

	if bytes.Equal(salt1, salt2) {
		t.Fatalf("expected two generated salts to differ")
	}

	if _, err := generateSaltFrom(errReader{}); err == nil {
		t.Fatalf("expected error from failing reader")
	}
}

func TestDeriveKeys(t *testing.T) {
	salt := []byte("0123456789abcdef")

	keys1, err := DeriveKeys("correct-horse-battery-staple", salt)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}

	if len(keys1.AuthSecret) != KeyLength {
		t.Fatalf("expected AuthSecret length %d, got %d", KeyLength, len(keys1.AuthSecret))
	}

	if len(keys1.EncryptionKey) != KeyLength {
		t.Fatalf("expected EncryptionKey length %d, got %d", KeyLength, len(keys1.EncryptionKey))
	}

	if bytes.Equal(keys1.AuthSecret, keys1.EncryptionKey) {
		t.Fatalf("AuthSecret and EncryptionKey must be domain-separated and distinct")
	}

	// Deterministic for same password + salt.
	keys2, err := DeriveKeys("correct-horse-battery-staple", salt)
	if err != nil {
		t.Fatalf("second DeriveKeys failed: %v", err)
	}

	if !bytes.Equal(keys1.AuthSecret, keys2.AuthSecret) || !bytes.Equal(keys1.EncryptionKey, keys2.EncryptionKey) {
		t.Fatalf("DeriveKeys must be deterministic for identical inputs")
	}

	// Different password produces different keys.
	keysDiffPass, err := DeriveKeys("another-password", salt)
	if err != nil {
		t.Fatalf("DeriveKeys with different password failed: %v", err)
	}

	if bytes.Equal(keys1.AuthSecret, keysDiffPass.AuthSecret) || bytes.Equal(keys1.EncryptionKey, keysDiffPass.EncryptionKey) {
		t.Fatalf("different passwords must derive different keys")
	}

	// Different salt produces different keys.
	otherSalt := []byte("fedcba9876543210")
	keysDiffSalt, err := DeriveKeys("correct-horse-battery-staple", otherSalt)
	if err != nil {
		t.Fatalf("DeriveKeys with different salt failed: %v", err)
	}

	if bytes.Equal(keys1.AuthSecret, keysDiffSalt.AuthSecret) || bytes.Equal(keys1.EncryptionKey, keysDiffSalt.EncryptionKey) {
		t.Fatalf("different salts must derive different keys")
	}
}

func TestDeriveKeysValidation(t *testing.T) {
	salt := []byte("0123456789abcdef")

	if _, err := DeriveKeys("", salt); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected ErrInvlidPassword, got %v", err)
	}

	if _, err := DeriveKeys("password", []byte("short")); !errors.Is(err, ErrInvalidSalt) {
		t.Fatalf("expected ErrInvalidSalt, got %v", err)
	}

	if _, err := DeriveKeys("password", nil); !errors.Is(err, ErrInvalidSalt) {
		t.Fatalf("expected ErrInvalidSalt, got %v", err)
	}
}

func TestDerivedKeysZero(t *testing.T) {
	var nilKeys *DerivedKeys
	nilKeys.Zero() // Should not panic

	keys := &DerivedKeys{
		AuthSecret:    []byte{1, 2, 3, 4},
		EncryptionKey: []byte{5, 6, 7, 8},
	}
	keys.Zero()

	for i, b := range keys.AuthSecret {
		if b != 0 {
			t.Fatalf("expected AuthSecret[%d] to be zero, got %d", i, b)
		}
	}

	for i, b := range keys.EncryptionKey {
		if b != 0 {
			t.Fatalf("expected EncryptionKey[%d] to be zero, got %d", i, b)
		}
	}
}
