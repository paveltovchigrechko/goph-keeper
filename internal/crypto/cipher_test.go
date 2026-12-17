package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeyLength)

	tests := []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty plaintext", plaintext: []byte{}},
		{name: "short text", plaintext: []byte("hello gophkeeper")},
		{name: "json payload", plaintext: []byte(`{"type":"credentials","credentials":{"login":"alice","password":"secret"}}`)},
		{name: "binary payload", plaintext: bytes.Repeat([]byte{0x00, 0xFF, 0x7A}, 1024)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ciphertext, err := Encrypt(key, test.plaintext)

			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			if len(test.plaintext) > 0 && bytes.Equal(ciphertext, test.plaintext) {
				t.Fatalf("ciphertext must not equal plaintext")
			}

			decrypted, err := Decrypt(key, ciphertext)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if !bytes.Equal(decrypted, test.plaintext) {
				t.Fatalf("decrypted mismatch: got %q, wnat %q", decrypted, test.plaintext)
			}
		})
	}
}

func TestEncryptUsesUniqueNonces(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, KeyLength)
	plaintext := []byte("same plaintext every time")

	ct1, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("first encrypt failed: %v", err)
	}

	ct2, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("second encrypt failed: %v", err)
	}

	if bytes.Equal(ct1, ct2) {
		t.Fatalf("encrypting identical plaintext twice must produce different ciphertexts")
	}
}

func DecryptRejectsWrongKeyAndTampering(t *testing.T) {
	key := bytes.Repeat([]byte{0x22}, KeyLength)
	wrongKey := bytes.Repeat([]byte{0x33}, KeyLength)

	ciphertext, err := Encrypt(key, []byte("sensitive secret"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	// Wrong key must fail.
	if _, err := Decrypt(wrongKey, ciphertext); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed with wrong key, got %v", err)
	}

	// Changing a bit in the ciphertext must fail.
	tamperedBody := append([]byte(nil), ciphertext...)
	tamperedBody[len(ciphertext)-1] ^= 0x01
	if _, err := Decrypt(key, tamperedBody); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed with tampered body, got %v", err)
	}

	// Changing a bit in the nonce must fail.
	tamperedNonce := append([]byte(nil), ciphertext...)
	tamperedNonce[0] ^= 0x80
	if _, err := Decrypt(key, tamperedNonce); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered nonce, got %v", err)
	}
}

func TestEncryptDecryptErrorConditions(t *testing.T) {
	shortKey := []byte("too-short")
	if _, err := Encrypt(shortKey, []byte("data")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Encrypt expected ErrInvalidKey for short key, got %v", err)
	}

	if _, err := Decrypt(shortKey, bytes.Repeat([]byte{0x01}, 40)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Decrypt expected ErrInvalidKey for short key, got %v", err)
	}

	validKey := bytes.Repeat([]byte{0x55}, KeyLength)
	if _, err := Decrypt(validKey, []byte("short")); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("Decrypt expected ErrInvalidCiphertext for short ciphertext, got %v", err)
	}

	if _, err := Decrypt(validKey, nil); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("Decrypt expected ErrInvalidCiphertext for nil, got %v", err)
	}

	if _, err := encryptWithRand(validKey, []byte("data"), errReader{}); err == nil {
		t.Fatalf("expected error when random reader fails")
	}
}
