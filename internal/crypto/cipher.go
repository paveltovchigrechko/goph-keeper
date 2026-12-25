package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

var (
	// ErrInvalidKey indicates that the supplied encryption key does not have length KeyLength.
	ErrInvalidKey = errors.New("encryption key must be 32 bytes")
	// ErrInvalidCiphertext indicates that the ciphertext is too short to contain a valid nonce and tag.
	ErrInvalidCiphertext = errors.New("ciphertext is too short")
	// ErrDecryptionFailed indicates that authentication or decryption of the ciphertext failed.
	ErrDecryptionFailed = errors.New("decryption failed")
)

// Encrypt encrypts plaintext using AES-256-GCM with a random nonce prepended to the result.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	return encryptWithRand(key, plaintext, rand.Reader)
}

func encryptWithRand(key, plaintext []byte, r io.Reader) ([]byte, error) {
	if len(key) != KeyLength {
		return nil, ErrInvalidKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	// Prepend nonce to the sealed ciphertext
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt authenticate and decrypts ciphertext produced by Encrypt using AES-256-GCM.
// The key must be exactly KeyLength bytes.
func Decrypt(key, ciphertext []byte) ([]byte, error) {
	if len(key) != KeyLength {
		return nil, ErrInvalidKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		return nil, ErrInvalidCiphertext
	}

	nonce, sealed := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}
