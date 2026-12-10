package crypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	KeyLength                  = 32
	SaltLength                 = 16
	DefaultArgonTime    uint32 = 3
	DefaultArgonMemory  uint32 = 64 * 1024
	DefaultArgonThreads uint8  = 4

	authKeyInfo = "gophkeeper-auth-v1"
	encKeyInfo  = "gophkeeper-enc-v1"
)

var (
	ErrInvalidPassword = errors.New("password must not be empty")
	ErrInvalidSalt     = errors.New("salt must be at least 16 bytes")
)

type DerivedKeys struct {
	AuthSecret    []byte
	EncryptionKey []byte
}

func (k *DerivedKeys) Zero() {
	if k == nil {
		return
	}

	clear(k.AuthSecret)
	clear(k.EncryptionKey)
}

func GenerateSalt() ([]byte, error) {
	return generateSaltFrom(rand.Reader)
}

func generateSaltFrom(r io.Reader) ([]byte, error) {
	salt := make([]byte, SaltLength)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	return salt, nil
}

func DeriveKeys(password string, salt []byte) (*DerivedKeys, error) {
	if password == "" {
		return nil, ErrInvalidPassword
	}

	if len(salt) < SaltLength {
		return nil, ErrInvalidSalt
	}

	masterKey := argon2.IDKey(
		[]byte(password),
		salt,
		DefaultArgonTime,
		DefaultArgonMemory,
		DefaultArgonThreads,
		KeyLength,
	)
	defer clear(masterKey)

	authSecret, err := hkdf.Key(sha256.New, masterKey, salt, authKeyInfo, KeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive auth secret: %w", err)
	}

	encKey, err := hkdf.Key(sha256.New, masterKey, salt, encKeyInfo, KeyLength)
	if err != nil {
		clear(authSecret)
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}

	return &DerivedKeys{
		AuthSecret:    authSecret,
		EncryptionKey: encKey,
	}, nil
}
