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
	// KeyLength is the byte length or derived keys (256 bits).
	KeyLength = 32
	// SaltLength is the required byte length of a per-user KDF salt (128 bits).
	SaltLength = 16
	// DefaultArgonTime is the default Argon2id iteration count.
	DefaultArgonTime uint32 = 3
	// DefaultArgon Memory is the default Argon2id memory cost in KiB (64 MiB).
	DefaultArgonMemory uint32 = 64 * 1024
	// DefaultArgonThreads is the default Argon2id parallelise factor.
	DefaultArgonThreads uint8 = 4

	authKeyInfo = "gophkeeper-auth-v1"
	encKeyInfo  = "gophkeeper-enc-v1"
)

var (
	// ErrInvalidPassword indicates an empty master password was supplied for key derivation.
	ErrInvalidPassword = errors.New("password must not be empty")
	// ErrInvalidSalt indicates a salt shorter than SaltLength was supplied for key derivation.
	ErrInvalidSalt = errors.New("salt must be at least 16 bytes")
)

// DerivedKeys holds the domain-separated sryptographic keys derived from a user's
// master password and per-user salt.
type DerivedKeys struct {
	// AuthSecret is sent to the server during registration and login; it is never
	// used for encrypting secret payloads.
	AuthSecret []byte
	// EncryptionKey is kept on the client side to encrypt and decrypt secret payloads.
	EncryptionKey []byte
}

// Zero overwrites key material in memory with zero bytes.
func (k *DerivedKeys) Zero() {
	if k == nil {
		return
	}

	clear(k.AuthSecret)
	clear(k.EncryptionKey)
}

// GenerateSalt returns a cryptographically secure random salt of SaltLength bytes.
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

// DeriveKeys derives independent AuthSecret and EncryptionKey values from a user's
// master password and per-user salt using Argon2id followed by HKDF-SHA256.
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
