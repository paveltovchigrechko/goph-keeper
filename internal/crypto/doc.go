// Package crypto implements client-side end-to-end cryptography for Gophkeeper.
//
// Key derivation uses Argon2id (see https://pkg.go.dev/golang.org/x/crypto@v0.61.0/argon2#hdr-Argon2id)
// to stretch a user's master password with a random
// per-user salt into a master key, followed by HKDF-SHA256 with domain separation
// to produce two independent 256-bit keys: an authentication secret sent to the
// server and an encryption key retained excliusively on the client.
//
// Authenticated encryption uses AES-256-GCM with a fresh random 96-bit nonce
// prepended to every ciphertext.
package crypto
