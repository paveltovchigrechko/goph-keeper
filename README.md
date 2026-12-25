# GophKeeper

GophKeeper is a client-server password manager written in Go for storing logins, passwords, arbitrary text, binary files, and bank cards details with arbitrary text metadata.

## Features

- **Client-side E2E encryption (zero-knowledge)**: Derives separate `auth_secret` and `encryption_key` values from the user's master password and per-user salt using Argon2id + HKDF-SHA256, and encrypts all secret payloads and metadata locally with AES-256-GCM before upload. The server stores only opaque ciphertext.
- **Supported secret types** (each with arbitrary `key=value` text metadata):
  - `credentials`: Login/password pairs
  - `text`: Arbitrary plain-text data
  - `binary`: Arbitrary binary files (up to 6 MiB)
  - `card`: Bank card details (number, holder, expiry, CVV)
- **Multi-client synchronization & offline cache**: Versioned records with optimistic concurrency (`409 Conflict` on stale updates/deletes), incremental sync (`--since <RFC3339>`) including deletion marks, and an encryptied local ciphertext cache (`~/.gophkeeper/cache.json`) enabling offline `list` and `get` access.
- **PostgreSQL storage**: Persistent storage via `pgx/v5` with embedded SQL migrations applied automatically on server startup.
- **Cross-platform CLI**: Builds for Linux, macOS (`amd64`/`arm64`), and Windows (`amd64`), with build-time version and build date injection.

## Prerequisites

- Go 1.24+
- PostgreSQL 13+

## Building

```sh
# Build server and client for the current platform
make all

# Build client with explicit version metadata
make build-client VERSION=1.0.0

# Cross-compile client binaries for Linux, macOS, and Windows
make build-client-all VERSION=1.0.0
```

Binaries are written to `bin/`.

## Running the Server

Configure the server via environment variables:

- `GOPHKEEPER_DATABASE_DSN` (required): PostgreSQL connection string (e.g. `postgres://user:pass@localhost:5432/gophkeeper?sslmode=disable`)
- `GOPHKEEPER_JWT_SECRET` (required): HMAC signing secret (at least 16 bytes)
- `GOPHKEEPER_TLS_CERT` (required): Path to TLS certificate PEM file
- `GOPHKEEPER_TLS_KEY` (required): Path to TLS private key PEM file
- `GOPHKEEPER_ADDR` (optional, default `:8443`): Listen address
- `GOPHKEEPER_TOKEN_TTL` (optional, default `24h`): JWT access token lifetime

```sh
export GOPHKEEPER_DATABASE_DSN="postgres://user:pass@localhost:5432/gophkeeper?sslmode=disable"
export GOPHKEEPER_JWT_SECRET="change-me-to-a-long-random-secret"
export GOPHKEEPER_TLS_CERT="./cert.pem"
export GOPHKEEPER_TLS_KEY="./key.pem"
export GOPHKEEPER_ADDR=":8080"

./bin/gophkeeper-server
```

On startup, the server connects to PostgreSQL, applies embedded migrations (`internal/storage/postgres/migrations/`), and listens until `SIGINT` or `SIGTERM`.

## CLI Usage

Global flags:
- `--server <url>`: Server base URL (defaults to saved session URL or `https://localhost:8443`)
- `--config <path>`: Session file path (default `~/.gophkeeper/config.json`, stored with `0600` permissions)

### Version

```sh
gophkeeper version
```

### Register and Login

```sh
gophkeeper register --server http://localhost:8080
gophkeeper login --server http://localhost:8080
```

### Add Secrets

```sh
# Login/password pair (prompts for password if --password is omitted)
gophkeeper add credentials --login alice@example.com --meta site=example.com --meta note="work"

# Arbitrary text
gophkeeper add text --content "recovery codes: 1234 5678" --meta service=github

# Binary file
gophkeeper add binary --file ./id_ed25519 --meta purpose="ssh key"

# Bank card
gophkeeper add card --number "4111 1111 1111 1111" --holder "ALICE SMITH" --expiry 12/29 --cvv 123 --meta bank="Example Bank"
```

### List, Sync, Get, Update, and Delete

```sh
# List active secrets (alias: sync)
gophkeeper list
gophkeeper sync --since 2026-01-01T00:00:00Z
gophkeeper list --offline

# Fetch and decrypt a secret
gophkeeper get <id>
gophkeeper get <id> --offline
gophkeeper get <id> --out ./restored.bin

# Update a secret (optimistic version check)
gophkeeper update <id> --content "updated note" --meta tag=personal

# Delete a secret
gophkeeper delete <id>
```

## Testing & Coverage

```sh
# Run all unit tests with the race detector
make test

# Run unit tests and print per-function and total coverage
make cover
```

## Project Structure

```text
cmd/
  client/                 CLI entrypoint
  server/                 Server entrypoint
internal/
  domain/                 Core models, validation, serialization, sentinel errors
  crypto/                 Argon2id + HKDF-SHA256 KDF and AES-256-GCM encryption
  storage/                Repository interfaces
    postgres/             pgx/v5 repositories and embedded SQL migrations
  server/                 HTTP/TLS server, config, routing
    auth/                 Registration, login, bcrypt, JWT middleware
    secrets/              Authenticated secret CRUD and sync API
    httpapi/              Shared JSON encoding/decoding and error mapping
  client/
    api/                  HTTPS JSON API client
    cache/                Encrypted local ciphertext cache for offline access
    commands/             Cobra CLI commands
    config/               Atomic 0600 session file store
    prompt/               Terminal input with hidden password prompts
```
