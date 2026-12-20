CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login VARACHAR(64) NOT NULL UNIQUE,
    auth_hash TEXT NOT NULL,
    kdf_salt BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type VARCHAR(32) NOT NULL CHECK(type in ('credentials', 'text', 'binary', 'card')),
    ciphertext BYTEA NULL,
    version BIGINT NOT NULL DEFAULT 1, 
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (deleted OR ciphertext IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_secrets_owner_active
    ON secrets (owner_id, updated_at)
    WHERE NOT deleted;

CREATE INDEX IF NOT EXISTS idx_secrets_owner_updated
    ON secrets (owner_id, updated_at);