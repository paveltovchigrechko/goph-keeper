CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login TEXT NOT NULL UNIQUE,
    auth_hash TEXT NOT NULL,
    kdf_salt BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)

CREATE TABLE IF NOT EXISTS secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOL NULL,
    ciphertext BYTEA,
    version BIGINT NOT NULL DEFAULT 1, 
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted BOOLEAN NOT NULL DEFAULT FALSE
)

CREATE INDEX IF NOT EXISTS idx_secrets_owner_active
    ON secrets (owner_id, updated_at)
    WHERE NOT deleted;

CREATE INDEX IF NOT EXISTS idx_secrets_owner_updaded
    ON secrets (owner_id, updated_at)