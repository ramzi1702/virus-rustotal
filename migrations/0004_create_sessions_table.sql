-- Accounts (VR-51).
--
-- A session is created at login. The client holds a random token; only its SHA-256 hash is
-- stored here, so a copy of this table cannot be used to impersonate anyone.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions (expires_at);

-- Emails are stored in lower case (the API normalises them), so the UNIQUE constraint on
-- users.email really means "one account per address", whatever the capitalisation.
ALTER TABLE users
    ADD CONSTRAINT users_email_lowercase_check CHECK (email = lower(email));
