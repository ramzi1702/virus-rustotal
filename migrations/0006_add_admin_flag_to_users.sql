-- Admin account (VR-115).
--
-- An admin is a normal account with this flag set. Nobody can become admin through the API:
-- the flag is only set at startup, for the email given in ADMIN_EMAIL.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE;
