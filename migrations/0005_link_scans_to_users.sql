-- Scan history per user (VR-114).
--
-- A scan made while signed in belongs to that user. A scan made anonymously has no owner
-- (NULL), as every scan did before accounts existed. If an account is deleted, its scans stay
-- but lose their owner, instead of disappearing.
ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS scans_user_id_idx ON scans (user_id);
