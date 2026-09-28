ALTER TABLE scans
    ADD COLUMN suspicious_strings JSONB NOT NULL DEFAULT '[]'::jsonb;
