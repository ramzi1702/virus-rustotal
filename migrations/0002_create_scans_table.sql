CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuidv4(),

    -- File information
    file_name VARCHAR(255) NOT NULL,
    file_size BIGINT NOT NULL,

    -- Scan status
    status VARCHAR(50) NOT NULL,

    -- File hashes
    md5 VARCHAR(32),
    sha1 VARCHAR(40),
    sha256 VARCHAR(64),
    blake3 VARCHAR(64),
    tlsh VARCHAR(70),

    -- File metadata
    metadata JSONB,

    -- YARA detection results
    yara_matches JSONB NOT NULL DEFAULT '[]'::jsonb,

    -- Severity
    severity_score INTEGER,
    severity_level VARCHAR(20),
    severity_details TEXT[],

    -- Scan information
    scanned_at TIMESTAMPTZ,
    error_message TEXT,

    -- Database timestamp
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Constraints
    CONSTRAINT scans_status_check
        CHECK (status IN ('pending', 'processing', 'completed', 'failed')),

    CONSTRAINT scans_severity_level_check
        CHECK (severity_level IS NULL OR severity_level IN ('clean', 'low', 'medium', 'high', 'critical')),

    CONSTRAINT scans_severity_score_check
        CHECK (severity_score IS NULL OR severity_score BETWEEN 0 AND 100)
);
