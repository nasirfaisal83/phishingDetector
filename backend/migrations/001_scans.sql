-- 001: one row per completed scan action.
-- Stores only a minimal, sanitized summary: no email content, headers, filenames,
-- full URLs, file hashes, binaries, keys or source IP addresses.
CREATE TABLE IF NOT EXISTS scans (
    scan_id           uuid        PRIMARY KEY,
    created_at        timestamptz NOT NULL,
    request_id        uuid        NOT NULL,
    action            text        NOT NULL DEFAULT 'scan' CHECK (action IN ('scan')),
    input_format      text        NOT NULL CHECK (input_format IN ('txt', 'eml')),
    score             smallint    NOT NULL CHECK (score BETWEEN 0 AND 100),
    verdict           text        NOT NULL CHECK (verdict IN ('low_risk', 'suspicious', 'likely_phishing')),
    rules_version     text        NOT NULL,
    findings          jsonb       NOT NULL,
    breakdown         jsonb       NOT NULL,
    reputation_status text        NOT NULL,
    warning_codes     text[]      NOT NULL DEFAULT '{}',
    partial_coverage  boolean     NOT NULL DEFAULT false,
    duration_ms       integer     NOT NULL CHECK (duration_ms >= 0),
    node_id           text        NOT NULL
);

-- Newest-first listing with a stable tie-breaker.
CREATE INDEX IF NOT EXISTS scans_created_at_scan_id_idx ON scans (created_at DESC, scan_id DESC);
