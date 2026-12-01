CREATE TABLE IF NOT EXISTS waf_rust_ip_share_reports (
    stream BYTEA PRIMARY KEY,
    next_seq BIGINT NOT NULL DEFAULT 0 CHECK (next_seq >= 0),
    pending JSONB,
    last_offender_scan TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS waf_rust_ip_share_marks (
    stream BYTEA NOT NULL REFERENCES waf_rust_ip_share_reports (stream) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('ban', 'history')),
    ip TEXT NOT NULL,
    marked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (stream, source, ip)
);
