CREATE TABLE IF NOT EXISTS waf_ip_bans (
    ip         TEXT PRIMARY KEY,
    reason     TEXT,
    source     TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_waf_ip_bans_exp ON waf_ip_bans (expires_at);
