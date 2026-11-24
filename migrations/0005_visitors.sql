CREATE TABLE IF NOT EXISTS waf_known_visitors (
    ip           TEXT PRIMARY KEY,
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ NOT NULL,
    strike_at    TIMESTAMPTZ,
    clean_count  BIGINT NOT NULL DEFAULT 0 CHECK (clean_count >= 0),
    active_slots INTEGER NOT NULL DEFAULT 0 CHECK (active_slots >= 0),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_waf_known_visitors_updated ON waf_known_visitors (updated_at);
CREATE INDEX IF NOT EXISTS idx_waf_known_visitors_last_seen ON waf_known_visitors (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_waf_known_visitors_strike ON waf_known_visitors (strike_at) WHERE strike_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS waf_identity_links (
    id          BIGSERIAL PRIMARY KEY,
    account_ref TEXT NOT NULL CHECK (char_length(account_ref) BETWEEN 1 AND 128),
    old_ip      TEXT,
    new_ip      TEXT NOT NULL,
    vouched     BOOLEAN NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_waf_identity_links_created ON waf_identity_links (created_at);
CREATE INDEX IF NOT EXISTS idx_waf_identity_links_new_ip ON waf_identity_links (new_ip, created_at DESC);

CREATE TABLE IF NOT EXISTS waf_rust_identity_trust (
    ip         TEXT PRIMARY KEY,
    granted_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waf_rust_identity_trust_exp ON waf_rust_identity_trust (expires_at);
