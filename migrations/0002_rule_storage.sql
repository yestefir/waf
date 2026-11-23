CREATE TABLE IF NOT EXISTS waf_rule_snapshots (
    id          BIGSERIAL PRIMARY KEY,
    digest      TEXT NOT NULL UNIQUE,
    directory   TEXT NOT NULL,
    requests    JSONB NOT NULL,
    responses   JSONB NOT NULL,
    user_agents JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_waf_rule_snapshots_created_at
    ON waf_rule_snapshots (created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS waf_rule_state (
    id         BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    digest     TEXT NOT NULL,
    version    BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS waf_rust_rule_sites (
    digest TEXT PRIMARY KEY REFERENCES waf_rule_snapshots (digest) ON DELETE CASCADE,
    sites  JSONB NOT NULL
);
