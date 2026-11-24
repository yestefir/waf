CREATE TABLE waf_rust_visitor_slots (
    ip TEXT NOT NULL,
    slot BIGINT NOT NULL,
    PRIMARY KEY (ip, slot)
);

CREATE INDEX idx_waf_rust_visitor_slots_slot ON waf_rust_visitor_slots (slot);

CREATE TABLE waf_rust_visitor_batches (
    id TEXT PRIMARY KEY,
    written_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX idx_waf_rust_visitor_batches_written ON waf_rust_visitor_batches (written_at);
