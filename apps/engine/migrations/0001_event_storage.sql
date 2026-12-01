CREATE TABLE IF NOT EXISTS waf_events (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL,
    site       TEXT,
    ip         TEXT,
    method     TEXT,
    path       TEXT,
    category   TEXT,
    rule       TEXT,
    severity   TEXT NOT NULL DEFAULT 'medium',
    action     TEXT,
    user_agent TEXT,
    detail     TEXT
);

ALTER TABLE waf_events ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT 'medium';

CREATE INDEX IF NOT EXISTS idx_waf_events_ts   ON waf_events (ts DESC);

CREATE INDEX IF NOT EXISTS idx_waf_events_ip   ON waf_events (ip);

CREATE INDEX IF NOT EXISTS idx_waf_events_cat  ON waf_events (category);

CREATE INDEX IF NOT EXISTS idx_waf_events_site ON waf_events (site);

CREATE INDEX IF NOT EXISTS idx_waf_events_severity ON waf_events (severity);

CREATE INDEX IF NOT EXISTS idx_waf_events_action_ts ON waf_events (action, ts DESC);

CREATE TABLE IF NOT EXISTS waf_event_stats (
    category    TEXT PRIMARY KEY,
    event_count BIGINT NOT NULL DEFAULT 0 CHECK (event_count >= 0)
);

CREATE TABLE IF NOT EXISTS waf_ip_hour_stats (
    bucket       TIMESTAMPTZ NOT NULL,
    ip           TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    site         TEXT NOT NULL DEFAULT '',
    event_count  BIGINT NOT NULL DEFAULT 0 CHECK (event_count >= 0),
    last_seen    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (bucket, ip, category, site)
);

CREATE INDEX IF NOT EXISTS idx_waf_ip_hour_stats_lookup ON waf_ip_hour_stats (bucket DESC, ip);

CREATE OR REPLACE FUNCTION waf_event_stats_after_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO waf_event_stats (category, event_count)
    SELECT COALESCE(category, ''), count(*)
    FROM new_rows
    GROUP BY COALESCE(category, '')
    ON CONFLICT (category) DO UPDATE
    SET event_count = waf_event_stats.event_count + EXCLUDED.event_count;
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION waf_event_stats_after_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE waf_event_stats AS stats
    SET event_count = GREATEST(stats.event_count - deleted.event_count, 0)
    FROM (
        SELECT COALESCE(category, '') AS category, count(*) AS event_count
        FROM old_rows
        GROUP BY COALESCE(category, '')
    ) AS deleted
    WHERE stats.category = deleted.category;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS waf_event_stats_insert_trigger ON waf_events;

CREATE TRIGGER waf_event_stats_insert_trigger
AFTER INSERT ON waf_events
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION waf_event_stats_after_insert();

DROP TRIGGER IF EXISTS waf_event_stats_delete_trigger ON waf_events;

CREATE TRIGGER waf_event_stats_delete_trigger
AFTER DELETE ON waf_events
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION waf_event_stats_after_delete();

CREATE OR REPLACE FUNCTION waf_ip_hour_stats_after_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO waf_ip_hour_stats (bucket, ip, category, site, event_count, last_seen)
    SELECT date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, ''), count(*), max(ts)
    FROM new_rows
    WHERE action IN ('blocked', 'challenged')
      AND ip IS NOT NULL
      AND ip <> ''
    GROUP BY date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, '')
    ON CONFLICT (bucket, ip, category, site) DO UPDATE
    SET event_count = waf_ip_hour_stats.event_count + EXCLUDED.event_count,
        last_seen = GREATEST(waf_ip_hour_stats.last_seen, EXCLUDED.last_seen);
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION waf_ip_hour_stats_after_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM waf_ip_hour_stats AS stats
    USING (
        SELECT DISTINCT date_trunc('hour', ts) AS bucket, ip
        FROM old_rows
        WHERE action IN ('blocked', 'challenged')
          AND ip IS NOT NULL
          AND ip <> ''
    ) AS affected
    WHERE stats.bucket = affected.bucket
      AND stats.ip = affected.ip;

    INSERT INTO waf_ip_hour_stats (bucket, ip, category, site, event_count, last_seen)
    SELECT date_trunc('hour', events.ts), events.ip, COALESCE(events.category, ''), COALESCE(events.site, ''), count(*), max(events.ts)
    FROM waf_events AS events
    JOIN (
        SELECT DISTINCT date_trunc('hour', ts) AS bucket, ip
        FROM old_rows
        WHERE action IN ('blocked', 'challenged')
          AND ip IS NOT NULL
          AND ip <> ''
    ) AS affected
        ON date_trunc('hour', events.ts) = affected.bucket AND events.ip = affected.ip
    WHERE events.action IN ('blocked', 'challenged')
    GROUP BY date_trunc('hour', events.ts), events.ip, COALESCE(events.category, ''), COALESCE(events.site, '')
    ON CONFLICT (bucket, ip, category, site) DO UPDATE
    SET event_count = EXCLUDED.event_count,
        last_seen = EXCLUDED.last_seen;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS waf_ip_hour_stats_insert_trigger ON waf_events;

CREATE TRIGGER waf_ip_hour_stats_insert_trigger
AFTER INSERT ON waf_events
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION waf_ip_hour_stats_after_insert();

DROP TRIGGER IF EXISTS waf_ip_hour_stats_delete_trigger ON waf_events;

CREATE TRIGGER waf_ip_hour_stats_delete_trigger
AFTER DELETE ON waf_events
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION waf_ip_hour_stats_after_delete();

CREATE TABLE IF NOT EXISTS waf_request_stats (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    total_requests  BIGINT NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO waf_request_stats (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING;

INSERT INTO waf_event_stats (category, event_count)
SELECT COALESCE(category, ''), count(*)
FROM waf_events
WHERE NOT EXISTS (SELECT 1 FROM waf_event_stats)
GROUP BY COALESCE(category, '');

INSERT INTO waf_ip_hour_stats (bucket, ip, category, site, event_count, last_seen)
SELECT date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, ''), count(*), max(ts)
FROM waf_events
WHERE action IN ('blocked', 'challenged')
  AND ip IS NOT NULL
  AND ip <> ''
  AND NOT EXISTS (SELECT 1 FROM waf_ip_hour_stats)
GROUP BY date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, '');
