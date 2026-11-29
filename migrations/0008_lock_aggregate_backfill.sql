SELECT pg_advisory_xact_lock(hashtext('waf:event-stats'));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM waf_event_stats) THEN
        EXECUTE 'LOCK TABLE waf_events IN SHARE MODE';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM waf_event_stats) THEN
        TRUNCATE TABLE waf_event_stats;
        INSERT INTO waf_event_stats (category, event_count)
        SELECT COALESCE(category, ''), count(*)
        FROM waf_events
        GROUP BY COALESCE(category, '');
    END IF;
END
$$;

SELECT pg_advisory_xact_lock(hashtext('waf:ip-hour-stats'));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM waf_ip_hour_stats) THEN
        EXECUTE 'LOCK TABLE waf_events IN SHARE MODE';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM waf_ip_hour_stats) THEN
        TRUNCATE TABLE waf_ip_hour_stats;
        INSERT INTO waf_ip_hour_stats (bucket, ip, category, site, event_count, last_seen)
        SELECT date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, ''), count(*), max(ts)
        FROM waf_events
        WHERE action IN ('blocked', 'challenged')
          AND ip IS NOT NULL
          AND ip <> ''
        GROUP BY date_trunc('hour', ts), ip, COALESCE(category, ''), COALESCE(site, '');
    END IF;
END
$$;
