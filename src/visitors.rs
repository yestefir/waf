use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use moka::future::Cache;
use serde::Serialize;
use sqlx::{PgPool, types::Json};
use time::OffsetDateTime;
use tokio::time::timeout;

use crate::{events, postgres::Database};

pub const SLOT_MS: i64 = 300_000;
const MAX_PENDING: usize = 16_384;
const BATCH: usize = 1_000;

#[derive(Default)]
pub struct Pending {
    values: Mutex<HashMap<(IpAddr, i64), Delta>>,
    errors: AtomicU64,
}

struct Delta {
    first_ms: i64,
    last_ms: i64,
    strike_ms: Option<i64>,
    clean: u32,
}

#[derive(Serialize)]
struct Row {
    ip: String,
    slot: i64,
    first_ms: i64,
    last_ms: i64,
    strike_ms: Option<i64>,
    clean: u32,
}

pub(crate) struct Batch {
    id: String,
    rows: Vec<Row>,
}

impl Pending {
    pub fn observe(&self, ip: IpAddr, now: i64, blocked: bool) {
        let key = (ip.to_canonical(), now / SLOT_MS);
        let mut values = self.values.lock().expect("visitor observation buffer");
        if values.len() >= MAX_PENDING && !values.contains_key(&key) {
            self.errors.fetch_add(1, Relaxed);
            return;
        }
        let row = values.entry(key).or_insert(Delta {
            first_ms: now,
            last_ms: now,
            strike_ms: None,
            clean: 0,
        });
        row.first_ms = row.first_ms.min(now);
        row.last_ms = row.last_ms.max(now);
        if blocked {
            row.strike_ms = row.strike_ms.max(Some(now));
        } else {
            row.clean = row.clean.saturating_add(1);
        }
    }

    pub fn errors(&self) -> u64 {
        self.errors.load(Relaxed)
    }

    fn batch(&self) -> Option<Batch> {
        let mut values = self.values.lock().expect("visitor observation buffer");
        if values.is_empty() {
            return None;
        }
        let keys: Vec<_> = values.keys().take(BATCH).copied().collect();
        let rows = keys
            .into_iter()
            .map(|(ip, slot)| {
                let delta = values.remove(&(ip, slot)).expect("buffered visitor");
                Row {
                    ip: ip.to_string(),
                    slot,
                    first_ms: delta.first_ms,
                    last_ms: delta.last_ms,
                    strike_ms: delta.strike_ms,
                    clean: delta.clean,
                }
            })
            .collect();
        Some(Batch {
            id: format!("{}{}", events::ray_id(), events::ray_id()),
            rows,
        })
    }

    pub async fn flush(&self, pool: &PgPool, inflight: &mut Option<Batch>) -> bool {
        if inflight.is_none() {
            *inflight = self.batch();
        }
        let Some(batch) = inflight.as_ref() else {
            return false;
        };
        match timeout(Duration::from_secs(3), batch.write(pool)).await {
            Ok(Ok(())) => {
                *inflight = None;
                true
            }
            result => {
                self.errors.fetch_add(1, Relaxed);
                tracing::debug!(?result, "visitor history write failed");
                false
            }
        }
    }
}

impl Batch {
    async fn write(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        sqlx::query(
            "WITH receipt AS (
                 INSERT INTO waf_rust_visitor_batches (id) VALUES ($1)
                 ON CONFLICT DO NOTHING RETURNING 1
             ), rows AS (
                 SELECT r.* FROM receipt, jsonb_to_recordset($2) AS r(ip text, slot bigint,
                     first_ms bigint, last_ms bigint, strike_ms bigint, clean bigint)
             ), new_slots AS (
                 INSERT INTO waf_rust_visitor_slots (ip, slot)
                 SELECT ip, slot FROM rows WHERE clean > 0 ORDER BY ip, slot
                 ON CONFLICT DO NOTHING RETURNING ip
             ), slots AS (
                 SELECT ip, count(*) AS added FROM new_slots GROUP BY ip
             ), totals AS (
                 SELECT ip, min(first_ms) AS first_ms, max(last_ms) AS last_ms,
                        max(strike_ms) AS strike_ms, sum(clean)::bigint AS clean
                 FROM rows GROUP BY ip
             )
             INSERT INTO waf_known_visitors AS v (ip, first_seen, last_seen, strike_at, clean_count, active_slots)
             SELECT totals.ip, to_timestamp(first_ms / 1000.0), to_timestamp(last_ms / 1000.0),
                    to_timestamp(strike_ms / 1000.0), LEAST(clean, 2147483648), COALESCE(added, 0)
             FROM totals LEFT JOIN slots USING (ip) ORDER BY totals.ip
             ON CONFLICT (ip) DO UPDATE SET
                 first_seen = LEAST(v.first_seen, EXCLUDED.first_seen), last_seen = GREATEST(v.last_seen, EXCLUDED.last_seen),
                 strike_at = GREATEST(v.strike_at, EXCLUDED.strike_at),
                 clean_count = LEAST(LEAST(v.clean_count, 2147483648) + EXCLUDED.clean_count, 2147483648),
                 active_slots = LEAST(v.active_slots::bigint + EXCLUDED.active_slots, 32768), updated_at = clock_timestamp()",
        ).bind(&self.id).bind(Json(&self.rows)).execute(pool).await?;
        Ok(())
    }
}

pub(crate) struct KnownPolicy {
    pub first_before: i64,
    pub active_after: i64,
    pub requests: u32,
    pub slots: u16,
}

pub struct History {
    database: Arc<Database>,
    first_seen: Cache<IpAddr, OffsetDateTime>,
}

impl History {
    pub fn new(database: Arc<Database>) -> Self {
        Self {
            database,
            first_seen: Cache::builder()
                .max_capacity(50_000)
                .time_to_live(Duration::from_secs(30))
                .build(),
        }
    }

    pub async fn touch(&self, ip: IpAddr) -> Result<OffsetDateTime, &'static str> {
        let ip = ip.to_canonical();
        self.first_seen.try_get_with(ip, async {
            let pool = self.database.migrated_pool().map_err(|_| "visitor history unavailable")?;
            timeout(Duration::from_millis(500), sqlx::query_scalar::<_, OffsetDateTime>(
                "INSERT INTO waf_known_visitors AS v (ip, first_seen, last_seen)
                 VALUES ($1, statement_timestamp(), statement_timestamp())
                 ON CONFLICT (ip) DO UPDATE SET
                     last_seen = GREATEST(v.last_seen, EXCLUDED.last_seen), updated_at = clock_timestamp()
                 RETURNING first_seen",
            ).bind(ip.to_string()).fetch_one(pool)).await
                .map_err(|_| "visitor history timed out")?
                .map_err(|_| "visitor history unavailable")
        }).await.map_err(|error| *error)
    }
}

impl Database {
    pub async fn known_visitor(
        &self,
        ip: IpAddr,
        policy: KnownPolicy,
    ) -> Result<bool, sqlx::Error> {
        let pool = self.migrated_pool()?;
        timeout(
            Duration::from_millis(300),
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM waf_known_visitors WHERE ip = $1
                       AND first_seen <= to_timestamp($2::bigint / 1000.0)
                       AND last_seen >= to_timestamp($3::bigint / 1000.0)
                       AND clean_count >= $4 AND active_slots >= $5)",
            )
            .bind(ip.to_string())
            .bind(policy.first_before)
            .bind(policy.active_after)
            .bind(i64::from(policy.requests))
            .bind(i32::from(policy.slots))
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn challenge_identity(&self, ip: IpAddr) -> Result<(i64, i64, bool), sqlx::Error> {
        let pool = self.migrated_pool()?;
        timeout(Duration::from_millis(300), sqlx::query_as::<_, (i64, i64, bool)>(
            "WITH ban AS (
                SELECT EXISTS (SELECT 1 FROM waf_ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > now())) AS active
             ) SELECT floor(EXTRACT(EPOCH FROM GREATEST(
                   (SELECT strike_at FROM waf_known_visitors WHERE ip = $1),
                   (SELECT max(ts) FROM waf_events WHERE ip = $1 AND action = 'blocked'
                     AND ts > now() - interval '31 days'
                     AND category NOT IN ('rate_limit', 'limit', 'path_shield')),
                   CASE WHEN ban.active THEN now() END,
                   'epoch'::timestamptz
               )) * 1000)::bigint,
               COALESCE((SELECT floor(EXTRACT(EPOCH FROM granted_at) * 1000)::bigint
                 FROM waf_rust_identity_trust WHERE ip = $1 AND expires_at > now()), 0), ban.active FROM ban",
        ).bind(ip.to_string()).fetch_one(pool)).await.map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn vouch_for(
        &self,
        account: &str,
        previous: Option<IpAddr>,
        current: IpAddr,
        hours: i32,
    ) -> Result<bool, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let previous = previous.map(|ip| ip.to_string());
        let current = current.to_string();
        let addresses = [previous.as_deref().unwrap_or(&current), &current];
        timeout(
            Duration::from_secs(2),
            sqlx::query_scalar::<_, bool>(
                "WITH eligible AS (
                SELECT ($2::text IS DISTINCT FROM $3::text)
                   AND NOT EXISTS (
                      SELECT 1 FROM waf_known_visitors
                      WHERE ip = ANY($4::text[]) AND strike_at > now() - interval '15 minutes'
                   )
                   AND NOT EXISTS (
                      SELECT 1 FROM waf_ip_bans
                      WHERE ip = ANY($4::text[]) AND (expires_at IS NULL OR expires_at > now())
                   )
                   AND NOT EXISTS (
                      SELECT 1 FROM waf_events
                      WHERE ip = ANY($4::text[]) AND action = 'blocked'
                        AND ts > now() - interval '15 minutes'
                        AND category NOT IN ('rate_limit', 'limit')
                   ) AS allowed
             ), decision AS (
                INSERT INTO waf_rust_identity_trust (ip, granted_at, expires_at)
                SELECT $3, now(), now() + make_interval(hours => $5) FROM eligible WHERE allowed
                ON CONFLICT (ip) DO UPDATE SET
                    granted_at = GREATEST(waf_rust_identity_trust.granted_at, EXCLUDED.granted_at),
                    expires_at = GREATEST(waf_rust_identity_trust.expires_at, EXCLUDED.expires_at)
                RETURNING 1
             )
             INSERT INTO waf_identity_links (account_ref, old_ip, new_ip, vouched)
             VALUES ($1, $2, $3, EXISTS (SELECT 1 FROM decision))
             RETURNING vouched",
            )
            .bind(account)
            .bind(previous.as_deref())
            .bind(&current)
            .bind(addresses.as_slice())
            .bind(hours)
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }
}
