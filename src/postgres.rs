use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use serde::Serialize;
use serde_json::Value;
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
    types::Json,
};
use tokio::{sync::mpsc, task::JoinHandle, time};
use tokio_util::sync::CancellationToken;

use crate::{
    config,
    events::{Event, Filter, Stats},
};

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_event_storage.sql")),
    (2, include_str!("../migrations/0002_rule_storage.sql")),
    (3, include_str!("../migrations/0003_ip_bans.sql")),
];
const BATCH_SIZE: usize = 200;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);
const MIGRATION_TIMEOUT: Duration = Duration::from_secs(40);

pub struct Database {
    pool: PgPool,
    queue: mpsc::Sender<Arc<Event>>,
    pending_requests: AtomicU64,
    migrated: AtomicBool,
    counters: Counters,
}

#[derive(Default)]
struct Counters {
    written: AtomicU64,
    dropped: AtomicU64,
    write_errors: AtomicU64,
    request_write_errors: AtomicU64,
    request_dropped: AtomicU64,
}

#[derive(Serialize)]
pub struct WriteStats {
    pub db_written: u64,
    pub db_dropped: u64,
    pub db_write_errors: u64,
    pub db_request_write_errors: u64,
    pub db_request_dropped: u64,
}

pub struct Writer {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

pub fn options(cfg: &config::Postgres) -> Result<Option<PgConnectOptions>, &'static str> {
    if cfg.url.is_empty() {
        return Ok(None);
    }
    let invalid = "postgres.url must be a valid PostgreSQL URL";
    let url = url::Url::parse(&cfg.url).map_err(|_| invalid)?;
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err(invalid);
    }
    let parsed = PgConnectOptions::from_url(&url).map_err(|_| invalid)?;
    Ok(Some(
        parsed
            .application_name("waf")
            .options([("statement_timeout", "5000")]),
    ))
}

impl Database {
    pub fn start(options: PgConnectOptions, cfg: &config::Postgres) -> (Arc<Self>, Writer) {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(QUERY_TIMEOUT)
            .connect_lazy_with(options);
        let (queue, rx) = mpsc::channel(8192);
        let db = Arc::new(Self {
            pool,
            queue,
            pending_requests: AtomicU64::new(0),
            migrated: AtomicBool::new(false),
            counters: Counters::default(),
        });
        let stop = CancellationToken::new();
        let task = tokio::spawn(db.clone().run(
            rx,
            stop.clone(),
            cfg.retention_days,
            Duration::from_secs(u64::from(cfg.purge_interval_minutes) * 60),
        ));
        (db, Writer { stop, task })
    }

    pub fn count_request(&self) {
        self.pending_requests.fetch_add(1, Relaxed);
    }

    pub fn enqueue(&self, event: Arc<Event>) {
        if self.queue.try_send(event).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
        }
    }

    pub fn write_stats(&self) -> WriteStats {
        WriteStats {
            db_written: self.counters.written.load(Relaxed),
            db_dropped: self.counters.dropped.load(Relaxed),
            db_write_errors: self.counters.write_errors.load(Relaxed),
            db_request_write_errors: self.counters.request_write_errors.load(Relaxed),
            db_request_dropped: self.counters.request_dropped.load(Relaxed),
        }
    }

    pub async fn ready(&self) -> bool {
        self.migrated.load(Relaxed)
            && matches!(
                time::timeout(
                    Duration::from_millis(1500),
                    sqlx::query_scalar::<_, i64>(
                        "SELECT total_requests FROM waf_request_stats WHERE id"
                    )
                    .fetch_one(&self.pool),
                )
                .await,
                Ok(Ok(_))
            )
    }

    pub async fn history(&self, filter: &Filter) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar::<_, Json<Value>>(
                "SELECT to_jsonb(event) FROM (
                    SELECT id, ts AS time, COALESCE(site, '') AS site, COALESCE(ip, '') AS ip,
                           COALESCE(method, '') AS method, COALESCE(path, '') AS path,
                           COALESCE(category, '') AS category, COALESCE(rule, '') AS rule,
                           COALESCE(severity, 'medium') AS severity, COALESCE(action, '') AS action,
                           COALESCE(user_agent, '') AS user_agent, COALESCE(detail, '') AS detail
                    FROM waf_events
                    WHERE ($1 = '' OR site = $1) AND ($2 = '' OR category = $2)
                      AND ($3 = '' OR severity = $3) AND ($4 = '' OR ip = $4)
                      AND ($5 = '' OR detail = 'ray=' || $5 OR detail LIKE 'ray=' || $5 || ';%')
                      AND ($6 = 0 OR id < $6)
                    ORDER BY ts DESC, id DESC
                    LIMIT $7
                ) AS event",
            )
            .bind(&filter.site)
            .bind(&filter.category)
            .bind(&filter.severity)
            .bind(&filter.ip)
            .bind(&filter.ray)
            .bind(filter.before_id.unwrap_or_default() as i64)
            .bind(filter.limit as i64)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(rows.into_iter().map(|Json(row)| row).collect())
    }

    pub async fn stats(&self) -> Result<Stats, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let (requests, Json(categories)) = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<_, (i64, Json<std::collections::BTreeMap<String, u64>>)>(
                "SELECT total_requests,
                        (SELECT COALESCE(jsonb_object_agg(category, event_count), '{}'::jsonb)
                         FROM waf_event_stats)
                 FROM waf_request_stats WHERE id",
            )
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(Stats {
            total_requests: requests.max(0) as u64,
            total_events: categories.values().sum(),
            by_category: categories,
        })
    }

    pub async fn top_ips(&self, hours: i32, limit: i32) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar::<_, Json<Value>>(
                "WITH recent AS (
                    SELECT * FROM waf_ip_hour_stats
                    WHERE bucket >= date_trunc('hour', now() - make_interval(hours => $1))
                 ), ranked AS (
                    SELECT ip, sum(event_count)::bigint AS count, max(last_seen) AS last_seen
                    FROM recent GROUP BY ip ORDER BY count DESC, ip LIMIT $2
                 )
                 SELECT jsonb_build_object(
                     'ip', ranked.ip, 'count', ranked.count, 'last_seen', ranked.last_seen,
                     'categories', COALESCE(array_agg(DISTINCT recent.category ORDER BY recent.category)
                                           FILTER (WHERE recent.category <> ''), ARRAY[]::text[]),
                     'sites', COALESCE(array_agg(DISTINCT recent.site ORDER BY recent.site)
                                      FILTER (WHERE recent.site <> ''), ARRAY[]::text[]))
                 FROM ranked JOIN recent USING (ip)
                 GROUP BY ranked.ip, ranked.count, ranked.last_seen
                 ORDER BY ranked.count DESC, ranked.ip",
            )
            .bind(hours)
            .bind(limit)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(rows.into_iter().map(|Json(row)| row).collect())
    }

    pub(crate) fn migrated_pool(&self) -> Result<&PgPool, sqlx::Error> {
        self.migrated
            .load(Relaxed)
            .then_some(&self.pool)
            .ok_or(sqlx::Error::PoolTimedOut)
    }

    async fn migrate(&self) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql(
            "SET LOCAL statement_timeout = '30s';
             SELECT pg_advisory_xact_lock(hashtext('waf:migrations'));
             CREATE TABLE IF NOT EXISTS waf_rust_migrations (
                 version BIGINT PRIMARY KEY,
                 checksum BYTEA NOT NULL
             );",
        )
        .execute(&mut *tx)
        .await?;
        for &(version, migration) in MIGRATIONS {
            let normalized = migration.replace("\r\n", "\n");
            let checksum = ring::digest::digest(&ring::digest::SHA256, normalized.as_bytes());
            let applied: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT checksum FROM waf_rust_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some(applied) = applied {
                if applied != checksum.as_ref() {
                    return Err(sqlx::Error::Protocol(format!(
                        "migration {version} checksum mismatch"
                    )));
                }
            } else {
                sqlx::raw_sql(migration).execute(&mut *tx).await?;
                sqlx::query("INSERT INTO waf_rust_migrations (version, checksum) VALUES ($1, $2)")
                    .bind(version)
                    .bind(checksum.as_ref())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await
    }

    async fn run(
        self: Arc<Self>,
        mut queue: mpsc::Receiver<Arc<Event>>,
        stop: CancellationToken,
        retention_days: i32,
        purge_interval: Duration,
    ) {
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                result = time::timeout(MIGRATION_TIMEOUT, self.migrate()) => match result {
                    Ok(Ok(())) => break,
                    Ok(Err(err)) => tracing::warn!(%err, "PostgreSQL migration unavailable"),
                    Err(_) => tracing::warn!("PostgreSQL migration timed out"),
                }
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = time::sleep(Duration::from_secs(2)) => {}
            }
        }
        self.migrated.store(true, Relaxed);

        let mut batch = Vec::with_capacity(BATCH_SIZE);
        let mut flush = time::interval(Duration::from_secs(1));
        let mut purge = time::interval(purge_interval);
        flush.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        purge.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    queue.close();
                    while let Some(event) = queue.recv().await {
                        batch.push(event);
                        if batch.len() == BATCH_SIZE {
                            self.flush(&mut batch).await;
                        }
                    }
                    self.flush(&mut batch).await;
                    let lost = self.pending_requests.swap(0, Relaxed);
                    self.counters.request_dropped.fetch_add(lost, Relaxed);
                    return;
                }
                _ = flush.tick() => self.flush(&mut batch).await,
                _ = purge.tick() => {
                    match time::timeout(MIGRATION_TIMEOUT, self.purge(retention_days)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => tracing::warn!(%err, "PostgreSQL event retention failed"),
                        Err(_) => tracing::warn!("PostgreSQL event retention timed out"),
                    }
                }
                event = queue.recv() => {
                    let Some(event) = event else { return };
                    batch.push(event);
                    if batch.len() == BATCH_SIZE {
                        self.flush(&mut batch).await;
                    }
                }
            }
        }
    }

    async fn flush(&self, batch: &mut Vec<Arc<Event>>) {
        let requests = self.pending_requests.swap(0, Relaxed);
        if requests == 0 && batch.is_empty() {
            return;
        }
        let result = time::timeout(FLUSH_TIMEOUT, async {
            let result = self.flush_batch(batch, requests).await;
            if matches!(result, Err((_, true))) {
                time::sleep(Duration::from_millis(100)).await;
                return self.flush_batch(batch, requests).await;
            }
            result
        })
        .await
        .unwrap_or(Err((sqlx::Error::PoolTimedOut, false)));
        match result {
            Ok(()) => {
                self.counters.written.fetch_add(batch.len() as u64, Relaxed);
            }
            Err((err, can_retry_requests)) => {
                if !batch.is_empty() {
                    self.counters.write_errors.fetch_add(1, Relaxed);
                    self.counters.dropped.fetch_add(batch.len() as u64, Relaxed);
                }
                if requests != 0 {
                    self.counters.request_write_errors.fetch_add(1, Relaxed);
                    if can_retry_requests {
                        self.pending_requests.fetch_add(requests, Relaxed);
                    } else {
                        self.counters.request_dropped.fetch_add(requests, Relaxed);
                    }
                }
                tracing::warn!(%err, "PostgreSQL event batch failed");
            }
        }
        batch.clear();
    }

    async fn flush_batch(
        &self,
        batch: &[Arc<Event>],
        requests: u64,
    ) -> Result<(), (sqlx::Error, bool)> {
        let retry = |err| (err, true);
        let mut tx = self.pool.begin().await.map_err(retry)?;
        if requests != 0 {
            sqlx::query(
                "UPDATE waf_request_stats SET total_requests = total_requests + $1,
                 updated_at = now() WHERE id",
            )
            .bind(requests as i64)
            .execute(&mut *tx)
            .await
            .map_err(retry)?;
        }
        if !batch.is_empty() {
            sqlx::query(
                "INSERT INTO waf_events (ts, site, ip, method, path, category, rule, severity, action, user_agent, detail)
                 SELECT time, site, ip, method, path, category, rule, severity, action, user_agent, detail
                 FROM jsonb_to_recordset($1) AS e(time timestamptz, site text, ip text, method text, path text,
                     category text, rule text, severity text, action text, user_agent text, detail text)",
            )
            .bind(Json(batch))
            .execute(&mut *tx)
            .await
            .map_err(retry)?;
        }
        tx.commit().await.map_err(|err| (err, false))
    }

    async fn purge(&self, retention_days: i32) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql(
            "SET LOCAL statement_timeout = '30s';
             LOCK TABLE waf_events IN SHARE ROW EXCLUSIVE MODE;",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM waf_events WHERE ts < now() - make_interval(days => $1)")
            .bind(retention_days)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
}

impl Writer {
    pub async fn close(self) {
        self.stop.cancel();
        if let Err(err) = self.task.await {
            tracing::warn!(%err, "PostgreSQL event writer stopped");
        }
    }
}
