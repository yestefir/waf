use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use serde::Serialize;
use serde_json::Value;
use sqlx::{
    AssertSqlSafe, ConnectOptions, Connection, PgPool,
    postgres::{PgConnectOptions, PgConnection, PgPoolOptions},
    types::Json,
};
use tokio::sync::oneshot;
use tokio::{sync::mpsc, task::JoinHandle, time};
use tokio_util::sync::CancellationToken;
use waf::modruntime::parse_duration_allow_zero;

use crate::{
    config,
    events::{Event, Filter, Stats},
    visitors,
};

pub mod rpc;

const GO_MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1791326328638,
        "InitialState",
        "a53259b19628e1a3b2fc8b35593d52eab481cbbc9ebef2d05c6241d8b0aeef38",
    ),
    (
        1791326641545,
        "KnownVisitors",
        "391b97d60adcc162ad786f98daabb66a1b4c7aa7e432c41cb9fd09e882d2ad25",
    ),
    (
        1791450000000,
        "IdentityLinks",
        "b9e8ad757511a04154e75f984016ef7e134eb36b50ac3dd54c4781bfc4fecb25",
    ),
];
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "EventStorage",
        include_str!("../migrations/0001_event_storage.sql"),
    ),
    (
        2,
        "RuleStorage",
        include_str!("../migrations/0002_rule_storage.sql"),
    ),
    (3, "IpBans", include_str!("../migrations/0003_ip_bans.sql")),
    (
        4,
        "IpShareReports",
        include_str!("../migrations/0004_ip_share_reports.sql"),
    ),
    (
        5,
        "Visitors",
        include_str!("../migrations/0005_visitors.sql"),
    ),
    (
        6,
        "VisitorObservations",
        include_str!("../migrations/0006_visitor_observations.sql"),
    ),
    (
        7,
        "DropLegacyRuntimeState",
        "DROP TABLE IF EXISTS waf_runtime_state;",
    ),
    (
        8,
        "LockAggregateBackfill",
        include_str!("../migrations/0008_lock_aggregate_backfill.sql"),
    ),
];
const BATCH_SIZE: usize = 200;
const FLUSH_ATTEMPTS: usize = 3;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_ACTIVE_IP_BANS: i64 = 100_000;
const IP_BAN_CAPACITY_LOCK: i64 = 0x57414642414E;
const IP_BAN_PURGE_BATCH: i64 = 1_000;
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);
const RETENTION_TIMEOUT: Duration = Duration::from_secs(30);
const NANOS_PER_MINUTE: i64 = 60_000_000_000;

fn purge_interval(minutes: i64) -> Duration {
    let nanos = minutes.wrapping_mul(NANOS_PER_MINUTE);
    assert!(nanos > 0, "non-positive interval for NewTicker");
    Duration::from_nanos(nanos as u64)
}
#[derive(Clone)]
struct MigrationSettings {
    allow_drift: bool,
    table: String,
    lock_timeout: Duration,
    timeout: Duration,
}

impl MigrationSettings {
    fn from_config(cfg: &config::Postgres) -> Self {
        Self {
            allow_drift: cfg.migrations_allow_drift,
            table: cfg.migrations_table.clone(),
            lock_timeout: Duration::from_secs(if cfg.migrations_lock_timeout_seconds > 0 {
                cfg.migrations_lock_timeout_seconds as u64
            } else {
                60
            }),
            timeout: Duration::from_secs(if cfg.migrations_timeout_seconds > 0 {
                cfg.migrations_timeout_seconds as u64
            } else {
                600
            }),
        }
    }
}

async fn acquire_migration_lock(
    connection: &mut PgConnection,
    timeout: Duration,
) -> Result<(), sqlx::Error> {
    let deadline = std::time::Instant::now() + timeout;
    let mut waiting_logged = false;
    loop {
        let acquired: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext('waf:migrations'))")
                .fetch_one(&mut *connection)
                .await?;
        if acquired {
            return Ok(());
        }
        if !waiting_logged {
            tracing::info!(
                timeout_seconds = timeout.as_secs(),
                "migrate: another instance is migrating, waiting up to {}s",
                timeout.as_secs()
            );
            waiting_logged = true;
        }
        if std::time::Instant::now() >= deadline {
            return Err(sqlx::Error::Protocol(
                format!(
                    "migrate: timed out after {}s waiting for the migration lock",
                    timeout.as_secs()
                )
                .into(),
            ));
        }
        time::sleep(Duration::from_millis(250)).await;
    }
}

async fn release_migration_lock(connection: &mut PgConnection) {
    let _ = time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT pg_advisory_unlock(hashtext('waf:migrations'))")
            .execute(&mut *connection),
    )
    .await;
}

#[derive(Serialize)]
pub(crate) struct MigrationSummary {
    table: String,
    clean: bool,
    applied: Vec<MigrationItem>,
    pending: Vec<MigrationItem>,
    drifted: Vec<MigrationItem>,
    unknown: Vec<MigrationItem>,
}

#[derive(Clone, Serialize)]
struct MigrationItem {
    id: i64,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    applied_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

fn migration_checksum(sql: &str) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, sql.replace("\r\n", "\n").as_bytes())
}

fn migration_checksum_matches(version: i64, applied: &[u8], expected: &[u8]) -> bool {
    const PREVIOUS_LOCK_BACKFILL_CHECKSUM: [u8; 32] = [
        0x53, 0x93, 0x7d, 0x0a, 0x63, 0x95, 0x91, 0xa8, 0x74, 0xd2, 0x9b, 0x5a, 0xf1, 0x51, 0xad,
        0x45, 0x75, 0x60, 0xab, 0x38, 0x40, 0x28, 0x82, 0xd3, 0xa9, 0x43, 0x85, 0xed, 0x10, 0x87,
        0x67, 0xde,
    ];
    applied == expected || (version == 8 && applied == PREVIOUS_LOCK_BACKFILL_CHECKSUM)
}

fn go_migration_timestamp(value: ::time::OffsetDateTime) -> String {
    let value = value.to_offset(::time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        value.year(),
        u8::from(value.month()),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
    )
}

pub struct Database {
    pool: PgPool,
    max_connections: u32,
    min_idle_connections: u32,
    health_check_period: Duration,
    migrations: MigrationSettings,
    queue: mpsc::Sender<Arc<Event>>,
    pending_requests: AtomicU64,
    migrated: AtomicBool,
    counters: Counters,
    pub visitors: visitors::Pending,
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

#[derive(Serialize)]
pub struct BanRecord {
    pub(crate) ip: String,
    pub(crate) reason: String,
    pub(crate) source: String,
    #[serde(with = "::time::serde::rfc3339")]
    pub(crate) created_at: ::time::OffsetDateTime,
    #[serde(default, with = "::time::serde::rfc3339::option")]
    pub(crate) expires_at: Option<::time::OffsetDateTime>,
}

#[derive(Serialize)]
pub struct BanCandidate {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(rename = "Count")]
    count: i64,
    #[serde(rename = "Categories")]
    categories: Vec<String>,
    #[serde(rename = "UniqueRules")]
    unique_rules: i64,
    #[serde(rename = "UniqueCategories")]
    unique_categories: i64,
}

#[derive(Serialize)]
pub struct Offender {
    ip: String,
    count: i64,
    days: i64,
    categories: Vec<String>,
}

pub struct Writer {
    stop: CancellationToken,
    task: JoinHandle<()>,
    startup: Option<oneshot::Receiver<Result<(), String>>>,
}

pub struct ConnectionOptions {
    options: PgConnectOptions,
    max_connections: u32,
    min_connections: u32,
    min_idle_connections: u32,
    max_lifetime: Option<Duration>,
    max_lifetime_negative: bool,
    max_lifetime_jitter: Duration,
    max_lifetime_jitter_negative: bool,
    idle_timeout: Option<Duration>,
    idle_timeout_negative: bool,
    health_check_period: Duration,
    ping_timeout: Option<Duration>,
}

fn parse_pool_duration(value: &str) -> Option<Duration> {
    value.strip_prefix('-').map_or_else(
        || parse_duration_allow_zero(value),
        |positive| parse_duration_allow_zero(positive).map(|_| Duration::ZERO),
    )
}

fn parse_signed_pool_duration(value: &str) -> Option<(Duration, bool)> {
    let (value, negative) = value
        .strip_prefix('-')
        .map_or((value, false), |value| (value, true));
    parse_duration_allow_zero(value).map(|duration| (duration, negative))
}

fn parse_keyword_value(input: &str) -> Result<BTreeMap<String, String>, &'static str> {
    if input.contains('\0') {
        return Err("postgres.url must be a valid PostgreSQL URL");
    }
    let chars: Vec<_> = input.chars().collect();
    let mut settings = BTreeMap::new();
    let mut index = 0;
    while index < chars.len() {
        while chars.get(index).is_some_and(|ch| ch.is_ascii_whitespace()) {
            index += 1;
        }
        if index == chars.len() {
            break;
        }
        let Some(relative_eq) = chars[index..].iter().position(|ch| *ch == '=') else {
            return Err("postgres.url must be a valid PostgreSQL URL");
        };
        let eq = index + relative_eq;
        let key = chars[index..eq]
            .iter()
            .collect::<String>()
            .trim_matches(|ch: char| ch.is_ascii_whitespace())
            .to_owned();
        if key.is_empty() || key.chars().any(|ch| ch.is_ascii_whitespace()) {
            return Err("postgres.url must be a valid PostgreSQL URL");
        }
        let key = if key == "dbname" {
            "database".to_owned()
        } else {
            key
        };
        index = eq + 1;
        while chars.get(index).is_some_and(|ch| ch.is_ascii_whitespace()) {
            index += 1;
        }
        let mut value = String::new();
        if chars.get(index) == Some(&'\'') {
            index += 1;
            let mut closed = false;
            while index < chars.len() {
                let ch = chars[index];
                index += 1;
                if ch == '\'' {
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    if let Some(escaped) = chars.get(index) {
                        value.push(*escaped);
                        index += 1;
                    } else {
                        return Err("postgres.url must be a valid PostgreSQL URL");
                    }
                } else {
                    value.push(ch);
                }
            }
            if !closed {
                return Err("postgres.url must be a valid PostgreSQL URL");
            }
        } else {
            while index < chars.len() && !chars[index].is_ascii_whitespace() {
                let ch = chars[index];
                index += 1;
                if ch == '\\' {
                    if let Some(escaped) = chars.get(index) {
                        value.push(*escaped);
                        index += 1;
                    }
                } else {
                    value.push(ch);
                }
            }
        }
        if !(key == "user" && value.is_empty()) {
            settings.insert(key, value);
        }
    }
    Ok(settings)
}

pub fn options(cfg: &config::Postgres) -> Result<Option<ConnectionOptions>, &'static str> {
    if cfg.url.is_empty() {
        return Ok(None);
    }
    if !config::valid_migration_table(&cfg.migrations_table) {
        return Err("database.migrations_table is not a valid lowercase identifier");
    }
    let invalid = "postgres.url must be a valid PostgreSQL URL";
    let mut url = if cfg.url.starts_with("postgres://") || cfg.url.starts_with("postgresql://") {
        url::Url::parse(&cfg.url).map_err(|_| invalid)?
    } else {
        let settings = parse_keyword_value(&cfg.url)?;
        let mut url = url::Url::parse("postgres:///").map_err(|_| invalid)?;
        {
            let mut query = url.query_pairs_mut();
            for (key, value) in settings {
                let key = if key == "database" { "dbname" } else { &key };
                query.append_pair(key, &value);
            }
        }
        url
    };
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err(invalid);
    }
    apply_service_file(&mut url, invalid)?;
    let parsed = PgConnectOptions::from_url(&url).map_err(|_| invalid)?;
    let pool_option = |name: &str| {
        url.query_pairs()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .last()
    };
    let pool_integer = |name: &str, default: i32, minimum: i32| {
        pool_option(name)
            .map(|value| {
                value
                    .parse::<i32>()
                    .ok()
                    .filter(|value| *value >= minimum)
                    .ok_or(invalid)
            })
            .unwrap_or(Ok(default))
    };
    let max_connections = pool_integer(
        "pool_max_conns",
        i32::try_from(
            std::thread::available_parallelism()
                .map_or(4, usize::from)
                .max(4),
        )
        .unwrap_or(i32::MAX),
        1,
    )? as u32;
    let min_connections = pool_integer("pool_min_conns", 0, 0)? as u32;
    let min_idle_connections = pool_integer("pool_min_idle_conns", 0, 0)? as u32;
    let (max_lifetime, max_lifetime_negative) = pool_option("pool_max_conn_lifetime")
        .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok((Duration::from_secs(60 * 60), false)))?;
    let (max_lifetime_jitter, max_lifetime_jitter_negative) =
        pool_option("pool_max_conn_lifetime_jitter")
            .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
            .unwrap_or(Ok((Duration::ZERO, false)))?;
    let (idle_timeout, idle_timeout_negative) = pool_option("pool_max_conn_idle_time")
        .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok((Duration::from_secs(30 * 60), false)))?;
    let health_check_period = pool_option("pool_health_check_period")
        .map(|value| parse_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok(Duration::from_secs(60)))?;
    if health_check_period.is_zero() {
        return Err(invalid);
    }
    let ping_timeout = pool_option("pool_ping_timeout")
        .map(|value| parse_pool_duration(&value).ok_or(invalid))
        .transpose()?;
    Ok(Some(ConnectionOptions {
        options: parsed,
        max_connections,
        min_connections: min_connections.min(max_connections),
        min_idle_connections: min_idle_connections.min(max_connections),
        max_lifetime: Some(max_lifetime),
        max_lifetime_negative,
        max_lifetime_jitter,
        max_lifetime_jitter_negative,
        idle_timeout: Some(idle_timeout),
        idle_timeout_negative,
        health_check_period,
        ping_timeout: ping_timeout.filter(|timeout| !timeout.is_zero()),
    }))
}

fn apply_service_file(url: &mut url::Url, invalid: &'static str) -> Result<(), &'static str> {
    let query = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    let service = query
        .iter()
        .filter(|(key, _)| key == "service")
        .map(|(_, value)| value.clone())
        .last()
        .or_else(|| env::var("PGSERVICE").ok().filter(|value| !value.is_empty()));
    let Some(service) = service else {
        return Ok(());
    };
    let path = query
        .iter()
        .filter(|(key, _)| key == "servicefile")
        .map(|(_, value)| value.clone())
        .last()
        .or_else(|| {
            env::var("PGSERVICEFILE")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .map(PathBuf::from)
        .or_else(default_service_file)
        .ok_or(invalid)?;
    let contents = fs::read_to_string(path).map_err(|_| invalid)?;
    let settings = parse_service_settings(&contents, &service, invalid)?;

    let mut explicit = query
        .iter()
        .map(|(key, _)| canonical_pg_key(key).to_owned())
        .collect::<BTreeSet<_>>();
    if url.host_str().is_some() {
        explicit.insert("host".to_owned());
    }
    if url.port().is_some() {
        explicit.insert("port".to_owned());
    }
    if !url.username().is_empty() {
        explicit.insert("user".to_owned());
    }
    if url.password().is_some() {
        explicit.insert("password".to_owned());
    }
    if !url.path().trim_matches('/').is_empty() {
        explicit.insert("database".to_owned());
    }

    let mut query = url.query_pairs_mut();
    for (key, value) in settings {
        let canonical = canonical_pg_key(&key);
        if explicit.contains(canonical) || matches!(canonical, "service" | "servicefile") {
            continue;
        }
        let key = if canonical == "database" {
            "dbname"
        } else {
            key.as_str()
        };
        query.append_pair(key, &value);
    }
    Ok(())
}

fn parse_service_settings(
    contents: &str,
    service: &str,
    invalid: &'static str,
) -> Result<BTreeMap<String, String>, &'static str> {
    let mut sections = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut current = None::<String>;
    for line in contents.lines() {
        if line.len() > 65_536 {
            return Err(invalid);
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].to_owned();
            sections.insert(name.clone(), BTreeMap::new());
            current = Some(name);
            continue;
        }
        let Some(section) = current.as_ref() else {
            return Err(invalid);
        };
        let Some((key, value)) = line.split_once('=') else {
            return Err(invalid);
        };
        sections
            .get_mut(section)
            .expect("current service section exists")
            .insert(key.trim().to_owned(), value.trim().to_owned());
    }
    sections.remove(service).ok_or(invalid)
}

fn canonical_pg_key(key: &str) -> &str {
    if key == "dbname" { "database" } else { key }
}

#[cfg(windows)]
fn default_service_file() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| {
        let drive = env::var_os("HOMEDRIVE")?;
        let home = env::var_os("HOMEPATH")?;
        let mut path = PathBuf::from(drive);
        path.push(home);
        Some(path.into_os_string())
    })?;
    Some(PathBuf::from(home).join(".pg_service.conf"))
}

#[cfg(not(windows))]
fn default_service_file() -> Option<PathBuf> {
    env::var_os("HOME").map(|path| PathBuf::from(path).join(".pg_service.conf"))
}

impl Database {
    pub fn start(options: ConnectionOptions, cfg: &config::Postgres) -> (Arc<Self>, Writer) {
        let ping_timeout = options.ping_timeout;
        let max_lifetime_negative = options.max_lifetime_negative;
        let max_lifetime_jitter = options.max_lifetime_jitter;
        let max_lifetime_jitter_negative = options.max_lifetime_jitter_negative;
        let max_connections = options.max_connections;
        let min_idle_connections = options.min_idle_connections;
        let health_check_period = options.health_check_period;
        let migrations = MigrationSettings::from_config(cfg);
        let pool = PgPoolOptions::new()
            .max_connections(options.max_connections)
            .min_connections(options.min_connections)
            .max_lifetime(options.max_lifetime)
            .max_lifetime_negative(max_lifetime_negative)
            .max_lifetime_jitter(max_lifetime_jitter)
            .max_lifetime_jitter_negative(max_lifetime_jitter_negative)
            .maintenance_interval(health_check_period)
            .idle_timeout(options.idle_timeout)
            .idle_timeout_negative(options.idle_timeout_negative)
            .test_before_acquire(false)
            .before_acquire(move |connection, metadata| {
                Box::pin(async move {
                    if metadata.idle_for <= Duration::from_secs(1) {
                        return Ok(true);
                    }
                    let ping = sqlx::Connection::ping(connection);
                    let healthy = match ping_timeout {
                        Some(timeout) => time::timeout(timeout, ping)
                            .await
                            .is_ok_and(|result| result.is_ok()),
                        None => ping.await.is_ok(),
                    };
                    Ok(healthy)
                })
            })
            .connect_lazy_with(options.options);
        let (queue, rx) = mpsc::channel(8192);
        let (startup_tx, startup_rx) = oneshot::channel();
        let db = Arc::new(Self {
            pool,
            max_connections,
            min_idle_connections,
            health_check_period,
            migrations: migrations.clone(),
            queue,
            pending_requests: AtomicU64::new(0),
            migrated: AtomicBool::new(false),
            counters: Counters::default(),
            visitors: visitors::Pending::default(),
        });
        let stop = CancellationToken::new();
        let task = tokio::spawn(db.clone().run(
            rx,
            stop.clone(),
            cfg.retention_days,
            purge_interval(cfg.purge_interval_minutes),
            cfg.migrations_run,
            migrations,
            startup_tx,
        ));
        (
            db,
            Writer {
                stop,
                task,
                startup: Some(startup_rx),
            },
        )
    }

    pub fn count_request(&self) {
        self.pending_requests.fetch_add(1, Relaxed);
    }

    pub async fn request_stats(&self) -> Result<u64, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let persisted: i64 = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar("SELECT total_requests FROM waf_request_stats WHERE id")
                .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok((persisted.max(0) as u64).wrapping_add(self.pending_requests.load(Relaxed)))
    }

    pub fn enqueue(&self, event: Arc<Event>) -> bool {
        if self.queue.try_send(event).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
            false
        } else {
            true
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
        self.ping().await
    }

    pub async fn ping(&self) -> bool {
        self.ping_result().await.is_ok()
    }

    pub async fn ping_result(&self) -> Result<(), sqlx::Error> {
        let mut connection = self.pool.acquire().await?;
        sqlx::Connection::ping(&mut *connection).await
    }

    pub async fn history(&self, filter: &Filter) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<
                _,
                (
                    i64,
                    ::time::OffsetDateTime,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                ),
            >(
                "SELECT id, ts, COALESCE(site, ''), COALESCE(ip, ''), COALESCE(method, ''),
                        COALESCE(path, ''), COALESCE(category, ''), COALESCE(rule, ''),
                        COALESCE(severity, 'medium'), COALESCE(action, ''),
                        COALESCE(user_agent, ''), COALESCE(detail, '')
                 FROM waf_events
                 WHERE ($1 = '' OR site = $1) AND ($2 = '' OR category = $2)
                   AND ($3 = '' OR severity = $3) AND ($4 = '' OR ip = $4)
                   AND ($5 = '' OR detail = 'ray=' || $5 OR detail LIKE 'ray=' || $5 || ';%')
                   AND ($6 = 0 OR id < $6)
                 ORDER BY ts DESC, id DESC
                 LIMIT $7",
            )
            .bind(&filter.site)
            .bind(&filter.category)
            .bind(&filter.severity)
            .bind(&filter.ip)
            .bind(&filter.ray)
            .bind(filter.before_id.unwrap_or_default())
            .bind(filter.limit as i64)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        rows.into_iter()
            .map(
                |(
                    id,
                    timestamp,
                    site,
                    ip,
                    method,
                    path,
                    category,
                    rule,
                    severity,
                    action,
                    user_agent,
                    detail,
                )| {
                    let timestamp = timestamp
                        .format(&::time::format_description::well_known::Rfc3339)
                        .map_err(|_| {
                            sqlx::Error::Protocol("invalid event timestamp".to_owned())
                        })?;
                    Ok(serde_json::json!({"id":id,"time":timestamp,"site":site,"ip":ip,"method":method,"path":path,"category":category,"rule":rule,"severity":severity,"action":action,"user_agent":user_agent,"detail":detail}))
                },
            )
            .collect()
    }

    pub async fn event_stats(
        &self,
    ) -> Result<(i64, std::collections::BTreeMap<String, i64>), sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<_, (String, i64)>(
                "SELECT category, event_count FROM waf_event_stats ORDER BY category",
            )
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        let mut total = 0_i64;
        let mut by_category = std::collections::BTreeMap::new();
        for (category, count) in rows {
            total = total.wrapping_add(count);
            by_category.insert(category, count);
        }
        Ok((total, by_category))
    }

    pub async fn stats(&self) -> Result<Stats, sqlx::Error> {
        let total_requests = self.request_stats().await?;
        let (total_events, categories) = self.event_stats().await?;
        Ok(Stats {
            total_requests,
            total_events: total_events.max(0) as u64,
            by_category: categories
                .into_iter()
                .map(|(category, count)| (category, count.max(0) as u64))
                .collect(),
        })
    }

    pub async fn top_ips(&self, hours: i32, limit: i32) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<
                _,
                (
                    String,
                    i64,
                    Vec<String>,
                    Vec<String>,
                    ::time::OffsetDateTime,
                ),
            >(
                "WITH recent AS (
                    SELECT * FROM waf_ip_hour_stats
                    WHERE bucket >= date_trunc('hour', now() - make_interval(hours => $1))
                 ), ranked AS (
                    SELECT ip, sum(event_count)::bigint AS count, max(last_seen) AS last_seen
                    FROM recent GROUP BY ip ORDER BY count DESC LIMIT $2
                 )
                 SELECT ranked.ip, ranked.count,
                        COALESCE(array_agg(DISTINCT recent.category)
                                 FILTER (WHERE recent.category <> ''), ARRAY[]::text[]),
                        COALESCE(array_agg(DISTINCT recent.site)
                                 FILTER (WHERE recent.site <> ''), ARRAY[]::text[]),
                        ranked.last_seen
                 FROM ranked JOIN recent USING (ip)
                 GROUP BY ranked.ip, ranked.count, ranked.last_seen
                 ORDER BY ranked.count DESC",
            )
            .bind(hours)
            .bind(limit)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        rows.into_iter()
            .map(|(ip, count, categories, sites, last_seen)| {
                let last_seen = last_seen
                    .format(&::time::format_description::well_known::Rfc3339)
                    .map_err(|_| sqlx::Error::Protocol("invalid IP last-seen timestamp".into()))?;
                Ok(serde_json::json!({"ip":ip,"count":count,"categories":categories,"sites":sites,"last_seen":last_seen}))
            })
            .collect()
    }

    pub fn is_ban_capacity_error(error: &sqlx::Error) -> bool {
        matches!(error, sqlx::Error::Protocol(message) if message.to_string().starts_with("active IP ban capacity"))
    }

    pub async fn active_bans(&self) -> Result<Vec<BanRecord>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(pool)
                .await?;
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
            )
            .fetch_one(pool)
            .await?;
            if count > MAX_ACTIVE_IP_BANS {
                return Err(sqlx::Error::Protocol(
                    format!(
                        "active IP ban count {count} exceeds capacity {MAX_ACTIVE_IP_BANS}"
                    )
                    .into(),
                ));
            }
            sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    String,
                    ::time::OffsetDateTime,
                    Option<::time::OffsetDateTime>,
                ),
            >(
                "SELECT ip, COALESCE(reason, ''), COALESCE(source, ''), created_at, expires_at FROM waf_ip_bans
             WHERE expires_at IS NULL OR expires_at > clock_timestamp() ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|rows| {
            rows.into_iter()
                .map(|(ip, reason, source, created_at, expires_at)| BanRecord {
                    ip,
                    reason,
                    source,
                    created_at,
                    expires_at,
                })
                .collect()
        })
    }

    pub async fn is_banned(&self, ip: &str) -> Result<bool, sqlx::Error> {
        let pool = self.migrated_pool()?;
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM waf_ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > now()))"
        ).bind(ip).fetch_one(pool).await
    }

    pub async fn add_ban(
        &self,
        ip: &str,
        reason: &str,
        source: &str,
        expires_at: Option<::time::OffsetDateTime>,
    ) -> Result<Option<::time::OffsetDateTime>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(IP_BAN_CAPACITY_LOCK)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(&mut *tx)
                .await?;
            let already_active: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM waf_ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > clock_timestamp()))",
            )
            .bind(ip)
            .fetch_one(&mut *tx)
            .await?;
            if !already_active {
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
                )
                .fetch_one(&mut *tx)
                .await?;
                if count >= MAX_ACTIVE_IP_BANS {
                    return Err(sqlx::Error::Protocol(
                        format!("active IP ban capacity {MAX_ACTIVE_IP_BANS} reached").into(),
                    ));
                }
            }
            let expires = sqlx::query_scalar::<_, Option<::time::OffsetDateTime>>(
                "INSERT INTO waf_ip_bans (ip, reason, source, expires_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
             expires_at = EXCLUDED.expires_at, created_at = now()
             RETURNING expires_at",
            )
            .bind(ip)
            .bind(reason)
            .bind(source)
            .bind(expires_at)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(expires)
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn add_ban_for_hours(
        &self,
        ip: &str,
        reason: &str,
        source: &str,
        hours: i32,
    ) -> Result<Option<::time::OffsetDateTime>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let expires_at = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar::<_, Option<::time::OffsetDateTime>>(
                "SELECT CASE WHEN $1 > 0 THEN clock_timestamp() + make_interval(hours => $1) END",
            )
            .bind(hours)
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        self.add_ban(ip, reason, source, expires_at).await
    }

    pub async fn add_auto_bans(
        &self,
        ips: &[String],
        reasons: &[String],
        hours: i32,
    ) -> Result<Vec<(String, String, Option<::time::OffsetDateTime>)>, sqlx::Error> {
        if ips.len() != reasons.len() {
            return Err(sqlx::Error::Protocol("invalid automatic ban batch".into()));
        }
        if ips.is_empty() {
            return Ok(Vec::new());
        }
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(IP_BAN_CAPACITY_LOCK)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(&mut *tx)
                .await?;
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
            )
            .fetch_one(&mut *tx)
            .await?;
            let remaining = (MAX_ACTIVE_IP_BANS - count).max(0);
            let inserted = sqlx::query_as::<
                _,
                (String, String, Option<::time::OffsetDateTime>),
            >(
                "WITH candidates AS (
                    SELECT DISTINCT ON (candidate.ip) candidate.ip, candidate.reason
                    FROM unnest($1::text[], $2::text[]) AS candidate(ip, reason)
                    ORDER BY candidate.ip
                 ), active_existing AS (
                    SELECT c.ip, c.reason FROM candidates c
                    JOIN waf_ip_bans b ON b.ip = c.ip
                    WHERE b.expires_at IS NULL OR b.expires_at > clock_timestamp()
                 ), new_candidates AS (
                    SELECT c.ip, c.reason FROM candidates c
                    WHERE NOT EXISTS (
                        SELECT 1 FROM waf_ip_bans b WHERE b.ip = c.ip
                          AND (b.expires_at IS NULL OR b.expires_at > clock_timestamp())
                    )
                    ORDER BY c.ip LIMIT $4
                 ), selected AS (
                    SELECT ip, reason FROM active_existing
                    UNION ALL
                    SELECT ip, reason FROM new_candidates
                 )
                 INSERT INTO waf_ip_bans (ip, reason, source, expires_at)
                 SELECT ip, reason, 'auto',
                    CASE WHEN $3 <> 0 THEN clock_timestamp() + make_interval(hours => $3) END
                 FROM selected
                 ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
                    expires_at = EXCLUDED.expires_at, created_at = now()
                 RETURNING ip, reason, expires_at",
            )
            .bind(ips)
            .bind(reasons)
            .bind(hours)
            .bind(remaining)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(inserted)
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn remove_ban(&self, ip: &str) -> Result<(), sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(
            QUERY_TIMEOUT,
            sqlx::query("DELETE FROM waf_ip_bans WHERE ip = $1")
                .bind(ip)
                .execute(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|_| ())
    }

    pub async fn record_identity_link(
        &self,
        account_ref: &str,
        old_ip: &str,
        new_ip: &str,
        vouched: bool,
    ) -> Result<(), sqlx::Error> {
        let pool = self.migrated_pool()?;
        let old_ip = (!old_ip.is_empty()).then_some(old_ip);
        time::timeout(QUERY_TIMEOUT, sqlx::query(
            "INSERT INTO waf_identity_links (account_ref, old_ip, new_ip, vouched) VALUES ($1, $2, $3, $4)"
        ).bind(account_ref).bind(old_ip).bind(new_ip).bind(vouched).execute(pool)).await
            .map_err(|_| sqlx::Error::PoolTimedOut)?.map(|_| ())
    }

    pub async fn ban_candidates(
        &self,
        hours: i32,
        threshold: i64,
    ) -> Result<Vec<BanCandidate>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(Duration::from_secs(10), sqlx::query_as::<_, (String, i64, Vec<String>, i64, i64)>(
            "SELECT e.ip, count(*) AS count, COALESCE(array_agg(DISTINCT e.category), ARRAY[]::text[]),
             count(DISTINCT NULLIF(e.rule, '')), count(DISTINCT e.category)
             FROM waf_events e WHERE e.ts > now() - make_interval(hours => $1) AND e.action = 'blocked'
             AND e.category NOT IN ('reputation', 'limit', 'rate_limit', 'data_leak', 'path_shield', 'reader_shield', 'bad_user_agent', 'reconnaissance')
             AND e.ip <> '' AND NOT EXISTS (SELECT 1 FROM waf_ip_bans b WHERE b.ip = e.ip AND (b.expires_at IS NULL OR b.expires_at > now()))
             GROUP BY e.ip HAVING count(*) >= $2 AND count(DISTINCT NULLIF(e.rule, '')) >= 2
             ORDER BY count DESC LIMIT 500"
        ).bind(hours).bind(threshold).fetch_all(pool)).await.map_err(|_| sqlx::Error::PoolTimedOut)?
            .map(|rows| rows.into_iter().map(|(ip, count, categories, unique_rules, unique_categories)| BanCandidate { ip, count, categories, unique_rules, unique_categories }).collect())
    }

    pub async fn offenders(
        &self,
        hours: i32,
        threshold: i64,
        days: i64,
    ) -> Result<Vec<Offender>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<_, (String, i64, i64, Vec<String>)>(
                "SELECT e.ip, count(*) AS count, count(DISTINCT date_trunc('day', e.ts)) AS days,
             COALESCE(array_agg(DISTINCT e.category), ARRAY[]::text[])
             FROM waf_events e WHERE e.ts > now() - make_interval(hours => $1) AND e.ip <> ''
             AND e.category NOT IN ('reputation', 'test', 'closing') GROUP BY e.ip
             HAVING count(*) >= $2 AND count(DISTINCT date_trunc('day', e.ts)) >= $3
             ORDER BY count DESC LIMIT 1000",
            )
            .bind(hours)
            .bind(threshold)
            .bind(days)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|rows| {
            rows.into_iter()
                .map(|(ip, count, days, categories)| Offender {
                    ip,
                    count,
                    days,
                    categories,
                })
                .collect()
        })
    }

    pub(crate) fn migrated_pool(&self) -> Result<&PgPool, sqlx::Error> {
        self.migrated
            .load(Relaxed)
            .then_some(&self.pool)
            .ok_or(sqlx::Error::PoolTimedOut)
    }

    pub async fn migration_summary(&self) -> Result<MigrationSummary, sqlx::Error> {
        self.migration_summary_with_timeout(QUERY_TIMEOUT).await
    }

    async fn migration_summary_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<MigrationSummary, sqlx::Error> {
        time::timeout(timeout, async {
            let table = &self.migrations.table;
            let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(table)
                .fetch_one(&self.pool)
                .await?;
            let rows = if exists {
                sqlx::query_as::<_, (i64, String, String, ::time::OffsetDateTime, i32)>(
                    AssertSqlSafe(format!(
                        "SELECT id, name, checksum, applied_at, duration_ms FROM {table} ORDER BY id"
                    )),
                )
                .fetch_all(&self.pool)
                .await?
            } else {
                Vec::new()
            };
            let pending = GO_MIGRATIONS
                .iter()
                .filter(|(id, _, _)| !rows.iter().any(|row| row.0 == *id))
                .map(|&(id, name, _)| MigrationItem {
                    id,
                    name: name.to_owned(),
                    applied_at: None,
                    duration_ms: None,
                    note: None,
                })
                .collect::<Vec<_>>();
            let mut applied = Vec::new();
            let mut drifted = Vec::new();
            let mut unknown = Vec::new();
            for (id, name, checksum, applied_at, duration_ms) in rows {
                let definition = GO_MIGRATIONS.iter().find(|entry| entry.0 == id);
                let mut item = MigrationItem {
                    id,
                    name: name.clone(),
                    applied_at: Some(go_migration_timestamp(applied_at)),
                    duration_ms: (duration_ms != 0).then_some(i64::from(duration_ms)),
                    note: None,
                };
                applied.push(item.clone());
                match definition {
                    Some((_, expected_name, _)) if !name.eq_ignore_ascii_case(expected_name) => {
                        item.note = Some(format!("name was {name:?}, now {expected_name:?}"));
                        drifted.push(item);
                    }
                    Some((_, _, expected_checksum)) if checksum != *expected_checksum => {
                        item.note = Some("SQL changed after it was applied".to_owned());
                        drifted.push(item);
                    }
                    None => {
                        item.note =
                            Some("recorded in the database but unknown to this build".to_owned());
                        unknown.push(item);
                    }
                    _ => {}
                }
            }
            Ok(MigrationSummary {
                table: table.clone(),
                clean: pending.is_empty() && drifted.is_empty(),
                applied,
                pending,
                drifted,
                unknown,
            })
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    async fn rust_migration_counts(&self) -> Result<(usize, usize), sqlx::Error> {
        let exists: bool =
            sqlx::query_scalar("SELECT to_regclass('waf_rust_migrations') IS NOT NULL")
                .fetch_one(&self.pool)
                .await?;
        if !exists {
            return Ok((MIGRATIONS.len(), 0));
        }
        let applied = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT version, checksum FROM waf_rust_migrations",
        )
        .fetch_all(&self.pool)
        .await?;
        let pending = MIGRATIONS
            .iter()
            .filter(|(version, _, _)| !applied.iter().any(|entry| entry.0 == *version))
            .count();
        let drifted = MIGRATIONS
            .iter()
            .filter(|(version, _, migration)| {
                let checksum = migration_checksum(migration);
                applied
                    .iter()
                    .find(|entry| entry.0 == *version)
                    .is_some_and(|entry| {
                        !migration_checksum_matches(*version, &entry.1, checksum.as_ref())
                    })
            })
            .count();
        Ok((pending, drifted))
    }

    async fn migrate(&self) -> Result<(), sqlx::Error> {
        let pooled = self.pool.acquire().await?;
        let mut connection = pooled.detach();
        if let Err(error) =
            acquire_migration_lock(&mut connection, self.migrations.lock_timeout).await
        {
            let _ = connection.close().await;
            return Err(error);
        }
        let result = self.migrate_locked(&mut connection).await;
        release_migration_lock(&mut connection).await;
        let _ = connection.close().await;
        result
    }

    async fn migrate_locked(&self, connection: &mut PgConnection) -> Result<(), sqlx::Error> {
        let table = &self.migrations.table;
        let mut tx = connection.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE TABLE IF NOT EXISTS waf_rust_migrations (
                 version BIGINT PRIMARY KEY,
                 checksum BYTEA NOT NULL
             );
             ALTER TABLE waf_rust_migrations ADD COLUMN IF NOT EXISTS applied_at TIMESTAMPTZ,
                 ADD COLUMN IF NOT EXISTS duration_ms BIGINT;
             CREATE TABLE IF NOT EXISTS {table} (
                 id BIGINT PRIMARY KEY,
                 name TEXT NOT NULL,
                 checksum TEXT NOT NULL,
                 applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                 duration_ms INTEGER NOT NULL DEFAULT 0
             );"
        )))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let applied_rust = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT version, checksum FROM waf_rust_migrations ORDER BY version",
        )
        .fetch_all(&mut *connection)
        .await?;
        for (version, _) in &applied_rust {
            if !MIGRATIONS.iter().any(|migration| migration.0 == *version) {
                tracing::warn!(
                    version,
                    "PostgreSQL Rust migration is recorded but unknown to this build; ignoring"
                );
            }
        }
        let max_applied_rust = applied_rust
            .iter()
            .map(|migration| migration.0)
            .max()
            .unwrap_or_default();

        let mut tx = connection.begin().await?;
        let applied_go = sqlx::query_as::<_, (i64, String, String)>(AssertSqlSafe(format!(
            "SELECT id, name, checksum FROM {table} ORDER BY id"
        )))
        .fetch_all(&mut *tx)
        .await?;
        let mut drifted_go = Vec::new();
        for (id, applied_name, applied_checksum) in applied_go {
            match GO_MIGRATIONS.iter().find(|migration| migration.0 == id) {
                Some((_, expected_name, expected_checksum)) => {
                    let reason = if !applied_name.eq_ignore_ascii_case(expected_name) {
                        Some(format!("name was {applied_name:?}, now {expected_name:?}"))
                    } else if applied_checksum != *expected_checksum {
                        Some("SQL changed after it was applied".to_owned())
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        drifted_go.push((id, applied_name, reason));
                    }
                }
                None => tracing::warn!(
                    id,
                    name = %applied_name,
                    "PostgreSQL migration is recorded but unknown to this build; ignoring"
                ),
            }
        }
        if !drifted_go.is_empty() {
            let mut details = String::new();
            for (id, name, reason) in &drifted_go {
                details.push_str(&format!("\n  {id} {name}: {reason}"));
            }
            if self.migrations.allow_drift {
                tracing::warn!(
                    "migrate: WARNING: applied migrations were modified (drift allowed):{details}"
                );
            } else {
                return Err(sqlx::Error::Protocol(
                    format!(
                        "migrate: applied migration was modified; edit history only through a new migration (WAF_DB_MIGRATIONS_ALLOW_DRIFT=true overrides in development):{details}"
                    )
                    .into(),
                ));
            }
        }
        tx.commit().await?;

        for &(version, name, migration) in MIGRATIONS {
            let mut tx = connection.begin().await?;
            let checksum = migration_checksum(migration);
            let applied: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT checksum FROM waf_rust_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some(applied) = applied {
                if !migration_checksum_matches(version, &applied, checksum.as_ref()) {
                    let detail = format!("migration {version} checksum mismatch");
                    if self.migrations.allow_drift {
                        tracing::warn!(%detail, "PostgreSQL migration drift is allowed");
                    } else {
                        return Err(sqlx::Error::Protocol(detail));
                    }
                }
            } else {
                if version < max_applied_rust {
                    tracing::warn!(
                        version,
                        name,
                        "applying PostgreSQL Rust migration out of order"
                    );
                }
                let started = std::time::Instant::now();
                sqlx::raw_sql(migration).execute(&mut *tx).await?;
                sqlx::query(
                    "INSERT INTO waf_rust_migrations (version, checksum, applied_at, duration_ms)
                             VALUES ($1, $2, now(), $3)",
                )
                .bind(version)
                .bind(checksum.as_ref())
                .bind(started.elapsed().as_millis() as i64)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        for &(id, name, checksum) in GO_MIGRATIONS {
            let mut tx = connection.begin().await?;
            let applied: Option<(String, String)> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT name, checksum FROM {table} WHERE id = $1"
            )))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            match applied {
                Some((applied_name, applied_checksum))
                    if (!applied_name.eq_ignore_ascii_case(name)
                        || applied_checksum != checksum)
                        && !self.migrations.allow_drift =>
                {
                    return Err(sqlx::Error::Protocol(format!(
                        "Go migration {id} {name} differs from the applied migration"
                    )));
                }
                Some(_) => {}
                None => {
                    sqlx::query(AssertSqlSafe(format!(
                        "INSERT INTO {table} (id, name, checksum, duration_ms) VALUES ($1, $2, $3, 0)"
                    )))
                    .bind(id)
                    .bind(name)
                    .bind(checksum)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await?;
        }
        Ok(())
    }

    async fn prepare_schema(&self, migrations_run: bool) -> Result<(), sqlx::Error> {
        if migrations_run {
            return self.migrate().await;
        }
        let summary = self
            .migration_summary_with_timeout(self.migrations.timeout)
            .await?;
        let (rust_pending, rust_drifted) = self.rust_migration_counts().await?;
        let pending = summary.pending.len() + rust_pending;
        let drifted = summary.drifted.len() + rust_drifted;
        if pending > 0 || drifted > 0 {
            tracing::warn!(
                pending,
                drifted,
                "PostgreSQL migrations_run kapalı; şema güncel olmayabilir"
            );
        }
        Ok(())
    }

    async fn run(
        self: Arc<Self>,
        mut queue: mpsc::Receiver<Arc<Event>>,
        stop: CancellationToken,
        retention_days: i64,
        purge_interval: Duration,
        migrations_run: bool,
        migrations: MigrationSettings,
        startup: oneshot::Sender<Result<(), String>>,
    ) {
        let startup_result = tokio::select! {
            biased;
            () = stop.cancelled() => {
                let _ = startup.send(Err("PostgreSQL startup cancelled".to_owned()));
                return;
            }
            result = time::timeout(Duration::from_secs(10), self.ping_result()) => match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("PostgreSQL connection timed out".to_owned()),
            }
        };
        if let Err(error) = startup_result {
            let _ = startup.send(Err(error));
            return;
        }
        let startup_result =
            match time::timeout(migrations.timeout, self.prepare_schema(migrations_run)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("PostgreSQL migration timed out".to_owned()),
            };
        if let Err(error) = startup_result {
            let _ = startup.send(Err(error));
            return;
        }
        self.migrated.store(true, Relaxed);
        let _ = startup.send(Ok(()));

        let mut batch = Vec::with_capacity(BATCH_SIZE);
        let mut visitors = None;
        let mut flush = time::interval(Duration::from_secs(1));
        let mut purge = time::interval(purge_interval);
        let mut health = time::interval(self.health_check_period);
        flush.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        purge.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        health.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        flush.tick().await;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    queue.close();
                    while let Some(event) = queue.recv().await {
                        if batch.len() == BATCH_SIZE && !self.flush(&mut batch, true).await {
                            self.counters.dropped.fetch_add(1, Relaxed);
                            while queue.recv().await.is_some() {
                                self.counters.dropped.fetch_add(1, Relaxed);
                            }
                            break;
                        }
                        batch.push(event);
                    }
                    self.flush(&mut batch, true).await;
                    while self.visitors.flush(&self.pool, &mut visitors).await {}
                    let lost = self.pending_requests.swap(0, Relaxed);
                    self.counters.request_dropped.fetch_add(lost, Relaxed);
                    return;
                }
                _ = flush.tick() => {
                    let _ = self.flush(&mut batch, false).await;
                    self.visitors.flush(&self.pool, &mut visitors).await;
                },
                _ = purge.tick() => {
                    match time::timeout(RETENTION_TIMEOUT, self.purge(retention_days)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => tracing::warn!(%err, "PostgreSQL event retention failed"),
                        Err(_) => tracing::warn!("PostgreSQL event retention timed out"),
                    }
                }
                _ = health.tick() => self.fill_min_idle().await,
                event = queue.recv(), if batch.len() < BATCH_SIZE => {
                    let Some(event) = event else { return };
                    batch.push(event);
                    if batch.len() == BATCH_SIZE {
                        let _ = self.flush(&mut batch, false).await;
                    }
                }
            }
        }
    }

    async fn fill_min_idle(&self) {
        let mut held = Vec::new();
        while let Some(connection) = self.pool.try_acquire() {
            held.push(connection);
        }
        let target = (self.min_idle_connections as usize).saturating_sub(held.len());
        let capacity = (self.max_connections - self.pool.size()) as usize;
        let to_create = target.min(capacity);
        let mut opened = Vec::with_capacity(to_create);
        for _ in 0..to_create {
            match self.pool.acquire().await {
                Ok(connection) => opened.push(connection),
                Err(error) => {
                    tracing::warn!(%error, "PostgreSQL minimum idle connections refill failed");
                    break;
                }
            }
        }
        drop(opened);
        drop(held);
    }

    async fn flush(&self, batch: &mut Vec<Arc<Event>>, final_flush: bool) -> bool {
        let mut events_written = true;
        if !batch.is_empty() {
            let mut last_error = None;
            for attempt in 1..=FLUSH_ATTEMPTS {
                let result = time::timeout(FLUSH_TIMEOUT, self.flush_batch(batch))
                    .await
                    .unwrap_or(Err(sqlx::Error::PoolTimedOut));
                match result {
                    Ok(()) => {
                        self.counters.written.fetch_add(batch.len() as u64, Relaxed);
                        last_error = None;
                        break;
                    }
                    Err(error) => {
                        self.counters.write_errors.fetch_add(1, Relaxed);
                        last_error = Some(error);
                        if attempt < FLUSH_ATTEMPTS {
                            time::sleep(Duration::from_millis(attempt as u64 * 100)).await;
                        }
                    }
                }
            }
            if let Some(error) = last_error {
                tracing::warn!(%error, count = batch.len(), attempts = FLUSH_ATTEMPTS, "PostgreSQL event batch failed");
                events_written = false;
                if final_flush {
                    self.counters.dropped.fetch_add(batch.len() as u64, Relaxed);
                    batch.clear();
                }
            } else {
                batch.clear();
            }
        }

        let requests = self.pending_requests.swap(0, Relaxed);
        if requests == 0 {
            return events_written;
        }
        let deadline = time::Instant::now() + FLUSH_TIMEOUT;
        let mut last_error = None;
        for attempt in 1..=FLUSH_ATTEMPTS {
            let result = time::timeout_at(
                deadline,
                sqlx::query(
                    "UPDATE waf_request_stats SET total_requests = total_requests + $1,
                     updated_at = now() WHERE id",
                )
                .bind(requests as i64)
                .execute(&self.pool),
            )
            .await
            .unwrap_or(Err(sqlx::Error::PoolTimedOut));
            match result {
                Ok(_) => {
                    last_error = None;
                    break;
                }
                Err(error) => {
                    self.counters.request_write_errors.fetch_add(1, Relaxed);
                    last_error = Some(error);
                    if attempt < FLUSH_ATTEMPTS {
                        time::sleep(Duration::from_millis(attempt as u64 * 100)).await;
                    }
                }
            }
        }
        if let Some(error) = last_error {
            if final_flush {
                self.counters.request_dropped.fetch_add(requests, Relaxed);
                tracing::warn!(%error, requests, attempts = FLUSH_ATTEMPTS, "PostgreSQL request counter failed permanently");
            } else {
                self.pending_requests.fetch_add(requests, Relaxed);
                tracing::warn!(%error, requests, "PostgreSQL request counter flush failed; retrying later");
            }
        }
        events_written
    }

    async fn flush_batch(&self, batch: &[Arc<Event>]) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        if !batch.is_empty() {
            sqlx::query(
                "INSERT INTO waf_events (ts, site, ip, method, path, category, rule, severity, action, user_agent, detail)
                 SELECT time, site, ip, method, path, category, rule, severity, action, user_agent, detail
                 FROM jsonb_to_recordset($1) AS e(time timestamptz, site text, ip text, method text, path text,
                     category text, rule text, severity text, action text, user_agent text, detail text)",
            )
            .bind(Json(batch))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }

    async fn purge(&self, retention_days: i64) -> Result<(), sqlx::Error> {
        let retention_days = i32::try_from(retention_days).map_err(|_| {
            sqlx::Error::Protocol("retention_days exceeds PostgreSQL interval range".into())
        })?;
        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM waf_events WHERE ts < now() - make_interval(days => $1)")
            .bind(retention_days)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM waf_identity_links WHERE created_at < now() - make_interval(days => $1)",
        )
        .bind(retention_days)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM waf_rust_visitor_slots WHERE slot < floor(EXTRACT(EPOCH FROM now() - make_interval(days => $1)) / 300)",
        )
        .bind(retention_days)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM waf_rust_visitor_batches WHERE written_at < now() - interval '30 days'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM waf_rust_identity_trust WHERE expires_at <= now()")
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
