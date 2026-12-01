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

mod connection;
mod migrations;
pub use connection::options;
mod bans;
mod history;
mod writer;

pub mod rpc;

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

impl Database {}
