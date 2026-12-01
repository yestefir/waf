use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::timeout_at,
};
use waf::{modruntime::parse_duration, module::CallContext};

use crate::{page_assets, path_policy::AllowedPaths};

const STATE_CACHE_TTL: Duration = Duration::from_secs(1);
const STATE_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_SITES: usize = 256;

mod auth;
mod page;
pub mod rpc;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    pages_dir: Option<PathBuf>,
    turnstile_site_key: String,
    logout_path: String,
    redis_url: String,
    state_key: String,
    version_key: String,
    auth_url: Option<String>,
    auth_origin: Option<String>,
    proxy_token_header: String,
    access_cookie: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    sites: BTreeMap<String, SitePolicy>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SitePolicy {
    /// `false` keeps the site online even while every other site is in maintenance.
    enabled: Option<bool>,
    /// Page files that replace the default maintenance page for this site.
    pages_dir: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            pages_dir: None,
            turnstile_site_key: String::new(),
            logout_path: "/auth/logout".into(),
            redis_url: String::new(),
            state_key: "waf:maintenance:state".into(),
            version_key: "waf:maintenance:version".into(),
            auth_url: None,
            auth_origin: None,
            proxy_token_header: "X-WAF-Proxy-Token".into(),
            access_cookie: "access_token".into(),
            login_pages: AllowedPaths::patterns([r"^/auth/login$"]),
            auth_paths: AllowedPaths::patterns([
                r"^/auth/(?:login|refresh|logout)$",
                r"^/auth/two-factor/",
                r"^/auth/maintenance/(?:login|refresh)$",
                r"^/auth/maintenance/two-factor/",
            ]),
            static_paths: AllowedPaths::default(),
            sites: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub enabled: bool,
    pub version: u64,
}

struct Cached {
    state: Option<State>,
    stale: bool,
    loaded_at: Option<Instant>,
    retry_at: Option<Instant>,
}

pub enum SetError {
    Stale,
    Unavailable,
    UnknownSite,
    ExcludedSite,
}

/// One switch: the global one, or the one of a single site.
struct Slot {
    state_key: String,
    version_key: String,
    cached: RwLock<Cached>,
}

impl Slot {
    fn new(state_key: String, version_key: String, shared: bool) -> Arc<Self> {
        Arc::new(Self {
            state_key,
            version_key,
            cached: RwLock::new(Cached {
                state: (!shared).then(State::default),
                stale: false,
                loaded_at: None,
                retry_at: None,
            }),
        })
    }
}

/// A site's switch and what it means for traffic.
#[derive(Serialize)]
pub struct SiteView {
    pub enabled: bool,
    pub version: u64,
    /// `false` when the configuration excludes the site from maintenance.
    pub managed: bool,
    /// Whether visitors of the site currently get the maintenance response.
    pub active: bool,
}

struct RedisState {
    connections: Arc<Vec<Arc<RedisPoolSlot>>>,
    permits: Arc<Semaphore>,
    dial_permits: Arc<Semaphore>,
    available: Arc<Notify>,
    pool_timeout: Duration,
    pool_fifo: bool,
    idle_timeout: Option<Duration>,
    max_idle_conns: Option<usize>,
    min_idle_conns: usize,
    warming: AtomicBool,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    dial_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    client: redis::Client,
}

struct RedisPoolSlot {
    connection: StdMutex<Option<redis::Connection>>,
    permit: Arc<Semaphore>,
    expires_at: StdMutex<Option<Instant>>,
    last_used: StdMutex<Instant>,
    connected: AtomicBool,
    max_lifetime: Option<Duration>,
    max_lifetime_jitter: Duration,
}

struct RedisPoolLease {
    slot: Arc<RedisPoolSlot>,
    slot_permit: Option<OwnedSemaphorePermit>,
    pool_permit: Option<OwnedSemaphorePermit>,
    dial_permit: Option<OwnedSemaphorePermit>,
    available: Arc<Notify>,
    connections: Arc<Vec<Arc<RedisPoolSlot>>>,
    client: redis::Client,
    dial_timeout: Option<Duration>,
    operation_deadline: Option<Instant>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    max_idle_conns: Option<usize>,
}

impl Drop for RedisPoolLease {
    fn drop(&mut self) {
        *self.slot.last_used.lock().expect("Redis slot timestamp") = Instant::now();
        self.slot_permit.take();
        self.pool_permit.take();
        self.dial_permit.take();
        self.available.notify_one();
        let Some(max_idle) = self.max_idle_conns.filter(|limit| *limit > 0) else {
            return;
        };
        let mut idle = self
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .filter(|slot| slot.permit.available_permits() > 0)
            .cloned()
            .collect::<Vec<_>>();
        if idle.len() <= max_idle {
            return;
        }
        idle.sort_by_key(|slot| *slot.last_used.lock().expect("Redis slot timestamp"));
        for slot in idle.into_iter().take_while(|_| {
            self.connections
                .iter()
                .filter(|slot| slot.connected.load(Ordering::Relaxed))
                .filter(|slot| slot.permit.available_permits() > 0)
                .count()
                > max_idle
        }) {
            let Ok(_permit) = slot.permit.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(mut connection) = slot.connection.try_lock() else {
                continue;
            };
            *connection = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
    }
}

impl RedisPoolLease {
    async fn execute<T, F>(self, command: F) -> Result<T, redis::RedisError>
    where
        T: Send + 'static,
        F: FnOnce(&mut redis::Connection) -> Result<T, redis::RedisError> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let mut connection = self.slot.connection.lock().expect("Redis slot connection");
            if connection.is_none() {
                let mut last_error = None;
                for attempt in 0..5 {
                    let dial_timeout =
                        self.operation_deadline
                            .map_or(self.dial_timeout, |deadline| {
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                Some(
                                    self.dial_timeout
                                        .map_or(remaining, |limit| limit.min(remaining)),
                                )
                            });
                    if dial_timeout.is_some_and(|timeout| timeout.is_zero()) {
                        return Err(redis::RedisError::from((
                            redis::ErrorKind::Io,
                            "Redis connection deadline exceeded",
                        )));
                    }
                    // One limit covers dialing, TLS and connection setup. Setup stays
                    // bounded by the read timeout when dialing has no limit.
                    let result = match dial_timeout.or(self.read_timeout) {
                        Some(timeout) => self.client.get_connection_with_timeout(timeout),
                        None => self.client.get_connection(),
                    };
                    match result {
                        Ok(candidate) => {
                            candidate.set_read_timeout(self.read_timeout)?;
                            candidate.set_write_timeout(self.write_timeout)?;
                            *connection = Some(candidate);
                            break;
                        }
                        Err(error) => {
                            let retry = error.is_io_error() && attempt < 4;
                            last_error = Some(error);
                            if !retry {
                                break;
                            }
                            let delay = self.operation_deadline.map_or(
                                Duration::from_millis(100),
                                |deadline| {
                                    Duration::from_millis(100)
                                        .min(deadline.saturating_duration_since(Instant::now()))
                                },
                            );
                            if delay.is_zero() {
                                break;
                            }
                            std::thread::sleep(delay);
                        }
                    }
                }
                if connection.is_none() {
                    return Err(last_error.unwrap_or_else(|| {
                        redis::RedisError::from((
                            redis::ErrorKind::Io,
                            "Redis connection attempt failed",
                        ))
                    }));
                }
            }
            let result = command(connection.as_mut().expect("Redis connection initialized"));
            match result {
                Ok(value) => {
                    if !self.slot.connected.swap(true, Ordering::Relaxed) {
                        let expires = self.slot.max_lifetime.map(|lifetime| {
                            Instant::now()
                                + jittered_lifetime(lifetime, self.slot.max_lifetime_jitter)
                        });
                        *self.slot.expires_at.lock().expect("Redis slot expiration") = expires;
                    }
                    Ok(value)
                }
                Err(error) => {
                    if error.is_io_error() {
                        *connection = None;
                        self.slot.connected.store(false, Ordering::Relaxed);
                        *self.slot.expires_at.lock().expect("Redis slot expiration") = None;
                    }
                    Err(error)
                }
            }
        })
        .await
        .map_err(|_| {
            redis::RedisError::from((redis::ErrorKind::Io, "Redis connection worker failed"))
        })?
    }
}

impl RedisState {
    async fn close(&self) {
        for slot in self.connections.iter() {
            let Ok(_permit) = slot.permit.clone().acquire_owned().await else {
                continue;
            };
            *slot.connection.lock().expect("Redis slot connection") = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
    }

    async fn acquire(&self, operation_deadline: Option<Instant>) -> Option<RedisPoolLease> {
        self.acquire_slot(false, operation_deadline).await
    }

    async fn acquire_cold(&self, operation_deadline: Option<Instant>) -> Option<RedisPoolLease> {
        self.acquire_slot(true, operation_deadline).await
    }

    async fn acquire_slot(
        &self,
        cold_only: bool,
        operation_deadline: Option<Instant>,
    ) -> Option<RedisPoolLease> {
        if operation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return None;
        }
        let mut deadline = tokio::time::Instant::now() + self.pool_timeout;
        if let Some(operation_deadline) = operation_deadline {
            deadline = deadline.min(tokio::time::Instant::from_std(operation_deadline));
        }
        let permits = self.permits.clone();
        let pool_permit = if let Ok(permit) = permits.clone().try_acquire_owned() {
            permit
        } else {
            timeout_at(deadline, permits.acquire_owned())
                .await
                .ok()?
                .ok()?
        };
        loop {
            let notified = self.available.notified();
            let mut order = (0..self.connections.len()).collect::<Vec<_>>();
            order.sort_by(|left, right| {
                let left = *self.connections[*left]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                let right = *self.connections[*right]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                if self.pool_fifo {
                    left.cmp(&right)
                } else {
                    right.cmp(&left)
                }
            });
            for index in order {
                let slot = self.connections[index].clone();
                if cold_only && slot.connected.load(Ordering::Relaxed) {
                    continue;
                }
                let Ok(slot_permit) = slot.permit.clone().try_acquire_owned() else {
                    continue;
                };
                let needs_dial = {
                    let mut connection = slot.connection.lock().expect("Redis slot connection");
                    let now = Instant::now();
                    let idle_expired = self.idle_timeout.is_some_and(|limit| {
                        now.duration_since(*slot.last_used.lock().expect("Redis slot timestamp"))
                            >= limit
                    });
                    let age_expired = slot
                        .expires_at
                        .lock()
                        .expect("Redis slot expiration")
                        .is_some_and(|expires| now >= expires);
                    if idle_expired || age_expired {
                        *connection = None;
                        *slot.expires_at.lock().expect("Redis slot expiration") = None;
                        slot.connected.store(false, Ordering::Relaxed);
                    }
                    !slot.connected.load(Ordering::Relaxed)
                };
                let dial_permit = if !needs_dial {
                    None
                } else {
                    let dial_permits = self.dial_permits.clone();
                    Some(
                        if let Ok(permit) = dial_permits.clone().try_acquire_owned() {
                            permit
                        } else {
                            timeout_at(deadline, dial_permits.acquire_owned())
                                .await
                                .ok()?
                                .ok()?
                        },
                    )
                };
                return Some(RedisPoolLease {
                    slot,
                    slot_permit: Some(slot_permit),
                    pool_permit: Some(pool_permit),
                    dial_permit,
                    available: self.available.clone(),
                    connections: self.connections.clone(),
                    client: self.client.clone(),
                    dial_timeout: self.dial_timeout,
                    operation_deadline,
                    read_timeout: self.read_timeout,
                    write_timeout: self.write_timeout,
                    max_idle_conns: self.max_idle_conns,
                });
            }
            if timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }

    async fn warm_min_idle(self: Arc<Self>) {
        let target = self
            .max_idle_conns
            .filter(|limit| *limit > 0)
            .map_or(self.min_idle_conns, |limit| limit.min(self.min_idle_conns));
        if target == 0 || self.warming.swap(true, Ordering::AcqRel) {
            return;
        }
        let connected = self
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .count();
        let mut pending = tokio::task::JoinSet::new();
        for _ in connected..target {
            let pool = self.clone();
            pending.spawn(async move {
                let Some(lease) = pool.acquire_cold(None).await else {
                    return;
                };
                let _ = lease
                    .execute(|connection| redis::cmd("PING").query::<String>(connection))
                    .await;
            });
        }
        while pending.join_next().await.is_some() {}
        self.warming.store(false, Ordering::Release);
    }

    async fn load_state(&self, slot: &Slot, operation_deadline: Instant) -> Option<State> {
        for attempt in 0..=self.max_retries {
            if Instant::now() >= operation_deadline {
                return None;
            }
            let Some(lease) = self.acquire(Some(operation_deadline)).await else {
                if attempt == self.max_retries {
                    return None;
                }
                let delay =
                    redis_retry_delay(attempt + 1, self.min_retry_delay, self.max_retry_delay);
                if timeout_at(
                    tokio::time::Instant::from_std(operation_deadline),
                    tokio::time::sleep(delay),
                )
                .await
                .is_err()
                {
                    return None;
                }
                continue;
            };
            let state_key = slot.state_key.clone();
            let version_key = slot.version_key.clone();
            let result: Result<(Option<String>, Option<String>), redis::RedisError> = lease
                .execute(move |connection| {
                    redis::cmd("MGET")
                        .arg(state_key)
                        .arg(version_key)
                        .query(connection)
                })
                .await;
            match result {
                Ok((enabled, version)) => {
                    let enabled = match enabled.as_deref() {
                        None | Some("false" | "False" | "FALSE" | "0" | "f" | "F") => false,
                        Some("true" | "True" | "TRUE" | "1" | "t" | "T") => true,
                        _ => return None,
                    };
                    let version = version.map_or(Some(0), |version| version.parse::<u64>().ok())?;
                    return Some(State { enabled, version });
                }
                Err(error) => {
                    if attempt == self.max_retries
                        || Instant::now() >= operation_deadline
                        || !redis_command_should_retry(&error)
                    {
                        return None;
                    }
                    let delay =
                        redis_retry_delay(attempt + 1, self.min_retry_delay, self.max_retry_delay);
                    if timeout_at(
                        tokio::time::Instant::from_std(operation_deadline),
                        tokio::time::sleep(delay),
                    )
                    .await
                    .is_err()
                    {
                        return None;
                    }
                }
            }
        }
        None
    }
}

pub struct Maintenance {
    redis: Option<Arc<RedisState>>,
    global: Arc<Slot>,
    site_slots: StdMutex<BTreeMap<String, Arc<Slot>>>,
    /// Sites served by this process; empty in the module, which accepts any name.
    sites: Vec<String>,
    excluded: HashSet<String>,
    state_key: String,
    version_key: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    authorizer: Option<auth::Authorizer>,
    page: page::Page,
    site_pages: BTreeMap<String, page::Page>,
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn resolve(&mut self, base: &Path) {
        self.pages_dir = page_assets::resolve_dir(self.pages_dir.take(), base, "pages");
        for site in self.sites.values_mut() {
            if let Some(dir) = &mut site.pages_dir {
                *dir = base.join(&*dir);
            }
        }
    }

    /// Site names that have settings of their own.
    pub fn site_names(&self) -> impl Iterator<Item = &str> {
        self.sites.keys().map(String::as_str)
    }
}

impl Maintenance {
    pub async fn close(&self) {
        if let Some(redis) = &self.redis {
            redis.close().await;
        }
    }

    pub fn open(
        config: &Config,
        sites: &[String],
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let site_key = std::env::var("WAF_TURNSTILE_SITE_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.turnstile_site_key.clone());
        let auth_token = std::env::var("WAF_MAINTENANCE_AUTH_TOKEN").unwrap_or_default();
        let proxy_token = std::env::var("WAF_MAINTENANCE_PROXY_TOKEN").unwrap_or_default();
        let authorizer = auth::Authorizer::open(config, &auth_token, &proxy_token)?;
        Self::build(config, sites, &site_key, authorizer).map(Some)
    }

    fn build(
        config: &Config,
        sites: &[String],
        site_key: &str,
        authorizer: Option<auth::Authorizer>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let redis = if config.redis_url.is_empty() {
            None
        } else {
            let mut url = parse_redis_url(&config.redis_url)?;
            let tcp = matches!(url.scheme(), "redis" | "rediss");
            let unix = url.scheme() == "unix";
            if !(tcp || unix)
                || unix && url.path().is_empty()
                || config.state_key.is_empty()
                || config.version_key.is_empty()
                || config.state_key == config.version_key
            {
                return Err("invalid maintenance Redis endpoint or keys".into());
            }
            let mut query: Vec<_> = url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            let mut seen = HashSet::new();
            query.reverse();
            query.retain(|(key, _)| seen.insert(key.clone()));
            query.reverse();
            let supported = [
                "db",
                "protocol",
                "client_name",
                "max_retries",
                "min_retry_backoff",
                "max_retry_backoff",
                "dial_timeout",
                "read_timeout",
                "write_timeout",
                "pool_fifo",
                "pool_size",
                "pool_timeout",
                "min_idle_conns",
                "max_idle_conns",
                "max_active_conns",
                "max_concurrent_dials",
                "conn_max_idle_time",
                "idle_timeout",
                "conn_max_lifetime",
                "max_conn_age",
                "conn_max_lifetime_jitter",
                "skip_verify",
            ];
            if query
                .iter()
                .any(|(key, _)| !supported.contains(&key.as_str()))
            {
                return Err("invalid maintenance Redis URL option".into());
            }
            validate_redis_query(&query)?;
            let option = |name: &str| {
                query
                    .iter()
                    .rev()
                    .find_map(|(key, value)| (key == name).then_some(value.as_str()))
            };
            let db = option("db")
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            if tcp {
                let path = percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy();
                let path_parts = path
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>();
                if path_parts.len() > 1
                    || path_parts
                        .first()
                        .is_some_and(|value| value.parse::<i64>().is_err())
                {
                    return Err("invalid maintenance Redis database path".into());
                }
            }
            let protocol = option("protocol")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|protocol| *protocol >= 2)
                .unwrap_or(3)
                .to_string();
            if option("skip_verify").is_some() && url.scheme() != "rediss" {
                return Err("skip_verify requires a rediss URL".into());
            }
            let skip_verify =
                option("skip_verify").is_some_and(|value| matches!(value, "true" | "1"));
            let connection_timeout =
                redis_timeout_option(option("dial_timeout"), Duration::from_secs(5))?;
            let response_timeout =
                redis_timeout_option(option("read_timeout"), Duration::from_secs(3))?;
            let write_timeout =
                redis_timeout_option(option("write_timeout"), Duration::from_secs(3))?;
            let min_retry_delay =
                redis_backoff_option(option("min_retry_backoff"), Duration::from_millis(8))?;
            let max_retry_delay =
                redis_backoff_option(option("max_retry_backoff"), Duration::from_millis(512))?;
            let pool_size = redis_pool_size(option("pool_size"))?;
            let max_active = option("max_active_conns")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .map(|value| value as usize);
            let connection_count = max_active.map_or(pool_size, |limit| limit.min(pool_size));
            let max_concurrent_dials = option("max_concurrent_dials")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .map_or(pool_size, |limit| (limit as usize).min(pool_size));
            let pool_timeout = redis_pool_timeout(
                option("pool_timeout"),
                response_timeout
                    .map(|timeout| timeout + Duration::from_secs(1))
                    .unwrap_or(Duration::from_secs(30)),
            )?;
            let pool_fifo = option("pool_fifo").is_some_and(|value| matches!(value, "true" | "1"));
            let idle_timeout = redis_pool_duration(
                option("conn_max_idle_time").or_else(|| option("idle_timeout")),
                Some(Duration::from_secs(30 * 60)),
            )?;
            let max_lifetime = redis_pool_duration(
                option("conn_max_lifetime").or_else(|| option("max_conn_age")),
                None,
            )?;
            let max_lifetime_jitter =
                redis_pool_duration(option("conn_max_lifetime_jitter"), None)?
                    .unwrap_or_default()
                    .min(max_lifetime.unwrap_or_default());
            let max_idle_conns = option("max_idle_conns")
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value > 0)
                .map(|value| value as usize);
            let min_idle_conns = option("min_idle_conns")
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value > 0)
                .map_or(0, |value| (value as usize).min(connection_count));
            let retries = match option("max_retries") {
                None | Some("") | Some("0") => 3,
                Some("-1") => 0,
                Some(value) if value.starts_with('-') => 0,
                Some(value) => value
                    .parse::<usize>()
                    .map_err(|_| "invalid maintenance Redis retry count")?,
            };
            if let Some(db) = db.filter(|_| tcp) {
                db.parse::<i64>()
                    .map_err(|_| "invalid maintenance Redis database")?;
                url.set_path(&format!("/{db}"));
            }
            query.retain(|(key, _)| {
                !(tcp && key == "db") && key != "skip_verify" && key != "protocol"
            });
            query.push(("protocol".into(), protocol));
            url.set_query(None);
            if !query.is_empty() {
                url.query_pairs_mut().extend_pairs(query.iter());
            }
            url.set_fragment((url.scheme() == "rediss" && skip_verify).then_some("insecure"));
            let client = redis::Client::open(url).map_err(|_| "invalid maintenance.redis_url")?;
            let now = Instant::now();
            let connections = (0..connection_count)
                .map(|_| {
                    Ok(Arc::new(RedisPoolSlot {
                        connection: StdMutex::new(None),
                        permit: Arc::new(Semaphore::new(1)),
                        expires_at: StdMutex::new(None),
                        last_used: StdMutex::new(now),
                        connected: AtomicBool::new(false),
                        max_lifetime,
                        max_lifetime_jitter,
                    }))
                })
                .collect::<Result<Vec<_>, redis::RedisError>>()?;
            Some(Arc::new(RedisState {
                connections: Arc::new(connections),
                permits: Arc::new(Semaphore::new(connection_count)),
                dial_permits: Arc::new(Semaphore::new(max_concurrent_dials)),
                available: Arc::new(Notify::new()),
                pool_timeout,
                pool_fifo,
                idle_timeout,
                max_idle_conns,
                min_idle_conns,
                warming: AtomicBool::new(false),
                max_retries: retries,
                min_retry_delay,
                max_retry_delay,
                dial_timeout: connection_timeout,
                read_timeout: response_timeout,
                write_timeout,
                client,
            }))
        };
        let mut assets = page_assets::Assets::new(page::BUILTIN);
        if let Some(dir) = &config.pages_dir {
            assets = assets
                .overlay(dir, page::OPTIONAL_FILES)
                .map_err(|error| format!("maintenance.pages_dir: {error}"))?;
        }
        let page = page::Page::load(&assets, &config.logout_path, site_key)
            .map_err(|error| format!("maintenance page: {error}"))?;
        let mut site_pages = BTreeMap::new();
        for (site, policy) in &config.sites {
            let Some(dir) = &policy.pages_dir else {
                continue;
            };
            let page = assets
                .clone()
                .overlay(dir, page::OPTIONAL_FILES)
                .and_then(|assets| page::Page::load(&assets, &config.logout_path, site_key))
                .map_err(|error| format!("maintenance page of site {site}: {error}"))?;
            site_pages.insert(site.clone(), page);
        }
        let excluded = config
            .sites
            .iter()
            .filter(|(_, policy)| policy.enabled == Some(false))
            .map(|(site, _)| site.clone())
            .collect();
        let store = Arc::new(Self {
            global: Slot::new(
                config.state_key.clone(),
                config.version_key.clone(),
                redis.is_some(),
            ),
            redis,
            site_slots: StdMutex::new(BTreeMap::new()),
            sites: sites.to_vec(),
            excluded,
            state_key: config.state_key.clone(),
            version_key: config.version_key.clone(),
            login_pages: config.login_pages.clone(),
            auth_paths: config.auth_paths.clone(),
            static_paths: config.static_paths.clone(),
            authorizer,
            page,
            site_pages,
        });
        if let Some(redis) = store
            .redis
            .as_ref()
            .filter(|redis| redis.min_idle_conns > 0)
            .cloned()
        {
            tokio::spawn(redis.warm_min_idle());
        }
        Ok(store)
    }

    /// Whether `site` names a site this store can switch.
    pub fn accepts(&self, site: &str) -> bool {
        if self.sites.is_empty() {
            !site.is_empty()
                && site.len() <= 128
                && !site.chars().any(|c| c.is_control() || c.is_whitespace())
        } else {
            self.sites.iter().any(|known| known == site)
        }
    }

    /// The global switch (`None`) or the switch of one site.
    fn slot(&self, site: Option<&str>) -> Option<Arc<Slot>> {
        let Some(site) = site else {
            return Some(self.global.clone());
        };
        if !self.accepts(site) {
            return None;
        }
        let mut slots = self.site_slots.lock().expect("maintenance sites");
        if let Some(slot) = slots.get(site) {
            return Some(slot.clone());
        }
        if self.sites.is_empty() && slots.len() >= MAX_SITES {
            return None;
        }
        let slot = Slot::new(
            format!("{}:site:{site}", self.state_key),
            format!("{}:site:{site}", self.version_key),
            self.redis.is_some(),
        );
        slots.insert(site.to_owned(), slot.clone());
        Some(slot)
    }

    /// Last known global state, without contacting Redis.
    pub fn state(&self) -> Option<State> {
        self.global.cached.read().expect("maintenance state").state
    }

    pub async fn current_state(
        &self,
        site: Option<&str>,
        operation_deadline: Option<Instant>,
    ) -> Option<State> {
        let slot = self.slot(site)?;
        self.refresh_inner(&slot, operation_deadline, None).await;
        slot.cached.read().expect("maintenance state").state
    }

    pub async fn current_state_with_context(
        &self,
        site: Option<&str>,
        context: &CallContext,
    ) -> Option<State> {
        let slot = self.slot(site)?;
        self.refresh_inner(&slot, context.deadline(), Some(context))
            .await;
        slot.cached.read().expect("maintenance state").state
    }

    /// The version in force when `site` is in maintenance, because of the global
    /// switch or its own. `Err` means a switch could not be read.
    pub async fn active(
        &self,
        site: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<u64>, ()> {
        if self.excluded.contains(site) {
            return Ok(None);
        }
        let global = self.read(None, context).await.ok_or(())?;
        if global.enabled {
            return Ok(Some(global.version));
        }
        if !self.accepts(site) {
            return Ok(None);
        }
        let own = self.read(Some(site), context).await.ok_or(())?;
        Ok(own.enabled.then_some(own.version))
    }

    async fn read(&self, site: Option<&str>, context: Option<&CallContext>) -> Option<State> {
        match context {
            Some(context) => self.current_state_with_context(site, context).await,
            None => self.current_state(site, None).await,
        }
    }

    /// Every site that is configured or has been switched, for the management API.
    pub async fn site_views(&self, context: Option<&CallContext>) -> BTreeMap<String, SiteView> {
        let mut names: std::collections::BTreeSet<String> = self.sites.iter().cloned().collect();
        names.extend(self.excluded.iter().cloned());
        names.extend(self.site_pages.keys().cloned());
        names.extend(
            self.site_slots
                .lock()
                .expect("maintenance sites")
                .keys()
                .cloned(),
        );
        let global = self.read(None, context).await;
        let mut views = BTreeMap::new();
        for site in names {
            let Some(own) = self.read(Some(&site), context).await else {
                continue;
            };
            let managed = !self.excluded.contains(&site);
            let active = managed && (own.enabled || global.is_some_and(|state| state.enabled));
            views.insert(
                site,
                SiteView {
                    enabled: own.enabled,
                    version: own.version,
                    managed,
                    active,
                },
            );
        }
        views
    }

    /// Health of the global switch, as reported by readiness checks.
    pub fn status(&self) -> &'static str {
        let current = self.global.cached.read().expect("maintenance state");
        if current.state.is_none() {
            "unavailable"
        } else if current.stale {
            "degraded"
        } else {
            "ok"
        }
    }

    /// Loads the global switch and those of the configured sites, so that a later
    /// Redis outage leaves every site with a last known state.
    pub async fn refresh(&self, operation_deadline: Option<Instant>) {
        self.refresh_inner(&self.global, operation_deadline, None)
            .await;
        for site in self
            .sites
            .iter()
            .filter(|site| !self.excluded.contains(*site))
        {
            self.current_state(Some(site), operation_deadline).await;
        }
    }

    async fn refresh_inner(
        &self,
        slot: &Slot,
        operation_deadline: Option<Instant>,
        context: Option<&CallContext>,
    ) {
        let Some(redis) = &self.redis else {
            return;
        };
        let now = Instant::now();
        {
            let cached = slot.cached.read().expect("maintenance state");
            if let Some(loaded_at) = cached.loaded_at
                && (now.duration_since(loaded_at) < STATE_CACHE_TTL
                    || cached.retry_at.is_some_and(|retry_at| now < retry_at))
            {
                return;
            }
        }
        let state_deadline = Instant::now() + STATE_TIMEOUT;
        let state_deadline =
            operation_deadline.map_or(state_deadline, |deadline| deadline.min(state_deadline));
        let next = if let Some(context) = context {
            tokio::select! {
                biased;
                _ = context.cancelled() => None,
                _ = async {
                    if let Some(deadline) = context.deadline() {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => None,
                next = redis.load_state(slot, state_deadline) => next,
            }
        } else {
            redis.load_state(slot, state_deadline).await
        };
        let mut cached = slot.cached.write().expect("maintenance state");
        if let Some(state) = next {
            cached.state = Some(state);
            cached.stale = false;
            cached.loaded_at = Some(now);
        } else if cached.loaded_at.is_some() {
            cached.stale = true;
            cached.retry_at = Some(now + STATE_CACHE_TTL);
        }
    }

    pub async fn set(
        &self,
        site: Option<&str>,
        next: State,
        operation_deadline: Option<Instant>,
    ) -> Result<(), SetError> {
        self.set_inner(site, next, operation_deadline, None).await
    }

    pub async fn set_with_context(
        &self,
        site: Option<&str>,
        next: State,
        context: &CallContext,
    ) -> Result<(), SetError> {
        self.set_inner(site, next, context.deadline(), Some(context))
            .await
    }

    async fn set_inner(
        &self,
        site: Option<&str>,
        next: State,
        operation_deadline: Option<Instant>,
        context: Option<&CallContext>,
    ) -> Result<(), SetError> {
        if site.is_some_and(|site| self.excluded.contains(site)) {
            return Err(SetError::ExcludedSite);
        }
        let slot = self.slot(site).ok_or(SetError::UnknownSite)?;
        if let Some(redis) = &self.redis {
            let mut answer: Option<bool> = None;
            for attempt in 0..=redis.max_retries {
                let acquired = if let Some(context) = context {
                    tokio::select! {
                        biased;
                        _ = context.cancelled() => None,
                        _ = async {
                            if let Some(deadline) = context.deadline() {
                                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => None,
                        lease = redis.acquire(operation_deadline) => lease,
                    }
                } else {
                    redis.acquire(operation_deadline).await
                };
                let Some(lease) = acquired else {
                    if attempt == redis.max_retries {
                        break;
                    }
                    let delay = redis_retry_delay(
                        attempt + 1,
                        redis.min_retry_delay,
                        redis.max_retry_delay,
                    );
                    if let Some(context) = context {
                        tokio::select! {
                            biased;
                            _ = context.cancelled() => break,
                            _ = async {
                                if let Some(deadline) = context.deadline() {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            } => break,
                            () = tokio::time::sleep(delay) => {}
                        }
                    } else if let Some(deadline) = operation_deadline {
                        if timeout_at(
                            tokio::time::Instant::from_std(deadline),
                            tokio::time::sleep(delay),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    } else {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                };
                let state_key = slot.state_key.clone();
                let version_key = slot.version_key.clone();
                let execution = lease.execute(move |connection| {
                    let script = redis::Script::new(SET_STATE);
                    let mut command = script.prepare_invoke();
                    command
                        .key(state_key)
                        .key(version_key)
                        .arg(next.enabled.to_string())
                        .arg(next.version.to_string());
                    command.invoke(connection)
                });
                let execution = if let Some(context) = context {
                    tokio::select! {
                        biased;
                        _ = context.cancelled() => break,
                        _ = async {
                            if let Some(deadline) = context.deadline() {
                                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => break,
                        result = execution => result,
                    }
                } else {
                    execution.await
                };
                match execution {
                    Ok(value) => {
                        answer = Some(value);
                        break;
                    }
                    Err(error) => {
                        if attempt == redis.max_retries || !redis_command_should_retry(&error) {
                            break;
                        }
                        if operation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            break;
                        }
                        let delay = redis_retry_delay(
                            attempt + 1,
                            redis.min_retry_delay,
                            redis.max_retry_delay,
                        );
                        if let Some(context) = context {
                            tokio::select! {
                                biased;
                                _ = context.cancelled() => break,
                                _ = async {
                                    if let Some(deadline) = context.deadline() {
                                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => break,
                                () = tokio::time::sleep(delay) => {}
                            }
                        } else if let Some(deadline) = operation_deadline {
                            if timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                tokio::time::sleep(delay),
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        } else {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            let answer = answer.ok_or(SetError::Unavailable)?;
            if !answer {
                return Err(SetError::Stale);
            }
        } else {
            let mut cached = slot.cached.write().expect("maintenance state");
            if cached
                .state
                .is_some_and(|current| current.version > next.version)
            {
                return Err(SetError::Stale);
            }
            *cached = Cached {
                state: Some(next),
                stale: false,
                loaded_at: None,
                retry_at: None,
            };
            return Ok(());
        }
        let mut cached = slot.cached.write().expect("maintenance state");
        cached.state = Some(next);
        cached.stale = false;
        if self.redis.is_some() {
            cached.loaded_at = Some(Instant::now());
        }
        Ok(())
    }

    pub fn exempt(&self, method: &str, path: &str) -> bool {
        (method == "GET" && self.login_pages.matches_decoded_trimmed(path))
            || (matches!(method, "GET" | "HEAD") && self.static_paths.matches_decoded_trimmed(path))
            || (matches!(method, "POST" | "PUT") && self.auth_paths.matches_decoded_trimmed(path))
    }

    pub async fn gate(
        &self,
        site: &str,
        method: &Method,
        headers: &HeaderMap,
        version: u64,
    ) -> Option<Response<Body>> {
        let access = self.authorize(headers).await;
        if access.allowed {
            return None;
        }
        if *method == Method::GET
            && headers.get_all(header::ACCEPT).iter().any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
            })
        {
            return Some(self.render(site, access.user.as_ref()));
        }
        Some((StatusCode::SERVICE_UNAVAILABLE, [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error": "maintenance mode", "reason": "maintenance", "version": version}))).into_response())
    }

    async fn authorize(&self, headers: &HeaderMap) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize(headers).await,
            None => Arc::default(),
        }
    }

    async fn authorize_with_context(
        &self,
        headers: &HeaderMap,
        context: &CallContext,
    ) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize_with_context(headers, context).await,
            None => Arc::default(),
        }
    }

    fn render(&self, site: &str, user: Option<&auth::User>) -> Response<Body> {
        self.site_pages.get(site).unwrap_or(&self.page).render(user)
    }
}

const SET_STATE: &str = "
local current = redis.call('GET', KEYS[2])
if current ~= false and tonumber(current) > tonumber(ARGV[2]) then
  return 0
end
redis.call('MSET', KEYS[1], ARGV[1], KEYS[2], ARGV[2])
return 1
";

fn parse_redis_url(value: &str) -> Result<url::Url, Box<dyn std::error::Error>> {
    let url = url::Url::parse(value);
    if let Ok(url) = url {
        return Ok(url);
    }
    let Some((scheme, remainder)) = value.split_once("://") else {
        return Err("invalid maintenance.redis_url".into());
    };
    if !matches!(scheme, "redis" | "rediss")
        || remainder
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| !authority.is_empty())
    {
        return Err("invalid maintenance.redis_url".into());
    }
    url::Url::parse(&format!("{scheme}://localhost{remainder}"))
        .map_err(|_| "invalid maintenance.redis_url".into())
}

fn validate_redis_query(query: &[(String, String)]) -> Result<(), Box<dyn std::error::Error>> {
    const INTEGER_OPTIONS: &[&str] = &["protocol", "max_retries", "max_concurrent_dials"];
    const DURATION_OPTIONS: &[&str] = &[
        "min_retry_backoff",
        "max_retry_backoff",
        "dial_timeout",
        "read_timeout",
        "write_timeout",
        "pool_timeout",
        "conn_max_idle_time",
        "idle_timeout",
        "conn_max_lifetime",
        "max_conn_age",
        "conn_max_lifetime_jitter",
    ];
    const INT32_OPTIONS: &[&str] = &[
        "pool_size",
        "min_idle_conns",
        "max_idle_conns",
        "max_active_conns",
    ];
    for (key, value) in query {
        match key.as_str() {
            "db" if !value.is_empty() => {
                value.parse::<i64>()?;
            }
            key if INTEGER_OPTIONS.contains(&key) && !value.is_empty() => {
                value.parse::<i64>()?;
            }
            key if INT32_OPTIONS.contains(&key) && !value.is_empty() => {
                value.parse::<i32>()?;
            }
            key if DURATION_OPTIONS.contains(&key) && !valid_redis_duration(value) => {
                return Err("invalid maintenance Redis duration option".into());
            }
            "pool_fifo" | "skip_verify"
                if !matches!(value.as_str(), "" | "true" | "false" | "1" | "0") =>
            {
                return Err("invalid maintenance Redis boolean option".into());
            }
            _ => {}
        }
    }
    Ok(())
}

fn valid_redis_duration(value: &str) -> bool {
    value.is_empty()
        || value.parse::<i64>().is_ok()
        || parse_duration(value).is_some()
        || value.strip_prefix('-').is_some_and(|positive| {
            is_zero_go_duration(positive) || parse_duration(positive).is_some()
        })
        || is_zero_go_duration(value)
}

fn is_zero_go_duration(value: &str) -> bool {
    let mut rest = value.strip_prefix('+').unwrap_or(value);
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let Some(unit_start) = rest.find(|ch: char| !ch.is_ascii_digit() && ch != '.') else {
            return false;
        };
        let (number, suffix) = rest.split_at(unit_start);
        if number.is_empty()
            || number.matches('.').count() > 1
            || !number.bytes().any(|byte| byte.is_ascii_digit())
            || number
                .bytes()
                .any(|byte| byte.is_ascii_digit() && byte != b'0')
        {
            return false;
        }
        let unit_end = suffix
            .find(|ch: char| ch.is_ascii_digit() || ch == '.')
            .unwrap_or(suffix.len());
        let (unit, remainder) = suffix.split_at(unit_end);
        if !matches!(unit, "ns" | "us" | "µs" | "μs" | "ms" | "s" | "m" | "h") {
            return false;
        }
        rest = remainder;
    }
    true
}

fn redis_timeout_option(
    value: Option<&str>,
    default: Duration,
) -> Result<Option<Duration>, Box<dyn std::error::Error>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(Some(default));
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok((seconds > 0).then(|| Duration::from_secs(seconds as u64)));
    }
    if let Some(positive) = value.strip_prefix('-') {
        if is_zero_go_duration(positive) || parse_duration(positive).is_some() {
            return Ok(if is_zero_go_duration(positive) {
                Some(default)
            } else {
                None
            });
        }
    }
    if let Some(duration) = parse_duration(value) {
        return Ok(Some(duration));
    }
    if is_zero_go_duration(value) {
        return Ok(Some(default));
    }
    Err("invalid maintenance Redis timeout option".into())
}

fn redis_backoff_option(
    value: Option<&str>,
    default: Duration,
) -> Result<Duration, Box<dyn std::error::Error>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok(if seconds <= 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(seconds as u64)
        });
    }
    if let Some(positive) = value.strip_prefix('-') {
        if is_zero_go_duration(positive) {
            return Ok(default);
        }
        if parse_duration(positive).is_some() {
            return Ok(Duration::ZERO);
        }
    }
    if let Some(duration) = parse_duration(value) {
        return Ok(duration);
    }
    if is_zero_go_duration(value) {
        return Ok(default);
    }
    Err("invalid maintenance Redis backoff option".into())
}

fn redis_pool_size(value: Option<&str>) -> Result<usize, Box<dyn std::error::Error>> {
    let default = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .saturating_mul(10);
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default.min(Semaphore::MAX_PERMITS));
    };
    let size = value
        .parse::<i64>()
        .map_err(|_| "invalid maintenance Redis pool size")?;
    if size < 0 {
        return Err("invalid maintenance Redis pool size".into());
    }
    if size == 0 {
        return Ok(default.min(Semaphore::MAX_PERMITS));
    }
    let size = usize::try_from(size).map_err(|_| "invalid maintenance Redis pool size")?;
    if size > Semaphore::MAX_PERMITS {
        return Err("invalid maintenance Redis pool size".into());
    }
    Ok(size)
}

fn redis_pool_timeout(
    value: Option<&str>,
    default: Duration,
) -> Result<Duration, Box<dyn std::error::Error>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok(if seconds > 0 {
            Duration::from_secs(seconds as u64)
        } else {
            Duration::ZERO
        });
    }
    if is_zero_go_duration(value) {
        return Ok(default);
    }
    if let Some(positive) = value.strip_prefix('-') {
        if is_zero_go_duration(positive) {
            return Ok(default);
        }
        if parse_duration(positive).is_some() {
            return Ok(Duration::ZERO);
        }
    }
    parse_duration(value).ok_or_else(|| "invalid maintenance Redis pool timeout".into())
}

fn redis_pool_duration(
    value: Option<&str>,
    default: Option<Duration>,
) -> Result<Option<Duration>, Box<dyn std::error::Error>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok((seconds > 0).then(|| Duration::from_secs(seconds as u64)));
    }
    if is_zero_go_duration(value) {
        return Ok(default);
    }
    if let Some(positive) = value.strip_prefix('-') {
        if is_zero_go_duration(positive) {
            return Ok(default);
        }
        if parse_duration(positive).is_some() {
            return Ok(None);
        }
    }
    parse_duration(value)
        .map(Some)
        .ok_or_else(|| "invalid maintenance Redis pool duration".into())
}

fn jittered_lifetime(lifetime: Duration, jitter: Duration) -> Duration {
    let jitter_ns = jitter.as_nanos().min(i64::MAX as u128);
    if jitter_ns == 0 {
        return lifetime;
    }
    let mut bytes = [0; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return lifetime;
    }
    let width = jitter_ns * 2;
    let offset = u64::from_ne_bytes(bytes) as u128 % width;
    let nanos = lifetime.as_nanos() as i128 + offset as i128 - jitter_ns as i128;
    Duration::from_nanos(nanos.max(0) as u64)
}

fn redis_command_should_retry(error: &redis::RedisError) -> bool {
    matches!(
        error.retry_method(),
        redis::RetryMethod::Reconnect
            | redis::RetryMethod::RetryImmediately
            | redis::RetryMethod::WaitAndRetry
            | redis::RetryMethod::RefreshSlotsAndRetry
    ) || matches!(error.code(), Some("READONLY" | "NOREPLICAS"))
        || error
            .to_string()
            .starts_with("ERR max number of clients reached")
}

fn redis_retry_delay(attempt: usize, min: Duration, max: Duration) -> Duration {
    if min.is_zero() {
        return Duration::ZERO;
    }
    let min_ns = min.as_nanos();
    let max_ns = max.as_nanos();
    let shift = attempt.min(127) as u32;
    let width = min_ns.checked_shl(shift).unwrap_or(u128::MAX).max(1);
    let mut bytes = [0; 8];
    let random = if SystemRandom::new().fill(&mut bytes).is_ok() {
        u64::from_ne_bytes(bytes) as u128
    } else {
        0
    };
    let delay = min_ns.saturating_add(random % width).min(max_ns);
    Duration::from_nanos(delay.min(i64::MAX as u128) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    fn switch(enabled: bool, version: u64) -> State {
        State { enabled, version }
    }

    async fn page_for(store: &Maintenance, site: &str) -> String {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, "text/html".parse().unwrap());
        let response = store.gate(site, &Method::GET, &headers, 1).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    fn sites() -> Vec<String> {
        ["shop", "blog", "console"].map(str::to_owned).to_vec()
    }

    #[tokio::test]
    async fn sites_are_switched_and_themed_independently() {
        let directory = tempfile::tempdir().unwrap();
        for (file, text) in [
            ("shop/index.html", "<h1>shop is closed</h1>"),
            ("blog/theme.css", ".blog-theme{}"),
        ] {
            let path = directory.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut config: Config = serde_yaml::from_str(
            "{enabled: true, sites: {shop: {pages_dir: shop}, blog: {pages_dir: blog},
              console: {enabled: false}}}",
        )
        .unwrap();
        config.resolve(directory.path());
        let store = Maintenance::build(&config, &sites(), "", None).unwrap();
        for site in ["shop", "blog", "console"] {
            assert_eq!(store.active(site, None).await, Ok(None), "{site}");
        }

        assert!(store.set(Some("shop"), switch(true, 7), None).await.is_ok());
        assert_eq!(store.active("shop", None).await, Ok(Some(7)));
        assert_eq!(store.active("blog", None).await, Ok(None));
        // Versions are tracked per switch.
        assert!(
            store
                .set(Some("blog"), switch(false, 1), None)
                .await
                .is_ok()
        );
        assert!(matches!(
            store.set(Some("shop"), switch(false, 6), None).await,
            Err(SetError::Stale)
        ));

        assert!(store.set(None, switch(true, 3), None).await.is_ok());
        assert_eq!(store.active("blog", None).await, Ok(Some(3)));
        assert_eq!(store.active("console", None).await, Ok(None));
        assert!(matches!(
            store.set(Some("console"), switch(true, 1), None).await,
            Err(SetError::ExcludedSite)
        ));
        assert!(matches!(
            store.set(Some("missing"), switch(true, 1), None).await,
            Err(SetError::UnknownSite)
        ));
        let views = store.site_views(None).await;
        assert_eq!(views.len(), 3);
        assert!(views["shop"].enabled && views["shop"].active);
        assert!(!views["blog"].enabled && views["blog"].active);
        assert!(!views["console"].managed && !views["console"].active);

        assert_eq!(page_for(&store, "shop").await, "<h1>shop is closed</h1>");
        let blog = page_for(&store, "blog").await;
        assert!(blog.contains(".blog-theme{}") && blog.contains("This site is under maintenance"));
        assert!(!blog.contains("__"), "{blog}");
        assert!(!page_for(&store, "console").await.contains(".blog-theme{}"));
    }

    #[tokio::test]
    async fn works_without_page_files_and_rejects_mistyped_directories() {
        let directory = tempfile::tempdir().unwrap();
        let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
        config.resolve(directory.path());
        let store = Maintenance::build(&config, &[], "", None).unwrap();
        assert!(page_for(&store, "any").await.contains("<h1>"));
        // Without a site list, as in the module, any plain name can be switched.
        assert!(store.accepts("any") && !store.accepts("") && !store.accepts("a b"));

        let mut config: Config =
            serde_yaml::from_str("{enabled: true, sites: {shop: {pages_dir: typo}}}").unwrap();
        config.resolve(directory.path());
        let error = Maintenance::build(&config, &sites(), "", None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("site shop"), "{error}");
    }

    /// Answers like a Redis server holding no switches, or accepts and stays silent.
    fn fake_redis(answer: bool) -> u16 {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    // Each command is an array of bulk strings.
                    while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
                        let parts: usize = line.trim().trim_start_matches('*').parse().unwrap();
                        let mut command = Vec::new();
                        for _ in 0..parts {
                            line.clear();
                            reader.read_line(&mut line).unwrap();
                            let length: usize =
                                line.trim().trim_start_matches('$').parse().unwrap();
                            let mut value = vec![0; length + 2];
                            reader.read_exact(&mut value).unwrap();
                            value.truncate(length);
                            command.push(String::from_utf8_lossy(&value).into_owned());
                        }
                        line.clear();
                        if answer {
                            let reply: &[u8] = if command[0] == "MGET" {
                                b"*2\r\n$-1\r\n$-1\r\n"
                            } else {
                                b"+OK\r\n"
                            };
                            if writer.write_all(reply).is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn redis_state_is_read_and_a_silent_server_does_not_hang() {
        let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
        config.redis_url = format!(
            "redis://:secret@127.0.0.1:{}/1?protocol=2",
            fake_redis(true)
        );
        let store = Maintenance::build(&config, &sites(), "", None).unwrap();
        assert_eq!(store.active("shop", None).await, Ok(None));
        assert_eq!(store.status(), "ok");
        store.close().await;

        // Without a dial limit and without a caller deadline, as for a switch update.
        config.redis_url = format!(
            "redis://:secret@127.0.0.1:{}/?protocol=2&dial_timeout=-1&read_timeout=200ms&max_retries=-1",
            fake_redis(false)
        );
        let store = Maintenance::build(&config, &sites(), "", None).unwrap();
        let started = Instant::now();
        let update = store.set(None, switch(true, 1), None);
        let result = tokio::time::timeout(Duration::from_secs(20), update).await;
        assert!(matches!(result, Ok(Err(SetError::Unavailable))));
        assert!(started.elapsed() < Duration::from_secs(10));
        store.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn site_switches_are_shared_through_redis() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
        config.redis_url = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
        config.state_key = format!("waf-test:{stamp}:state");
        config.version_key = format!("waf-test:{stamp}:version");
        let first = Maintenance::build(&config, &sites(), "", None).unwrap();
        let second = Maintenance::build(&config, &sites(), "", None).unwrap();
        assert!(first.set(Some("shop"), switch(true, 2), None).await.is_ok());
        second.refresh(None).await;
        assert_eq!(second.site_slots.lock().unwrap().len(), 3);
        assert_eq!(second.active("shop", None).await, Ok(Some(2)));
        assert_eq!(second.active("blog", None).await, Ok(None));
        assert!(matches!(
            second.set(Some("shop"), switch(false, 1), None).await,
            Err(SetError::Stale)
        ));
        first.close().await;
        second.close().await;
    }
}
