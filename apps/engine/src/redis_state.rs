use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::module::CallContext;
use redis::{
    Cmd, FromRedisValue, Script, ScriptInvocation,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

const MIN_TTL: Duration = Duration::from_millis(1);
const MAX_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const MAX_VALUE_BYTES: usize = 256 * 1024;

const INCREMENT: &str = "
    redis.call('INCRBY', KEYS[1], ARGV[1])
    if redis.call('PTTL', KEYS[1]) < 0 then
        redis.call('PEXPIRE', KEYS[1], ARGV[2])
    end
    return redis.call('GET', KEYS[1])
";

const COMPARE_SET: &str = "
    local current = redis.call('GET', KEYS[1])
    if ARGV[1] == 'missing' then
        if current then return 0 end
    elseif not current or current ~= ARGV[2] then
        return 0
    end
    redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
    return 1
";

const ADAPTIVE_WINDOW: &str = include_str!("adaptive_window.lua");
const ADAPTIVE_EVALUATE: &str = include_str!("adaptive_evaluate.lua");

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Busy,
    Timeout,
    Closed,
    ContextCancelled,
    Redis(redis::RedisError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => f.write_str(message),
            Self::Busy => f.write_str("redis: connection pool timeout"),
            Self::Timeout => f.write_str("Redis state operation timed out"),
            Self::Closed => f.write_str("redis: client is closed"),
            Self::ContextCancelled => f.write_str("context canceled"),
            Self::Redis(err) => match (err.code(), err.detail()) {
                (Some(code), Some(detail)) => write!(f, "{code} {detail}"),
                (Some(code), None) => f.write_str(code),
                (None, _) => write!(f, "{err}"),
            },
        }
    }
}

impl StdError for Error {}

impl From<redis::RedisError> for Error {
    fn from(error: redis::RedisError) -> Self {
        Self::Redis(error)
    }
}

#[derive(Clone)]
pub struct Store {
    state: Arc<State>,
}

struct State {
    connections: Arc<Vec<Arc<ConnectionSlot>>>,
    available: Arc<Notify>,
    dial_permits: Arc<Semaphore>,
    client: redis::Client,
    connection_options: ConnectionManagerConfig,
    pool_timeout: Duration,
    pool_fifo: bool,
    max_idle_conns: Option<usize>,
    idle_timeout: Option<Duration>,
    min_idle_conns: usize,
    max_lifetime: Option<Duration>,
    max_lifetime_jitter: Duration,
    client_name: Option<String>,
    namespace: String,
    deadline: Option<Duration>,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    closed: AtomicBool,
    increment: Script,
    compare_set: Script,
    rate_limit: Script,
    quota: Script,
    adaptive_window: Script,
    adaptive_evaluate: Script,
}

struct ConnectionSlot {
    connection: Mutex<Option<ConnectionManager>>,
    permit: Arc<Semaphore>,
    last_used: Mutex<Instant>,
    expires_at: Mutex<Option<Instant>>,
    connected: AtomicBool,
}

struct ConnectionLease {
    slot: Arc<ConnectionSlot>,
    permit: Option<OwnedSemaphorePermit>,
    dial_permit: Option<OwnedSemaphorePermit>,
    connections: Arc<Vec<Arc<ConnectionSlot>>>,
    available: Arc<Notify>,
    max_idle_conns: Option<usize>,
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        *self.slot.last_used.lock().expect("Redis slot timestamp") = Instant::now();
        self.permit.take();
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
        let mut idle_count = idle.len();
        for slot in idle {
            if idle_count <= max_idle {
                break;
            }
            let Ok(_permit) = slot.permit.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(mut connection) = slot.connection.try_lock() else {
                continue;
            };
            if connection.take().is_some() {
                slot.connected.store(false, Ordering::Relaxed);
                *slot.expires_at.lock().expect("Redis slot expiration") = None;
                idle_count -= 1;
                self.available.notify_one();
            }
        }
    }
}

fn clone_connection(slot: &ConnectionSlot) -> ConnectionManager {
    slot.connection
        .lock()
        .expect("Redis slot connection")
        .as_ref()
        .expect("Redis slot manager initialized")
        .clone()
}

impl Store {
    pub fn new(url: &str, namespace: &str, deadline: Duration) -> Result<Self, Error> {
        Self::new_with_deadline(url, namespace, Some(deadline))
    }

    pub fn new_for_module(url: &str, namespace: &str) -> Result<Self, Error> {
        Self::new_with_deadline(url, namespace, None)
    }

    fn new_with_deadline(
        url: &str,
        namespace: &str,
        deadline: Option<Duration>,
    ) -> Result<Self, Error> {
        if namespace.is_empty() || namespace.len() > 128 {
            return Err(Error::Invalid("Redis namespace is required"));
        }
        if deadline.is_some_and(|deadline| {
            !(Duration::from_millis(1)..=Duration::from_secs(5)).contains(&deadline)
        }) {
            return Err(Error::Invalid("Redis state timeout must be 1..5000ms"));
        }
        let invalid_url = Error::Invalid("invalid redis.url");
        let mut url = url::Url::parse(url).map_err(|_| invalid_url)?;
        let unix_socket = url.scheme() == "unix";
        if !matches!(url.scheme(), "redis" | "rediss" | "unix") {
            return Err(Error::Invalid(
                "redis.url must be a redis://, rediss://, or unix:// endpoint",
            ));
        }
        if !unix_socket && url.host().is_none() {
            url.set_host(Some("localhost"))
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
        }
        if unix_socket {
            if url.path().is_empty() || url.path() == "/" {
                return Err(Error::Invalid("invalid redis.url"));
            }
            let decode_userinfo = |value: &str| {
                let encoded = format!("value={}", value.replace('+', "%2B"));
                url::form_urlencoded::parse(encoded.as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            };
            let username = decode_userinfo(url.username());
            let password = url.password().map(decode_userinfo);
            url.set_username("")
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
            url.set_password(None)
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
            if url
                .to_file_path()
                .map_err(|_| Error::Invalid("invalid redis.url"))?
                .to_string_lossy()
                .trim()
                .is_empty()
            {
                return Err(Error::Invalid("invalid redis.url"));
            }
            if !username.is_empty() {
                url.query_pairs_mut().append_pair("user", &username);
            }
            if let Some(password) = password {
                url.query_pairs_mut().append_pair("pass", &password);
            }
        } else {
            let path_parts = url
                .path()
                .split('/')
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>();
            if path_parts.len() > 1
                || path_parts
                    .first()
                    .is_some_and(|part| part.parse::<i64>().is_err())
            {
                return Err(Error::Invalid("invalid redis.url database number"));
            }
        }
        let mut db = None;
        let mut protocol = None;
        let mut max_retries = None;
        let mut min_retry_backoff = None;
        let mut max_retry_backoff = None;
        let mut pool_size = None;
        let mut max_active_conns = None;
        let mut max_concurrent_dials = None;
        let mut pool_timeout = None;
        let mut pool_fifo = None;
        let mut min_idle_conns = None;
        let mut max_idle_conns = None;
        let mut conn_max_idle_time = None;
        let mut idle_timeout = None;
        let mut conn_max_lifetime = None;
        let mut max_conn_age = None;
        let mut conn_max_lifetime_jitter = None;
        let mut client_name = None;
        let mut skip_verify = None;
        let mut dial_timeout = None;
        let mut read_timeout = None;
        let mut write_timeout = None;
        if let Some(query) = url.query() {
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                match key.as_ref() {
                    "db" => db = Some(value.into_owned()),
                    "protocol" => protocol = Some(value.into_owned()),
                    "max_retries" => max_retries = Some(value.into_owned()),
                    "min_retry_backoff" => min_retry_backoff = Some(value.into_owned()),
                    "max_retry_backoff" => max_retry_backoff = Some(value.into_owned()),
                    "pool_size" => pool_size = Some(value.into_owned()),
                    "max_active_conns" => max_active_conns = Some(value.into_owned()),
                    "max_concurrent_dials" => max_concurrent_dials = Some(value.into_owned()),
                    "pool_timeout" => pool_timeout = Some(value.into_owned()),
                    "pool_fifo" => pool_fifo = Some(value.into_owned()),
                    "min_idle_conns" => min_idle_conns = Some(value.into_owned()),
                    "max_idle_conns" => max_idle_conns = Some(value.into_owned()),
                    "conn_max_idle_time" => conn_max_idle_time = Some(value.into_owned()),
                    "idle_timeout" => idle_timeout = Some(value.into_owned()),
                    "conn_max_lifetime" => conn_max_lifetime = Some(value.into_owned()),
                    "max_conn_age" => max_conn_age = Some(value.into_owned()),
                    "conn_max_lifetime_jitter" => {
                        conn_max_lifetime_jitter = Some(value.into_owned())
                    }
                    "client_name" => client_name = Some(value.into_owned()),
                    "skip_verify" => skip_verify = Some(value.into_owned()),
                    "dial_timeout" => dial_timeout = Some(value.into_owned()),
                    "read_timeout" => read_timeout = Some(value.into_owned()),
                    "write_timeout" => write_timeout = Some(value.into_owned()),
                    "user" if unix_socket => {}
                    "pass" if unix_socket => {}
                    _ => return Err(Error::Invalid("unsupported redis.url option")),
                }
            }
        }
        for timeout in [
            dial_timeout.as_deref(),
            read_timeout.as_deref(),
            write_timeout.as_deref(),
        ] {
            if !redis_valid_duration(timeout) {
                return Err(Error::Invalid("invalid redis.url timeout option"));
            }
        }
        let skip_verify_requested = skip_verify.is_some();
        let skip_verify = redis_url_bool(skip_verify.as_deref())?;
        if skip_verify_requested && url.scheme() != "rediss" {
            return Err(Error::Invalid("skip_verify requires a rediss URL"));
        }
        if let Some(db) = db.filter(|db| !db.is_empty()) {
            if db.parse::<i64>().is_err() {
                return Err(Error::Invalid("invalid redis.url database number"));
            }
            if !unix_socket {
                url.set_path(&format!("/{db}"));
            }
        }
        let protocol = protocol
            .as_deref()
            .filter(|protocol| !protocol.is_empty())
            .map(|protocol| protocol.parse::<i64>())
            .transpose()
            .map_err(|_| Error::Invalid("invalid redis.url protocol"))?
            .unwrap_or(0);
        match protocol {
            2 => {}
            0..=1 | 3 => {
                url.query_pairs_mut().append_pair("protocol", "resp3");
            }
            _ => return Err(Error::Invalid("invalid redis.url protocol")),
        }
        let max_retries = match max_retries.as_deref() {
            None | Some("") | Some("0") => 3,
            Some(value) => value
                .parse::<i64>()
                .map_err(|_| Error::Invalid("invalid redis.url max_retries"))?
                .max(0) as usize,
        };
        let min_retry_delay =
            redis_retry_duration(min_retry_backoff.as_deref(), Duration::from_millis(8))?;
        let max_retry_delay =
            redis_retry_duration(max_retry_backoff.as_deref(), Duration::from_millis(512))?;
        let default_pool_size = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .saturating_mul(10);
        let pool_size = redis_pool_size(pool_size.as_deref(), default_pool_size)?;
        let max_active_conns = redis_positive_usize(max_active_conns.as_deref())?;
        let connection_count = max_active_conns.map_or(pool_size, |limit| limit.min(pool_size));
        let max_concurrent_dials = redis_positive_usize(max_concurrent_dials.as_deref())?
            .unwrap_or(connection_count)
            .min(connection_count);
        let pool_timeout = redis_retry_duration(pool_timeout.as_deref(), Duration::from_secs(3))?;
        let pool_fifo = redis_url_bool(pool_fifo.as_deref())?;
        let max_idle_conns = redis_positive_usize(max_idle_conns.as_deref())?;
        let min_idle_conns = redis_positive_usize(min_idle_conns.as_deref())?
            .unwrap_or(0)
            .min(connection_count);
        let idle_timeout = redis_pool_duration(
            conn_max_idle_time.as_deref().or(idle_timeout.as_deref()),
            Some(Duration::from_secs(30 * 60)),
        )?;
        let max_lifetime = redis_pool_duration(
            conn_max_lifetime.as_deref().or(max_conn_age.as_deref()),
            None,
        )?;
        let max_lifetime_jitter = redis_pool_duration(conn_max_lifetime_jitter.as_deref(), None)?
            .unwrap_or_default()
            .min(max_lifetime.unwrap_or_default());
        url.set_fragment((url.scheme() == "rediss" && skip_verify).then_some("insecure"));
        let client = redis::Client::open(url).map_err(|_| Error::Invalid("invalid redis.url"))?;
        let io_timeout = Duration::from_secs(2).min(deadline.unwrap_or(Duration::from_secs(2)));
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(
                Duration::from_secs(3).min(deadline.unwrap_or(Duration::from_secs(3))),
            ))
            .set_response_timeout(Some(io_timeout))
            .set_concurrency_limit(1)
            .set_number_of_retries(0);
        let mut connections = Vec::new();
        connections
            .try_reserve_exact(connection_count)
            .map_err(|_| Error::Invalid("invalid Redis pool size"))?;
        for _ in 0..connection_count {
            let connection =
                ConnectionManager::new_lazy_with_config(client.clone(), options.clone())?;
            connections.push(Arc::new(ConnectionSlot {
                connection: Mutex::new(Some(connection)),
                permit: Arc::new(Semaphore::new(1)),
                last_used: Mutex::new(Instant::now()),
                expires_at: Mutex::new(None),
                connected: AtomicBool::new(false),
            }));
        }
        Ok(Self {
            state: Arc::new(State {
                connections: Arc::new(connections),
                available: Arc::new(Notify::new()),
                dial_permits: Arc::new(Semaphore::new(max_concurrent_dials)),
                client,
                connection_options: options,
                pool_timeout,
                pool_fifo,
                max_idle_conns,
                idle_timeout,
                min_idle_conns,
                max_lifetime,
                max_lifetime_jitter,
                client_name: client_name.filter(|name| !name.is_empty()),
                namespace: namespace.to_owned(),
                deadline,
                max_retries,
                min_retry_delay,
                max_retry_delay,
                closed: AtomicBool::new(false),
                increment: Script::new(INCREMENT),
                compare_set: Script::new(COMPARE_SET),
                rate_limit: Script::new(include_str!("rate_limit.lua")),
                quota: Script::new(include_str!("rate_quota.lua")),
                adaptive_window: Script::new(ADAPTIVE_WINDOW),
                adaptive_evaluate: Script::new(ADAPTIVE_EVALUATE),
            }),
        })
    }

    pub async fn ping(&self) -> Result<(), Error> {
        let _: () = self.query(&redis::cmd("PING")).await?;
        Ok(())
    }

    pub async fn ping_with_context(&self, context: &CallContext) -> Result<(), Error> {
        let _: () = self
            .query_with_context(&redis::cmd("PING"), Some(context))
            .await?;
        Ok(())
    }

    pub fn close(&self) {
        if self.state.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        for slot in self.state.connections.iter() {
            let mut connection = slot
                .connection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *connection = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
        self.state.available.notify_waiters();
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        self.get_inner(key, None).await
    }

    pub async fn get_with_context(
        &self,
        key: &str,
        context: &CallContext,
    ) -> Result<Option<String>, Error> {
        self.get_inner(key, Some(context)).await
    }

    async fn get_inner(
        &self,
        key: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<String>, Error> {
        let value: Option<Vec<u8>> = self
            .query_with_context(&redis::cmd("GET").arg(self.key(key)?), context)
            .await?;
        Ok(value.map(|value| String::from_utf8_lossy(&value).into_owned()))
    }

    pub async fn set(&self, key: &str, value: &str, ttl: Duration) -> Result<(), Error> {
        self.set_inner(key, value, ttl, None).await
    }

    pub async fn set_if_absent(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let result: Option<String> = self
            .query_with_context(
                &redis::cmd("SET")
                    .arg(key)
                    .arg(value)
                    .arg("PX")
                    .arg(ttl)
                    .arg("NX"),
                None,
            )
            .await?;
        Ok(result.is_some())
    }

    pub async fn set_with_context(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<(), Error> {
        self.set_inner(key, value, ttl, Some(context)).await
    }

    async fn set_inner(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        self.query_with_context(
            &redis::cmd("SET").arg(key).arg(value).arg("PX").arg(ttl),
            context,
        )
        .await
    }

    pub async fn delete(&self, key: &str) -> Result<(), Error> {
        self.delete_inner(key, None).await
    }

    pub async fn delete_with_context(&self, key: &str, context: &CallContext) -> Result<(), Error> {
        self.delete_inner(key, Some(context)).await
    }

    async fn delete_inner(&self, key: &str, context: Option<&CallContext>) -> Result<(), Error> {
        let _: u64 = self
            .query_with_context(&redis::cmd("DEL").arg(self.key(key)?), context)
            .await?;
        Ok(())
    }

    pub async fn increment(&self, key: &str, delta: i64, ttl: Duration) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, None).await
    }

    pub async fn increment_with_context(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, Some(context)).await
    }

    async fn increment_inner(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<i64, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        if !(0..=1_000_000).contains(&delta) {
            return Err(Error::Invalid("Redis counter delta must be 0..1000000"));
        }
        let mut call = self.state.increment.prepare_invoke();
        call.key(key).arg(delta).arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub async fn adaptive_observe_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        blocked: bool,
        client_ip: Option<&str>,
        context: &CallContext,
    ) -> Result<(u64, u64, u64), Error> {
        let fingerprint = adaptive_fingerprint(client_ip)?;
        self.adaptive_window(
            key,
            epoch,
            window_buckets,
            Some(blocked),
            fingerprint.as_deref(),
            Some(context),
        )
        .await
    }

    pub async fn adaptive_snapshot_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        context: &CallContext,
    ) -> Result<(u64, u64, u64), Error> {
        self.adaptive_window(key, epoch, window_buckets, None, None, Some(context))
            .await
    }

    pub async fn adaptive_evaluate_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        cooldown_seconds: i64,
        blocked_thresholds: [u64; 3],
        offender_thresholds: [usize; 3],
        blocked_ratio: [f64; 3],
        rps_multipliers: [f64; 3],
        min_baseline_rps: f64,
        context: &CallContext,
    ) -> Result<(u64, u64, u64, f64, f64, u64, i64, u64), Error> {
        if !(1..=721).contains(&window_buckets)
            || epoch < 0
            || !(1..=2_592_000).contains(&cooldown_seconds)
            || blocked_thresholds.contains(&0)
            || blocked_thresholds
                .iter()
                .any(|value| *value > i64::MAX as u64)
            || offender_thresholds.contains(&0)
            || offender_thresholds
                .iter()
                .any(|value| *value > i64::MAX as usize)
            || blocked_ratio
                .iter()
                .any(|ratio| !ratio.is_finite() || !(f64::MIN_POSITIVE..=1.0).contains(ratio))
            || rps_multipliers
                .iter()
                .any(|multiplier| !multiplier.is_finite() || *multiplier <= 0.0)
            || !min_baseline_rps.is_finite()
            || min_baseline_rps <= 0.0
        {
            return Err(Error::Invalid("invalid adaptive evaluation parameters"));
        }
        let offender_thresholds = [
            i64::try_from(offender_thresholds[0])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
            i64::try_from(offender_thresholds[1])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
            i64::try_from(offender_thresholds[2])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
        ];
        let ttl_ms = window_buckets
            .checked_mul(5_000)
            .and_then(|ttl| ttl.checked_add(15_000))
            .ok_or(Error::Invalid("invalid adaptive Redis window"))?;
        let mut call = self.state.adaptive_evaluate.prepare_invoke();
        call.key(self.key(&format!("adaptive:v1:{key}"))?)
            .arg(epoch)
            .arg(window_buckets)
            .arg(cooldown_seconds)
            .arg(blocked_thresholds[0] as i64)
            .arg(blocked_thresholds[1] as i64)
            .arg(blocked_thresholds[2] as i64)
            .arg(offender_thresholds[0])
            .arg(offender_thresholds[1])
            .arg(offender_thresholds[2])
            .arg(blocked_ratio[0])
            .arg(blocked_ratio[1])
            .arg(blocked_ratio[2])
            .arg(rps_multipliers[0])
            .arg(rps_multipliers[1])
            .arg(rps_multipliers[2])
            .arg(min_baseline_rps)
            .arg(ttl_ms);
        self.invoke_with_context(&call, Some(context)).await
    }

    async fn adaptive_window(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        blocked: Option<bool>,
        fingerprint: Option<&str>,
        context: Option<&CallContext>,
    ) -> Result<(u64, u64, u64), Error> {
        if !(1..=721).contains(&window_buckets) || epoch < 0 {
            return Err(Error::Invalid("invalid adaptive Redis window"));
        }
        let ttl_ms = window_buckets
            .checked_mul(5_000)
            .and_then(|ttl| ttl.checked_add(15_000))
            .ok_or(Error::Invalid("invalid adaptive Redis window"))?;
        let mut call = self.state.adaptive_window.prepare_invoke();
        call.key(self.key(&format!("adaptive:v1:{key}"))?)
            .arg(epoch)
            .arg(window_buckets)
            .arg(blocked.map_or(-1, i64::from))
            .arg(ttl_ms);
        call.arg(fingerprint.unwrap_or_default());
        let (total, blocked, offenders): (i64, i64, i64) =
            self.invoke_with_context(&call, context).await?;
        Ok((
            total.max(0) as u64,
            blocked.max(0) as u64,
            offenders.max(0) as u64,
        ))
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, None)
            .await
    }

    pub async fn compare_and_swap_with_context(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, Some(context))
            .await
    }

    async fn compare_and_swap_inner(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let mut call = self.state.compare_set.prepare_invoke();
        call.key(key)
            .arg(if expected.is_some() {
                "present"
            } else {
                "missing"
            })
            .arg(expected.unwrap_or_default())
            .arg(value)
            .arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub async fn take_crawler_quota(
        &self,
        key: &str,
        rate: f64,
        burst: u32,
    ) -> Result<bool, Error> {
        let mut call = self.state.rate_limit.prepare_invoke();
        call.key(self.key(&format!("crawler:quota:v1:{key}"))?)
            .key(self.key(&format!("crawler:quota:strikes:v1:{key}"))?)
            .arg("decide")
            .arg(rate)
            .arg(burst)
            .arg(30_000)
            .arg(30_000)
            .arg(30_000)
            .arg(60_000);
        let (retry, _, _, _): (u64, u64, bool, u64) = self.invoke(&call).await?;
        Ok(retry == 0)
    }

    pub async fn take_quota_with_context(
        &self,
        key: &str,
        rate: f64,
        burst: f64,
        ban_seconds: u64,
        operation_id: &str,
        context: &CallContext,
    ) -> Result<(bool, u64), Error> {
        if !rate.is_finite()
            || rate <= 0.0
            || !burst.is_finite()
            || burst < 1.0
            || burst.ceil() >= i64::MAX as f64
            || !(1..=86_400).contains(&ban_seconds)
            || operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Invalid("invalid Redis quota"));
        }
        let window_ms = (burst / rate).ceil().max(1.0) * 2000.0;
        if !window_ms.is_finite() || window_ms > MAX_TTL.as_millis() as f64 {
            return Err(Error::Invalid("Redis quota window exceeds maximum TTL"));
        }
        let ttl_ms = (window_ms as u64).max(ban_seconds * 2000);
        let fingerprint_input = format!("{}:{}:{}:{}:{}", key.len(), key, rate, burst, ban_seconds);
        let fingerprint = digest(&SHA256, fingerprint_input.as_bytes());
        let fingerprint = fingerprint
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut call = self.state.quota.prepare_invoke();
        call.key(self.key(&format!("quota:v1:{key}"))?)
            .key(self.key(&format!("quota-results:v1:{key}"))?)
            .arg(rate)
            .arg(burst)
            .arg(ban_seconds * 1000)
            .arg(ttl_ms)
            .arg(operation_id)
            .arg(fingerprint)
            .arg(16);
        self.invoke_with_context(&call, Some(context)).await
    }

    fn key(&self, key: &str) -> Result<String, Error> {
        if key.is_empty() || key.len() > 1024 || key.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("invalid Redis state key"));
        }
        Ok(format!("{}{key}", self.state.namespace))
    }

    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, Error> {
        self.query_with_context(cmd, None).await
    }

    async fn query_with_context<T: FromRedisValue>(
        &self,
        cmd: &Cmd,
        context: Option<&CallContext>,
    ) -> Result<T, Error> {
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for attempt in 0..=self.state.max_retries {
            let lease = match self.acquire(deadline, false, context).await {
                Ok(lease) => lease,
                Err(error)
                    if attempt < self.state.max_retries && redis_error_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt, context).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut connection = clone_connection(&lease.slot);
            let response = match deadline {
                Some(deadline) => {
                    tokio::time::timeout_at(deadline, cmd.query_async(&mut connection)).await
                }
                None => Ok(cmd.query_async(&mut connection).await),
            };
            match response {
                Ok(Ok(value)) => {
                    drop(connection);
                    self.mark_connected(&lease.slot);
                    drop(lease);
                    self.warm_min_idle().await;
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt, context).await?;
                }
                Ok(Err(error)) => {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    drop(connection);
                    self.mark_disconnected(&lease.slot);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }

    async fn invoke<T: FromRedisValue>(&self, call: &ScriptInvocation<'_>) -> Result<T, Error> {
        self.invoke_with_context(call, None).await
    }

    async fn invoke_with_context<T: FromRedisValue>(
        &self,
        call: &ScriptInvocation<'_>,
        context: Option<&CallContext>,
    ) -> Result<T, Error> {
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for attempt in 0..=self.state.max_retries {
            let lease = match self.acquire(deadline, false, context).await {
                Ok(lease) => lease,
                Err(error)
                    if attempt < self.state.max_retries && redis_error_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt, context).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut connection = clone_connection(&lease.slot);
            let response = match deadline {
                Some(deadline) => {
                    tokio::time::timeout_at(deadline, call.invoke_async(&mut connection)).await
                }
                None => Ok(call.invoke_async(&mut connection).await),
            };
            match response {
                Ok(Ok(value)) => {
                    drop(connection);
                    self.mark_connected(&lease.slot);
                    drop(lease);
                    self.warm_min_idle().await;
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt, context).await?;
                }
                Ok(Err(error)) => {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    drop(connection);
                    self.mark_disconnected(&lease.slot);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }

    async fn acquire(
        &self,
        operation_deadline: Option<tokio::time::Instant>,
        cold_only: bool,
        context: Option<&CallContext>,
    ) -> Result<ConnectionLease, Error> {
        let now = tokio::time::Instant::now();
        let pool_deadline = operation_deadline.map_or(now + self.state.pool_timeout, |deadline| {
            (now + self.state.pool_timeout).min(deadline)
        });
        loop {
            if context.is_some_and(CallContext::is_cancelled) {
                return Err(Error::ContextCancelled);
            }
            if self.state.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            let notified = self.state.available.notified();
            let mut order = (0..self.state.connections.len()).collect::<Vec<_>>();
            order.sort_by(|left, right| {
                let left = *self.state.connections[*left]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                let right = *self.state.connections[*right]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                if self.state.pool_fifo {
                    left.cmp(&right)
                } else {
                    right.cmp(&left)
                }
            });
            for index in order {
                let slot = self.state.connections[index].clone();
                if cold_only && slot.connected.load(Ordering::Relaxed) {
                    continue;
                }
                let Ok(permit) = slot.permit.clone().try_acquire_owned() else {
                    continue;
                };
                let now = Instant::now();
                let idle_expired = self.state.idle_timeout.is_some_and(|limit| {
                    now.duration_since(*slot.last_used.lock().expect("Redis slot timestamp"))
                        >= limit
                });
                let lifetime_expired = slot
                    .expires_at
                    .lock()
                    .expect("Redis slot expiration")
                    .is_some_and(|expires| now >= expires);
                if idle_expired || lifetime_expired {
                    *slot.connection.lock().expect("Redis slot connection") = None;
                    *slot.expires_at.lock().expect("Redis slot expiration") = None;
                    slot.connected.store(false, Ordering::Relaxed);
                }
                let mut lease = ConnectionLease {
                    slot,
                    permit: Some(permit),
                    dial_permit: None,
                    connections: self.state.connections.clone(),
                    available: self.state.available.clone(),
                    max_idle_conns: self.state.max_idle_conns,
                };
                if !lease.slot.connected.load(Ordering::Relaxed) {
                    let permits = self.state.dial_permits.clone();
                    lease.dial_permit =
                        Some(if let Ok(permit) = permits.clone().try_acquire_owned() {
                            permit
                        } else {
                            wait_for_cancellation(
                                context,
                                tokio::time::timeout_at(pool_deadline, permits.acquire_owned()),
                            )
                            .await?
                            .map_err(|_| Error::Busy)?
                            .map_err(|_| Error::Busy)?
                        })
                }
                self.ensure_connection(&lease.slot)?;
                if !lease.slot.connected.load(Ordering::Relaxed)
                    && let Some(client_name) = self.state.client_name.as_deref()
                {
                    let mut connection = clone_connection(&lease.slot);
                    match tokio::time::timeout_at(
                        pool_deadline,
                        redis::cmd("CLIENT")
                            .arg("SETNAME")
                            .arg(client_name)
                            .query_async::<()>(&mut connection),
                    )
                    .await
                    {
                        Ok(Ok(())) => self.mark_connected(&lease.slot),
                        Ok(Err(error)) => {
                            self.mark_disconnected(&lease.slot);
                            return Err(error.into());
                        }
                        Err(_) => {
                            self.mark_disconnected(&lease.slot);
                            return Err(Error::Timeout);
                        }
                    }
                }
                return Ok(lease);
            }
            wait_for_cancellation(context, tokio::time::timeout_at(pool_deadline, notified))
                .await?
                .map_err(|_| Error::Busy)?;
        }
    }

    fn mark_connected(&self, slot: &ConnectionSlot) {
        if !slot.connected.swap(true, Ordering::Relaxed) {
            *slot.expires_at.lock().expect("Redis slot expiration") =
                self.state.max_lifetime.map(|lifetime| {
                    Instant::now() + jittered_lifetime(lifetime, self.state.max_lifetime_jitter)
                });
        }
    }

    fn ensure_connection(&self, slot: &ConnectionSlot) -> Result<(), Error> {
        let mut connection = slot.connection.lock().expect("Redis slot connection");
        if connection.is_none() {
            *connection = Some(ConnectionManager::new_lazy_with_config(
                self.state.client.clone(),
                self.state.connection_options.clone(),
            )?);
        }
        Ok(())
    }

    fn mark_disconnected(&self, slot: &ConnectionSlot) {
        slot.connected.store(false, Ordering::Relaxed);
        *slot.expires_at.lock().expect("Redis slot expiration") = None;
        *slot.connection.lock().expect("Redis slot connection") = None;
    }

    async fn warm_min_idle(&self) {
        let target = self
            .state
            .max_idle_conns
            .map_or(self.state.min_idle_conns, |limit| {
                limit.min(self.state.min_idle_conns)
            });
        if target == 0 {
            return;
        }
        let connected_idle = self
            .state
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .filter(|slot| slot.permit.available_permits() > 0)
            .count();
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for _ in connected_idle..target {
            let Ok(lease) = self.acquire(deadline, true, None).await else {
                return;
            };
            let mut connection = clone_connection(&lease.slot);
            let command = redis::cmd("PING");
            let ping = command.query_async::<String>(&mut connection);
            let response = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, ping).await,
                None => Ok(ping.await),
            };
            match response {
                Ok(Ok(_)) => self.mark_connected(&lease.slot),
                _ => {
                    self.mark_disconnected(&lease.slot);
                    return;
                }
            }
        }
    }

    async fn wait_retry(
        &self,
        deadline: Option<tokio::time::Instant>,
        attempt: usize,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let delay = redis_retry_delay(
            attempt + 1,
            self.state.min_retry_delay,
            self.state.max_retry_delay,
        );
        if let Some(context) = context {
            tokio::select! {
                biased;
                _ = context.cancelled() => return Err(Error::ContextCancelled),
                () = tokio::time::sleep(delay) => {}
            }
        } else if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, tokio::time::sleep(delay))
                .await
                .map_err(|_| Error::Timeout)?;
        } else {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

async fn wait_for_cancellation<T>(
    context: Option<&CallContext>,
    future: impl Future<Output = T>,
) -> Result<T, Error> {
    let Some(context) = context else {
        return Ok(future.await);
    };
    tokio::select! {
        biased;
        _ = context.cancelled() => Err(Error::ContextCancelled),
        value = future => Ok(value),
    }
}

fn redis_retry_duration(value: Option<&str>, default: Duration) -> Result<Duration, Error> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        if seconds <= 0 {
            return Ok(Duration::ZERO);
        }
        return Ok(Duration::from_secs(seconds as u64));
    }
    if is_zero_go_duration(value) || value.strip_prefix('-').is_some_and(is_zero_go_duration) {
        return Ok(default);
    }
    crate::modruntime::parse_duration(value)
        .map(|duration| duration.max(Duration::ZERO))
        .ok_or(Error::Invalid("invalid redis.url retry backoff"))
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

fn redis_pool_size(value: Option<&str>, default: usize) -> Result<usize, Error> {
    match value.filter(|value| !value.is_empty()) {
        None | Some("0") => Ok(default),
        Some(value) => value
            .parse::<i64>()
            .ok()
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value > 0)
            .ok_or(Error::Invalid("invalid redis.url pool_size")),
    }
}

fn redis_positive_usize(value: Option<&str>) -> Result<Option<usize>, Error> {
    match value.filter(|value| !value.is_empty()) {
        None | Some("0") => Ok(None),
        Some(value) => {
            let value = value
                .parse::<i64>()
                .map_err(|_| Error::Invalid("invalid redis.url pool option"))?;
            Ok(usize::try_from(value).ok().filter(|value| *value > 0))
        }
    }
}

fn redis_pool_duration(
    value: Option<&str>,
    default: Option<Duration>,
) -> Result<Option<Duration>, Error> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok((seconds > 0).then(|| Duration::from_secs(seconds as u64)));
    }
    if is_zero_go_duration(value) || value.strip_prefix('-').is_some_and(is_zero_go_duration) {
        return Ok(default);
    }
    if let Some(positive) = value.strip_prefix('-') {
        if crate::modruntime::parse_duration(positive).is_some() {
            return Ok(None);
        }
    }
    crate::modruntime::parse_duration(value)
        .map(Some)
        .ok_or(Error::Invalid("invalid redis.url connection duration"))
}

fn redis_valid_duration(value: Option<&str>) -> bool {
    value.is_none_or(str::is_empty)
        || value.is_some_and(|value| {
            value.parse::<i64>().is_ok()
                || crate::modruntime::parse_duration(value).is_some()
                || value.strip_prefix('-').is_some_and(|positive| {
                    is_zero_go_duration(positive)
                        || crate::modruntime::parse_duration(positive).is_some()
                })
                || is_zero_go_duration(value)
        })
}

fn redis_url_bool(value: Option<&str>) -> Result<bool, Error> {
    match value {
        None | Some("") | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => Err(Error::Invalid("invalid redis.url pool_fifo")),
    }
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

fn redis_error_should_retry(error: &Error) -> bool {
    match error {
        Error::Busy => true,
        Error::Redis(error) => redis_command_should_retry(error),
        Error::Invalid(_) | Error::Timeout | Error::Closed | Error::ContextCancelled => false,
    }
}

fn redis_retry_delay(attempt: usize, min: Duration, max: Duration) -> Duration {
    if min.is_zero() {
        return Duration::ZERO;
    }
    let min_ns = min.as_nanos();
    let max_ns = max.as_nanos();
    let width = min_ns
        .checked_shl(attempt.min(127) as u32)
        .unwrap_or(u128::MAX)
        .max(1);
    let mut bytes = [0; 8];
    let jitter = if SystemRandom::new().fill(&mut bytes).is_ok() {
        u64::from_ne_bytes(bytes) as u128 % width
    } else {
        0
    };
    Duration::from_nanos(min_ns.saturating_add(jitter).min(max_ns) as u64)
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
    let offset = u64::from_ne_bytes(bytes) as u128 % jitter_ns;
    Duration::from_nanos(
        lifetime
            .as_nanos()
            .saturating_add(offset)
            .min(i64::MAX as u128) as u64,
    )
}

fn ttl_ms(ttl: Duration) -> Result<u64, Error> {
    if !(MIN_TTL..=MAX_TTL).contains(&ttl) {
        return Err(Error::Invalid("Redis state TTL must be 1ms..30d"));
    }
    Ok(ttl.as_millis() as u64)
}

fn validate_value(value: &str) -> Result<(), Error> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(Error::Invalid("Redis state value exceeds 256 KiB"));
    }
    Ok(())
}

fn adaptive_fingerprint(client_ip: Option<&str>) -> Result<Option<String>, Error> {
    let Some(client_ip) = client_ip.filter(|ip| !ip.is_empty()) else {
        return Ok(None);
    };
    let ip = client_ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| Error::Invalid("invalid adaptive client IP"))?
        .to_canonical()
        .to_string();
    let fingerprint = digest(&SHA256, ip.as_bytes());
    let mut encoded = String::with_capacity(64);
    for byte in fingerprint.as_ref() {
        encoded.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        encoded.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    Ok(Some(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn rejects_invalid_inputs_before_connecting() {
        let ttl = Duration::from_secs(1);
        let store = Store::new("redis://127.0.0.1:1", "validation:", ttl).unwrap();
        for error in [
            store.get("bad\0key").await.unwrap_err(),
            store.delete(&"a".repeat(1025)).await.unwrap_err(),
            store.set("key", "", Duration::ZERO).await.unwrap_err(),
            store.set("key", "", MAX_TTL + ttl).await.unwrap_err(),
            store.increment("key", -1, ttl).await.unwrap_err(),
            store
                .compare_and_swap("key", None, &"a".repeat(MAX_VALUE_BYTES + 1), ttl)
                .await
                .unwrap_err(),
        ] {
            assert!(matches!(error, Error::Invalid(_)));
        }
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn redis_state_is_shared_atomic_and_keeps_counter_expiration() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("waf-state-test:{}:{stamp}:", std::process::id());
        let deadline = Duration::from_secs(2);
        let first = Store::new(&endpoint, &namespace, deadline).unwrap();
        let second = Store::new(&endpoint, &namespace, deadline).unwrap();
        let ttl = Duration::from_secs(60);
        first.ping().await.unwrap();
        assert_eq!(second.get("marker").await.unwrap(), None);
        first.set("marker", "", ttl).await.unwrap();
        let raw: String = second
            .query(redis::cmd("GET").arg(format!("{namespace}marker")))
            .await
            .unwrap();
        assert_eq!(raw, "");
        assert_eq!(second.get("marker").await.unwrap().as_deref(), Some(""));
        assert!(
            !second
                .compare_and_swap("marker", None, "fresh", ttl)
                .await
                .unwrap()
        );
        assert!(
            second
                .compare_and_swap("marker", Some(""), "fresh", ttl)
                .await
                .unwrap()
        );
        assert!(
            !first
                .compare_and_swap("marker", Some(""), "stale", ttl)
                .await
                .unwrap()
        );

        let (a, b) = tokio::join!(
            first.compare_and_swap("winner", None, "a", ttl),
            second.compare_and_swap("winner", None, "b", ttl),
        );
        assert_ne!(a.unwrap(), b.unwrap());

        first.increment("counter", 0, ttl).await.unwrap();
        let counter_key = format!("{namespace}counter");
        let original_ttl: i64 = first
            .query(redis::cmd("PTTL").arg(&counter_key))
            .await
            .unwrap();
        let mut workers = tokio::task::JoinSet::new();
        for index in 0..40 {
            let store = if index % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            };
            workers.spawn(async move {
                store
                    .increment("counter", 1, Duration::from_secs(300))
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = workers.join_next().await {
            result.unwrap();
        }
        assert_eq!(first.get("counter").await.unwrap().as_deref(), Some("40"));
        let remaining_ttl: i64 = second
            .query(redis::cmd("PTTL").arg(&counter_key))
            .await
            .unwrap();
        assert!((1..=original_ttl).contains(&remaining_ttl));

        first.set("large", "9007199254740992", ttl).await.unwrap();
        assert_eq!(
            second.increment("large", 1, ttl).await.unwrap(),
            9_007_199_254_740_993
        );
        first
            .set("expires", "temporary", Duration::from_millis(25))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert_eq!(second.get("expires").await.unwrap(), None);
        for key in ["marker", "winner", "counter", "large"] {
            second.delete(key).await.unwrap();
            assert_eq!(first.get(key).await.unwrap(), None);
        }
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn adaptive_state_is_shared_bounded_and_evaluates_atomically() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("waf-adaptive-test:{}:{stamp}:", std::process::id());
        let first = Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let second = Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let context = CallContext::with_timeout(Duration::from_secs(60));

        assert_eq!(
            first
                .adaptive_observe_with_context("shared", 100, 20, true, Some("192.0.2.1"), &context)
                .await
                .unwrap(),
            (1, 1, 1)
        );
        assert_eq!(
            second
                .adaptive_observe_with_context(
                    "shared",
                    100,
                    20,
                    false,
                    Some("192.0.2.1"),
                    &context
                )
                .await
                .unwrap(),
            (2, 1, 1)
        );
        assert_eq!(
            first
                .adaptive_snapshot_with_context("shared", 100, 20, &context)
                .await
                .unwrap(),
            (2, 1, 1)
        );

        let evaluation = second
            .adaptive_evaluate_with_context(
                "shared",
                100,
                20,
                1,
                [1, 3, 5],
                [1, 10, 20],
                [0.9, 0.95, 0.99],
                [100.0, 100.0, 100.0],
                10_000.0,
                &context,
            )
            .await
            .unwrap();
        assert_eq!((evaluation.0, evaluation.1, evaluation.2), (2, 1, 1));
        assert_eq!(evaluation.5, 1);

        for index in 1..=1_025 {
            let ip = format!("2001:db8::{index:x}");
            first
                .adaptive_observe_with_context("bounded", 200, 20, true, Some(&ip), &context)
                .await
                .unwrap();
        }
        assert_eq!(
            second
                .adaptive_snapshot_with_context("bounded", 200, 20, &context)
                .await
                .unwrap(),
            (1_025, 1_025, 1_024)
        );

        first
            .adaptive_observe_with_context("rolling", 300, 1, true, Some("192.0.2.2"), &context)
            .await
            .unwrap();
        assert_eq!(
            second
                .adaptive_snapshot_with_context("rolling", 301, 1, &context)
                .await
                .unwrap(),
            (0, 0, 0)
        );
    }
}
