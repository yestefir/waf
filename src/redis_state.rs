use std::{
    error::Error as StdError,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use redis::{
    Cmd, FromRedisValue, Script, ScriptInvocation,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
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

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Busy,
    Timeout,
    Redis(redis::RedisError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => f.write_str(message),
            Self::Busy => f.write_str("redis: connection pool timeout"),
            Self::Timeout => f.write_str("Redis state operation timed out"),
            Self::Redis(err) => write!(f, "Redis state operation failed ({:?})", err.kind()),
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
    pool_timeout: Duration,
    pool_fifo: bool,
    namespace: String,
    deadline: Duration,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    increment: Script,
    compare_set: Script,
    rate_limit: Script,
}

struct ConnectionSlot {
    connection: ConnectionManager,
    permit: Arc<Semaphore>,
    last_used: Mutex<Instant>,
    connected: AtomicBool,
}

struct ConnectionLease {
    slot: Arc<ConnectionSlot>,
    permit: Option<OwnedSemaphorePermit>,
    dial_permit: Option<OwnedSemaphorePermit>,
    available: Arc<Notify>,
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        *self.slot.last_used.lock().expect("Redis slot timestamp") = Instant::now();
        self.permit.take();
        self.dial_permit.take();
        self.available.notify_one();
    }
}

impl Store {
    pub fn new(url: &str, namespace: &str, deadline: Duration) -> Result<Self, Error> {
        if namespace.is_empty() || namespace.len() > 128 {
            return Err(Error::Invalid("Redis namespace is required"));
        }
        if !(Duration::from_millis(1)..=Duration::from_secs(5)).contains(&deadline) {
            return Err(Error::Invalid("Redis state timeout must be 1..5000ms"));
        }
        let invalid_url = Error::Invalid("invalid redis.url");
        let mut url = url::Url::parse(url).map_err(|_| invalid_url)?;
        if !matches!(url.scheme(), "redis" | "rediss") || url.host().is_none() {
            return Err(Error::Invalid(
                "redis.url must be a redis:// or rediss:// TCP endpoint",
            ));
        }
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
                    _ => return Err(Error::Invalid("unsupported redis.url option")),
                }
            }
        }
        if let Some(db) = db.filter(|db| !db.is_empty()) {
            if db.parse::<i64>().is_err() {
                return Err(Error::Invalid("invalid redis.url database number"));
            }
            url.set_path(&format!("/{db}"));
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
        url.set_fragment(None);
        let client = redis::Client::open(url).map_err(|_| Error::Invalid("invalid redis.url"))?;
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(deadline))
            .set_response_timeout(Some(deadline))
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
                connection,
                permit: Arc::new(Semaphore::new(1)),
                last_used: Mutex::new(Instant::now()),
                connected: AtomicBool::new(false),
            }));
        }
        Ok(Self {
            state: Arc::new(State {
                connections: Arc::new(connections),
                available: Arc::new(Notify::new()),
                dial_permits: Arc::new(Semaphore::new(max_concurrent_dials)),
                pool_timeout,
                pool_fifo,
                namespace: namespace.to_owned(),
                deadline,
                max_retries,
                min_retry_delay,
                max_retry_delay,
                increment: Script::new(INCREMENT),
                compare_set: Script::new(COMPARE_SET),
                rate_limit: Script::new(include_str!("rate_limit.lua")),
            }),
        })
    }

    pub async fn ping(&self) -> Result<(), Error> {
        self.query(&redis::cmd("PING")).await
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        self.query(redis::cmd("GET").arg(self.key(key)?)).await
    }

    pub async fn set(&self, key: &str, value: &str, ttl: Duration) -> Result<(), Error> {
        validate_value(value)?;
        self.query(
            redis::cmd("SET")
                .arg(self.key(key)?)
                .arg(value)
                .arg("PX")
                .arg(ttl_ms(ttl)?),
        )
        .await
    }

    pub async fn delete(&self, key: &str) -> Result<(), Error> {
        let _: u64 = self.query(redis::cmd("DEL").arg(self.key(key)?)).await?;
        Ok(())
    }

    pub async fn increment(&self, key: &str, delta: i64, ttl: Duration) -> Result<i64, Error> {
        if !(0..=1_000_000).contains(&delta) {
            return Err(Error::Invalid("Redis counter delta must be 0..1000000"));
        }
        let mut call = self.state.increment.prepare_invoke();
        call.key(self.key(key)?).arg(delta).arg(ttl_ms(ttl)?);
        self.invoke(&call).await
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        validate_value(value)?;
        let mut call = self.state.compare_set.prepare_invoke();
        call.key(self.key(key)?)
            .arg(if expected.is_some() {
                "present"
            } else {
                "missing"
            })
            .arg(expected.unwrap_or_default())
            .arg(value)
            .arg(ttl_ms(ttl)?);
        self.invoke(&call).await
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

    fn key(&self, key: &str) -> Result<String, Error> {
        if key.is_empty() || key.len() > 1024 || key.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("invalid Redis state key"));
        }
        Ok(format!("{}{key}", self.state.namespace))
    }

    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, Error> {
        let deadline = tokio::time::Instant::now() + self.state.deadline;
        for attempt in 0..=self.state.max_retries {
            let lease = self.acquire(deadline).await?;
            let mut connection = lease.slot.connection.clone();
            match tokio::time::timeout_at(deadline, cmd.query_async(&mut connection)).await {
                Ok(Ok(value)) => {
                    lease.slot.connected.store(true, Ordering::Relaxed);
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    if error.is_io_error() {
                        lease.slot.connected.store(false, Ordering::Relaxed);
                    } else {
                        lease.slot.connected.store(true, Ordering::Relaxed);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt).await?;
                }
                Ok(Err(error)) => {
                    if error.is_io_error() {
                        lease.slot.connected.store(false, Ordering::Relaxed);
                    } else {
                        lease.slot.connected.store(true, Ordering::Relaxed);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    lease.slot.connected.store(false, Ordering::Relaxed);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }

    async fn invoke<T: FromRedisValue>(&self, call: &ScriptInvocation<'_>) -> Result<T, Error> {
        let deadline = tokio::time::Instant::now() + self.state.deadline;
        for attempt in 0..=self.state.max_retries {
            let lease = self.acquire(deadline).await?;
            let mut connection = lease.slot.connection.clone();
            match tokio::time::timeout_at(deadline, call.invoke_async(&mut connection)).await {
                Ok(Ok(value)) => {
                    lease.slot.connected.store(true, Ordering::Relaxed);
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    if error.is_io_error() {
                        lease.slot.connected.store(false, Ordering::Relaxed);
                    } else {
                        lease.slot.connected.store(true, Ordering::Relaxed);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt).await?;
                }
                Ok(Err(error)) => {
                    if error.is_io_error() {
                        lease.slot.connected.store(false, Ordering::Relaxed);
                    } else {
                        lease.slot.connected.store(true, Ordering::Relaxed);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    lease.slot.connected.store(false, Ordering::Relaxed);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }

    async fn acquire(
        &self,
        operation_deadline: tokio::time::Instant,
    ) -> Result<ConnectionLease, Error> {
        let pool_deadline =
            (tokio::time::Instant::now() + self.state.pool_timeout).min(operation_deadline);
        loop {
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
                let Ok(permit) = slot.permit.clone().try_acquire_owned() else {
                    continue;
                };
                let mut lease = ConnectionLease {
                    slot,
                    permit: Some(permit),
                    dial_permit: None,
                    available: self.state.available.clone(),
                };
                if !lease.slot.connected.load(Ordering::Relaxed) {
                    let permits = self.state.dial_permits.clone();
                    lease.dial_permit =
                        Some(if let Ok(permit) = permits.clone().try_acquire_owned() {
                            permit
                        } else {
                            tokio::time::timeout_at(pool_deadline, permits.acquire_owned())
                                .await
                                .map_err(|_| Error::Busy)?
                                .map_err(|_| Error::Busy)?
                        })
                }
                return Ok(lease);
            }
            tokio::time::timeout_at(pool_deadline, notified)
                .await
                .map_err(|_| Error::Busy)?;
        }
    }

    async fn wait_retry(
        &self,
        deadline: tokio::time::Instant,
        attempt: usize,
    ) -> Result<(), Error> {
        let delay = redis_retry_delay(
            attempt + 1,
            self.state.min_retry_delay,
            self.state.max_retry_delay,
        );
        tokio::time::timeout_at(deadline, tokio::time::sleep(delay))
            .await
            .map_err(|_| Error::Timeout)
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
}
