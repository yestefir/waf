use std::{error::Error as StdError, fmt, sync::Arc, time::Duration};

use redis::{
    Cmd, FromRedisValue, Script, ScriptInvocation,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::Semaphore;

const MAX_PENDING: usize = 256;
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
            Self::Busy => f.write_str("Redis state request limit reached"),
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
    connection: ConnectionManager,
    namespace: String,
    deadline: Duration,
    pending: Semaphore,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    increment: Script,
    compare_set: Script,
    rate_limit: Script,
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
        if let Some(query) = url.query() {
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                match key.as_ref() {
                    "db" => db = Some(value.into_owned()),
                    "protocol" => protocol = Some(value.into_owned()),
                    "max_retries" => max_retries = Some(value.into_owned()),
                    "min_retry_backoff" => min_retry_backoff = Some(value.into_owned()),
                    "max_retry_backoff" => max_retry_backoff = Some(value.into_owned()),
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
        url.set_fragment(None);
        let client = redis::Client::open(url).map_err(|_| Error::Invalid("invalid redis.url"))?;
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(deadline))
            .set_response_timeout(Some(deadline))
            .set_concurrency_limit(MAX_PENDING)
            .set_number_of_retries(0);
        let connection = ConnectionManager::new_lazy_with_config(client, options)?;
        Ok(Self {
            state: Arc::new(State {
                connection,
                namespace: namespace.to_owned(),
                deadline,
                pending: Semaphore::new(MAX_PENDING),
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
        let _permit = self.state.pending.try_acquire().map_err(|_| Error::Busy)?;
        let deadline = tokio::time::Instant::now() + self.state.deadline;
        for attempt in 0..=self.state.max_retries {
            let mut connection = self.state.connection.clone();
            match tokio::time::timeout_at(deadline, cmd.query_async(&mut connection)).await {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt).await?;
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => return Err(Error::Timeout),
            }
        }
        Err(Error::Timeout)
    }

    async fn invoke<T: FromRedisValue>(&self, call: &ScriptInvocation<'_>) -> Result<T, Error> {
        let _permit = self.state.pending.try_acquire().map_err(|_| Error::Busy)?;
        let deadline = tokio::time::Instant::now() + self.state.deadline;
        for attempt in 0..=self.state.max_retries {
            let mut connection = self.state.connection.clone();
            match tokio::time::timeout_at(deadline, call.invoke_async(&mut connection)).await {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt).await?;
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => return Err(Error::Timeout),
            }
        }
        Err(Error::Timeout)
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
    crate::modruntime::parse_duration(value)
        .map(|duration| duration.max(Duration::ZERO))
        .ok_or(Error::Invalid("invalid redis.url retry backoff"))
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
