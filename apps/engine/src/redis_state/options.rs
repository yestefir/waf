use super::*;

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

pub(super) async fn wait_for_cancellation<T>(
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

pub(super) fn redis_retry_duration(
    value: Option<&str>,
    default: Duration,
) -> Result<Duration, Error> {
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

pub(super) fn is_zero_go_duration(value: &str) -> bool {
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

pub(super) fn redis_pool_size(value: Option<&str>, default: usize) -> Result<usize, Error> {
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

pub(super) fn redis_positive_usize(value: Option<&str>) -> Result<Option<usize>, Error> {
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

pub(super) fn redis_pool_duration(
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

pub(super) fn redis_valid_duration(value: Option<&str>) -> bool {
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

pub(super) fn redis_url_bool(value: Option<&str>) -> Result<bool, Error> {
    match value {
        None | Some("") | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => Err(Error::Invalid("invalid redis.url pool_fifo")),
    }
}

pub(super) fn redis_command_should_retry(error: &redis::RedisError) -> bool {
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

pub(super) fn redis_error_should_retry(error: &Error) -> bool {
    match error {
        Error::Busy => true,
        Error::Redis(error) => redis_command_should_retry(error),
        Error::Invalid(_) | Error::Timeout | Error::Closed | Error::ContextCancelled => false,
    }
}

pub(super) fn redis_retry_delay(attempt: usize, min: Duration, max: Duration) -> Duration {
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

pub(super) fn jittered_lifetime(lifetime: Duration, jitter: Duration) -> Duration {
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

pub(super) fn ttl_ms(ttl: Duration) -> Result<u64, Error> {
    if !(MIN_TTL..=MAX_TTL).contains(&ttl) {
        return Err(Error::Invalid("Redis state TTL must be 1ms..30d"));
    }
    Ok(ttl.as_millis() as u64)
}

pub(super) fn validate_value(value: &str) -> Result<(), Error> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(Error::Invalid("Redis state value exceeds 256 KiB"));
    }
    Ok(())
}
