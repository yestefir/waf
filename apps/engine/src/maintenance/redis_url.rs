use super::*;

pub(super) fn parse_redis_url(value: &str) -> Result<url::Url, Box<dyn std::error::Error>> {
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

pub(super) fn validate_redis_query(
    query: &[(String, String)],
) -> Result<(), Box<dyn std::error::Error>> {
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

pub(super) fn valid_redis_duration(value: &str) -> bool {
    value.is_empty()
        || value.parse::<i64>().is_ok()
        || parse_duration(value).is_some()
        || value.strip_prefix('-').is_some_and(|positive| {
            is_zero_go_duration(positive) || parse_duration(positive).is_some()
        })
        || is_zero_go_duration(value)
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

pub(super) fn redis_timeout_option(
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

pub(super) fn redis_backoff_option(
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

pub(super) fn redis_pool_size(value: Option<&str>) -> Result<usize, Box<dyn std::error::Error>> {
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

pub(super) fn redis_pool_timeout(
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

pub(super) fn redis_pool_duration(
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

pub(super) fn jittered_lifetime(lifetime: Duration, jitter: Duration) -> Duration {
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

pub(super) fn redis_retry_delay(attempt: usize, min: Duration, max: Duration) -> Duration {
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
