use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use tokio::{sync::Semaphore, time::timeout};

use crate::config::{RateLimit, RedisRateLimit};

pub enum RateDecision {
    Allow,
    Limited { retry_after: Option<u64> },
    Unavailable,
}

pub enum RateLimiter {
    Disabled,
    Local(Limiter),
    Shared(SharedLimiter),
}

impl RateLimiter {
    pub fn new(settings: &RateLimit) -> Result<Self, Box<dyn std::error::Error>> {
        if !settings.enabled {
            return Ok(Self::Disabled);
        }
        match &settings.redis {
            Some(redis) => Ok(Self::Shared(SharedLimiter::new(settings, redis)?)),
            None => Ok(Self::Local(Limiter::new(
                settings.requests_per_second,
                settings.burst,
                Duration::from_secs(settings.ban_seconds),
            ))),
        }
    }

    pub async fn decide(&self, site: &str, ip: IpAddr) -> RateDecision {
        match self {
            Self::Disabled => RateDecision::Allow,
            Self::Local(limiter) => {
                if limiter.allow(&format!("{site}:{ip}")) {
                    RateDecision::Allow
                } else {
                    RateDecision::Limited { retry_after: None }
                }
            }
            Self::Shared(limiter) => limiter.decide(site, ip).await,
        }
    }

    pub async fn ready(&self) -> bool {
        match self {
            Self::Shared(limiter) => limiter.run(&limiter.probe_key, "probe").await.is_some(),
            _ => true,
        }
    }
}

pub struct SharedLimiter {
    connection: ConnectionManager,
    script: redis::Script,
    prefix: String,
    probe_key: String,
    rate: f64,
    burst: u32,
    ban_ms: u64,
    ttl_ms: u64,
    deadline: Duration,
    pending: Semaphore,
}

impl SharedLimiter {
    fn new(
        settings: &RateLimit,
        redis: &RedisRateLimit,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        const MAX_PENDING: usize = 256;
        let deadline = Duration::from_millis(redis.timeout_ms);
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(deadline))
            .set_response_timeout(Some(deadline))
            .set_concurrency_limit(MAX_PENDING)
            .set_number_of_retries(0);
        let connection = ConnectionManager::new_lazy_with_config(redis.client()?, options)?;
        let ban_ms = settings.ban_seconds * 1000;
        let refill_ms =
            (f64::from(settings.burst) / settings.requests_per_second * 1000.0).ceil() as u64;
        let prefix = format!("{}:rate:v1", redis.namespace);
        Ok(Self {
            connection,
            script: redis::Script::new(include_str!("rate_limit.lua")),
            probe_key: format!("{prefix}:ready"),
            prefix,
            rate: settings.requests_per_second,
            burst: settings.burst,
            ban_ms,
            ttl_ms: refill_ms.max(ban_ms).max(60_000),
            deadline,
            pending: Semaphore::new(MAX_PENDING),
        })
    }

    async fn decide(&self, site: &str, ip: IpAddr) -> RateDecision {
        // Length-prefix the site so delimiters in site names and IPv6 cannot
        // make two site/IP pairs share a key.
        let site = site.to_lowercase();
        let key = format!("{}:bucket:{}:{site}:{ip}", self.prefix, site.len());
        match self.run(&key, "bucket").await {
            Some(0) => RateDecision::Allow,
            Some(seconds) => RateDecision::Limited {
                retry_after: Some(seconds),
            },
            None => RateDecision::Unavailable,
        }
    }

    async fn run(&self, key: &str, operation: &str) -> Option<u64> {
        let _permit = self.pending.try_acquire().ok()?;
        let mut connection = self.connection.clone();
        let mut invocation = self.script.prepare_invoke();
        invocation
            .key(key)
            .arg(self.rate)
            .arg(self.burst)
            .arg(self.ban_ms)
            .arg(self.ttl_ms)
            .arg(operation);
        match timeout(self.deadline, invocation.invoke_async(&mut connection)).await {
            Ok(Ok(result)) => Some(result),
            Ok(Err(err)) => {
                tracing::debug!(kind = ?err.kind(), "Redis rate limiter failed");
                None
            }
            Err(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
    blocked_until: Option<Instant>,
}

struct Buckets {
    entries: HashMap<String, Bucket>,
    last_sweep: Instant,
}

pub struct Limiter {
    buckets: Mutex<Buckets>,
    rate: f64,
    burst: f64,
    ban: Duration,
}
impl Limiter {
    pub fn new(rate: f64, burst: u32, ban: Duration) -> Self {
        Self {
            buckets: Mutex::new(Buckets {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            }),
            rate,
            burst: f64::from(burst),
            ban,
        }
    }
    pub fn allow(&self, key: &str) -> bool {
        let mut buckets = self.buckets.lock().expect("rate limiter mutex poisoned");
        let now = Instant::now();
        if now.duration_since(buckets.last_sweep) >= Duration::from_secs(60) {
            buckets.entries.retain(|_, bucket| {
                let idle = now.duration_since(bucket.updated);
                idle < Duration::from_secs(600)
                    || bucket.blocked_until.is_some_and(|until| now < until)
                    || bucket.tokens + idle.as_secs_f64() * self.rate < self.burst
            });
            buckets.last_sweep = now;
        }
        let map = &mut buckets.entries;
        if map.len() >= 200_000 && !map.contains_key(key) {
            return false;
        }
        let bucket = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
            blocked_until: None,
        });
        if bucket.blocked_until.is_some_and(|until| now < until) {
            return false;
        }
        bucket.blocked_until = None;
        bucket.tokens = (bucket.tokens
            + now.duration_since(bucket.updated).as_secs_f64() * self.rate)
            .min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            bucket.blocked_until = Some(now + self.ban);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tokio::task::JoinSet;

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn redis_replicas_share_one_burst() {
        let url = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let settings = serde_json::from_value(serde_json::json!({
            "requests_per_second": 0.05,
            "burst": 8,
            "redis": { "url": url, "namespace": format!("waf-test-{}-{stamp}", std::process::id()) }
        }))
        .unwrap();
        let first = Arc::new(RateLimiter::new(&settings).unwrap());
        let second = Arc::new(RateLimiter::new(&settings).unwrap());
        assert!(first.ready().await);
        assert!(second.ready().await);

        let ip = "2001:db8:1::".parse().unwrap();
        let mut requests = JoinSet::new();
        for replica in [first.as_ref(), second.as_ref()] {
            assert!(matches!(
                replica.decide("site", ip).await,
                RateDecision::Allow
            ));
        }
        for index in 0..30 {
            let replica = if index % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            };
            requests.spawn(async move { replica.decide("site", ip).await });
        }
        let mut allowed = 2;
        while let Some(result) = requests.join_next().await {
            match result.unwrap() {
                RateDecision::Allow => allowed += 1,
                RateDecision::Limited {
                    retry_after: Some(seconds),
                } => assert!(seconds > 0),
                _ => panic!("expected a Redis rate-limit decision"),
            }
        }
        assert_eq!(allowed, 8);
        assert!(matches!(
            second.decide("another-site", ip).await,
            RateDecision::Allow
        ));
    }
}
