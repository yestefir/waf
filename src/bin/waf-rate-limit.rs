use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Deserializer, Serialize, de::Visitor};
use serde_json::{Value, json, value::RawValue};
use tokio::time::MissedTickBehavior;
use tonic::Status;
use waf::module::{self, CallContext, Client, Hooks, Manifest, Request};

const SHARDS: usize = 64;
const BUCKETS_PER_SHARD: usize = 250_000_usize.div_ceil(SHARDS);
const REDIS_MAX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "null_f64_default")]
    requests_per_second: f64,
    #[serde(deserialize_with = "null_f64_default")]
    burst: f64,
    #[serde(deserialize_with = "null_i64_default")]
    ban_seconds: i64,
}

impl Config {
    fn validate(&self) -> Result<(), &'static str> {
        if !self.requests_per_second.is_finite()
            || self.requests_per_second <= 0.0
            || !self.burst.is_finite()
            || self.burst < 1.0
            || !(1..=86400).contains(&self.ban_seconds)
        {
            return Err("invalid rate-limit settings");
        }
        Ok(())
    }
}

fn null_f64_default<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<f64>::deserialize(deserializer)?.unwrap_or_default())
}

fn null_i64_default<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoIntVisitor;

    impl Visitor<'_> for GoIntVisitor {
        type Value = i64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an integer-compatible Go YAML value")
        }

        fn visit_i64<E>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            i64::try_from(value).map_err(E::custom)
        }

        fn visit_f64<E>(self, value: f64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            if !value.is_finite() || value < i64::MIN as f64 || value >= 9_223_372_036_854_775_808.0
            {
                return Err(E::custom("value out of range for int64"));
            }
            Ok(value as i64)
        }

        fn visit_unit<E>(self) -> Result<i64, E> {
            Ok(0)
        }
    }

    deserializer.deserialize_any(GoIntVisitor)
}

struct Bucket {
    tokens: f64,
    last_fill: Instant,
    last_ban: Option<Instant>,
}

impl Bucket {
    fn ban_until(&self, ban: Duration) -> Option<Instant> {
        self.last_ban.map(|start| start + ban)
    }
}

type Shard = Mutex<HashMap<String, Bucket>>;

struct Limiter {
    config: Config,
    shards: [Shard; SHARDS],
    ban: Duration,
    shared: SharedWindow,
    redis: OnceLock<Client>,
    redis_errors: AtomicU64,
    last_warning: Mutex<Option<Instant>>,
    janitor: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Limiter {
    fn new(config: Config) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            ban: Duration::from_secs(config.ban_seconds as u64),
            shared: SharedWindow::new(&config),
            redis: OnceLock::new(),
            redis_errors: AtomicU64::new(0),
            last_warning: Mutex::new(None),
            janitor: Mutex::new(None),
            config,
        }
    }

    fn shard(&self, key: &str) -> &Shard {
        let mut hash = 2_166_136_261_u32;
        for byte in key.bytes() {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(16_777_619);
        }
        &self.shards[hash as usize % SHARDS]
    }

    fn local_retry_after(&self, key: &str, now: Instant) -> Option<u64> {
        let mut buckets = self.shard(key).lock().expect("rate limit shard");
        if buckets.len() >= BUCKETS_PER_SHARD && !buckets.contains_key(key) {
            self.evict(&mut buckets, now);
            if buckets.len() >= BUCKETS_PER_SHARD {
                return Some(self.config.ban_seconds as u64);
            }
        }
        let bucket = buckets.entry(key.into()).or_insert(Bucket {
            tokens: self.config.burst,
            last_fill: now,
            last_ban: None,
        });
        let now = now.max(bucket.last_fill);
        if let Some(until) = bucket.ban_until(self.ban).filter(|until| now < *until) {
            let remaining = until - now;
            return Some(remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0));
        }
        let elapsed = (now - bucket.last_fill).as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * self.config.requests_per_second).min(self.config.burst);
        bucket.last_fill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return None;
        }
        bucket.last_ban = Some(now);
        Some(self.config.ban_seconds as u64)
    }

    fn evict(&self, buckets: &mut HashMap<String, Bucket>, now: Instant) {
        let expired = |bucket: &Bucket| bucket.ban_until(self.ban).is_none_or(|until| now > until);
        let _ = buckets
            .extract_if(|_, bucket| {
                expired(bucket)
                    && now.saturating_duration_since(bucket.last_fill) > Duration::from_secs(120)
            })
            .take(21)
            .count();
        if buckets.len() >= BUCKETS_PER_SHARD {
            let _ = buckets
                .extract_if(|_, bucket| {
                    expired(bucket)
                        && now.saturating_duration_since(bucket.last_fill)
                            > Duration::from_secs(120)
                })
                .take(11)
                .count();
        }
    }

    fn prune(&self, now: Instant) {
        for shard in &self.shards {
            shard.lock().expect("rate limit shard").retain(|_, bucket| {
                now.saturating_duration_since(bucket.last_fill) <= Duration::from_secs(300)
                    || bucket.ban_until(self.ban).is_some_and(|until| now <= until)
                    || bucket.last_ban.is_some_and(|start| {
                        now.saturating_duration_since(start) <= Duration::from_secs(3600)
                    })
            });
        }
    }

    async fn inspect(
        &self,
        input: Box<RawValue>,
        context: CallContext,
        payload_present: bool,
    ) -> Result<Decision, Status> {
        if context.is_cancelled() {
            return Err(
                if context
                    .deadline()
                    .is_some_and(|deadline| deadline <= Instant::now())
                {
                    Status::deadline_exceeded("context deadline exceeded")
                } else {
                    Status::cancelled("context canceled")
                },
            );
        }
        if !payload_present {
            return Err(Status::unknown("unexpected end of JSON input"));
        }
        let request = serde_json::from_str::<Option<Request>>(input.get())
            .map_err(|error| Status::unknown(error.to_string()))?
            .unwrap_or_default();
        let Ok(client_ip) = request.client_ip.parse::<IpAddr>() else {
            return Err(Status::unknown("site and client_ip required"));
        };
        if request.site.is_empty() {
            return Err(Status::unknown("site and client_ip required"));
        }
        let key = format!(
            "{}/{}",
            request.site,
            waf::client_ip::rate_limit_key(client_ip)
        );
        if let Some(retry) = self.local_retry_after(&key, Instant::now()) {
            return Ok(Decision::limited(retry));
        }
        if let Some(redis) = self.redis.get() {
            match self.shared.exceeded(redis, &key, &context).await {
                Ok(true) => {
                    let mut buckets = self.shard(&key).lock().expect("rate limit shard");
                    if let Some(bucket) = buckets.get_mut(&key) {
                        bucket.last_ban = Some(Instant::now());
                    }
                    return Ok(Decision::limited(self.config.ban_seconds as u64));
                }
                Ok(false) => {}
                Err(error) => self.record_redis_failure(error.code()),
            }
        }
        Ok(Decision {
            allowed: true,
            ..Decision::default()
        })
    }

    fn record_redis_failure(&self, code: tonic::Code) {
        let failures = self.redis_errors.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Instant::now();
        let mut last = self.last_warning.lock().expect("rate limit warning");
        if last.is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(60)) {
            *last = Some(now);
            eprintln!(
                "rate-limit: shared counter unavailable, using local limits ({failures} failures, {code})"
            );
        }
    }

    fn status(&self) -> Value {
        let shared = self.redis.get().is_some();
        let failures = self.redis_errors.load(Ordering::Relaxed);
        json!({
            "enabled": true,
            "configurable": true,
            "backend": if shared { "redis" } else { "memory" },
            "fallback": shared && failures > 0,
            "redis_errors": failures,
            "profiles": [{
                "name": "default", "path": "", "methods": [], "navigation_only": false,
                "requests_per_second": self.config.requests_per_second,
                "burst": self.config.burst,
                "ban_seconds": self.config.ban_seconds,
            }],
            "skip_paths": [],
            "active_bans": [],
            "ban_scope": "observed_on_this_instance",
        })
    }
}

struct SharedWindow {
    seconds: u64,
    limit: i64,
}

impl SharedWindow {
    fn new(config: &Config) -> Self {
        Self {
            seconds: (config.burst / config.requests_per_second).ceil().max(1.0) as u64,
            limit: config.burst.ceil() as i64,
        }
    }

    async fn exceeded(
        &self,
        redis: &Client,
        key: &str,
        context: &CallContext,
    ) -> Result<bool, Status> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Status::internal("invalid system clock"))?;
        let ttl_ms = self.seconds.saturating_mul(2000);
        if ttl_ms > REDIS_MAX_TTL_MS {
            return Err(Status::invalid_argument(
                "shared rate limit window exceeds Redis TTL",
            ));
        }
        let slot = now.as_secs() / self.seconds;
        let reply: Increment = redis
            .call_with_context(
                context,
                "redis.increment",
                json!({"key": format!("ratelimit/{key}/{slot}"), "delta": 1, "ttl_ms": ttl_ms}),
            )
            .await?;
        Ok(reply.value > self.limit)
    }
}

#[derive(Deserialize)]
struct Increment {
    value: i64,
}

#[derive(Deserialize, Default, Serialize)]
struct Decision {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl Decision {
    fn limited(retry_after: u64) -> Self {
        Self {
            allowed: false,
            status: Some(429),
            reason: Some("rate_limit"),
            retry_after: Some(retry_after),
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("rate-limit", "1.2.0");
    manifest.description =
        "Per-site/IP token-bucket rate limiter with optional counters shared through Redis".into();
    manifest.capabilities = vec!["request.inspect".into(), "rate-limit.status".into()];
    manifest.optional.insert("redis".into(), "^1.0.0".into());
    manifest.requirements = Some(json!({
        "module": "rate-limit",
        "name": "Rate Limiter",
        "description": "Per-site and per-IP token-bucket rate limiting with optional shared Redis counters",
        "provides": ["request.inspect"],
        "dependencies": [{
            "module": "redis", "required": false, "version": "^1.0.0", "active_when_missing": true,
            "fallback_behavior": "in_memory_token_buckets", "capabilities_used": ["storage.redis"],
            "description": "Optional Redis state. When missing, token buckets are maintained in local memory.",
        }],
        "subscribes": ["request.blocked"],
        "consumers": ["proxy"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        config.validate()?;
        let limiter = Arc::new(Limiter::new(config));
        let inspection = limiter.clone();
        host.handle_raw_with_context_presence(
            "request.inspect",
            move |context, input, payload_present| {
                let inspection = inspection.clone();
                async move { inspection.inspect(input, context, payload_present).await }
            },
        )?;
        let status = limiter.clone();
        host.handle("rate-limit.status", move |_| {
            let status = status.clone();
            async move { Ok(status.status()) }
        })?;
        let start_limiter = limiter.clone();
        let stop_limiter = limiter.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let limiter = start_limiter.clone();
                Box::pin(async move {
                    if let Some(redis) = host.optional_service("redis")? {
                        limiter
                            .redis
                            .set(redis)
                            .map_err(|_| Status::internal("rate limiter already configured"))?;
                    }
                    let cancel = host.context();
                    let task_limiter = limiter.clone();
                    let task = tokio::spawn(async move {
                        let period = Duration::from_secs(30);
                        let mut ticker =
                            tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = ticker.tick() => task_limiter.prune(Instant::now()),
                            }
                        }
                    });
                    *limiter.janitor.lock().expect("rate limiter janitor") = Some(task);
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let limiter = stop_limiter.clone();
                Box::pin(async move {
                    let task = limiter.janitor.lock().expect("rate limiter janitor").take();
                    if let Some(task) = task {
                        task.await
                            .map_err(|_| Status::internal("rate limiter task failed"))?;
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_and_ban_are_isolated_by_site_and_ip() {
        let limiter = Limiter::new(Config {
            requests_per_second: 1.0,
            burst: 2.0,
            ban_seconds: 5,
        });
        let key = "web/192.0.2.1";
        let now = Instant::now();
        assert_eq!(limiter.local_retry_after(key, now), None);
        assert_eq!(limiter.local_retry_after(key, now), None);
        assert_eq!(limiter.local_retry_after(key, now), Some(5));
        assert_eq!(
            limiter.local_retry_after(key, now + Duration::from_millis(4001)),
            Some(1)
        );
        assert_eq!(limiter.local_retry_after("other/192.0.2.1", now), None);
        assert_eq!(limiter.local_retry_after("web/192.0.2.2", now), None);
        assert_eq!(
            limiter.local_retry_after(key, now + Duration::from_secs(5)),
            None
        );
    }
}
