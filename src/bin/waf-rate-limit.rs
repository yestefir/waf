use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use http::{HeaderName, Method};
use percent_encoding::percent_decode_str;
use regex::bytes::{Regex, RegexBuilder};
use ring::rand::{SecureRandom, SystemRandom};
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
    #[serde(default)]
    profiles: Vec<ProfileConfig>,
    #[serde(default = "default_skip_paths")]
    skip_paths: Vec<String>,
    #[serde(default)]
    redis_on_failure: RedisFailure,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RedisFailure {
    Local,
    #[default]
    Unavailable,
}

impl Config {
    fn validate(&self) -> Result<(), &'static str> {
        if !Quota::new(
            self.requests_per_second,
            self.burst,
            self.ban_seconds as u64,
        )
        .valid()
            || !Quota::new(
                self.requests_per_second * 4.0,
                self.burst * 4.0,
                self.ban_seconds as u64,
            )
            .valid()
            || !(1..=86400).contains(&self.ban_seconds)
            || self.profiles.len() > 64
            || self.skip_paths.len() > 128
        {
            return Err("invalid rate-limit settings");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileConfig {
    name: String,
    path: String,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    header: String,
    #[serde(default)]
    navigation_only: bool,
    requests_per_second: f64,
    burst: f64,
    ban_seconds: u64,
}

#[derive(Clone, Copy)]
struct Quota {
    requests_per_second: f64,
    burst: f64,
    ban_seconds: u64,
}

impl Quota {
    fn new(requests_per_second: f64, burst: f64, ban_seconds: u64) -> Self {
        Self {
            requests_per_second,
            burst,
            ban_seconds,
        }
    }

    fn valid(self) -> bool {
        if !self.requests_per_second.is_finite()
            || self.requests_per_second <= 0.0
            || !self.burst.is_finite()
            || self.burst < 1.0
            || self.burst.ceil() >= i64::MAX as f64
        {
            return false;
        }
        let window = (self.burst / self.requests_per_second).ceil().max(1.0);
        window.is_finite() && window * 2000.0 <= REDIS_MAX_TTL_MS as f64
    }

    fn window_seconds(self) -> u64 {
        (self.burst / self.requests_per_second).ceil().max(1.0) as u64
    }
}

fn default_skip_paths() -> Vec<String> {
    [
        r"^/_next/static/",
        r"^/__nextjs",
        r"^/favicon\.ico$",
        r"\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp)$",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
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
    ban: Duration,
}

impl Bucket {
    fn ban_until(&self) -> Option<Instant> {
        self.last_ban.map(|start| start + self.ban)
    }
}

type Shard = Mutex<HashMap<String, Bucket>>;

struct Profile {
    name: String,
    path: Regex,
    methods: Vec<String>,
    header: Option<String>,
    navigation_only: bool,
    quota: Quota,
}

impl Profile {
    fn compile(config: ProfileConfig) -> Result<Self, String> {
        if config.name.is_empty()
            || config.name.len() > 64
            || !config
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            || matches!(config.name.as_str(), "default" | "static")
            || config.path.is_empty()
            || config.path.len() > 512
            || config.methods.len() > 16
        {
            return Err(format!("invalid rate-limit profile {:?}", config.name));
        }
        let quota = Quota::new(config.requests_per_second, config.burst, config.ban_seconds);
        if !(1..=86400).contains(&config.ban_seconds) || !quota.valid() {
            return Err(format!("invalid rate-limit profile {:?}", config.name));
        }
        let path = RegexBuilder::new(&config.path)
            .unicode(false)
            .size_limit(1 << 20)
            .build()
            .map_err(|error| format!("rate-limit profile {:?} path: {error}", config.name))?;
        let methods = config
            .methods
            .iter()
            .map(|method| {
                let method = method.trim().to_ascii_uppercase();
                Method::from_bytes(method.as_bytes()).map_err(|error| {
                    format!("invalid method in profile {:?}: {error}", config.name)
                })?;
                Ok(method)
            })
            .collect::<Result<_, String>>()?;
        let header = if config.header.trim().is_empty() {
            None
        } else {
            Some(
                HeaderName::from_bytes(config.header.trim().as_bytes())
                    .map_err(|error| {
                        format!("invalid header in profile {:?}: {error}", config.name)
                    })?
                    .as_str()
                    .to_owned(),
            )
        };
        Ok(Self {
            name: config.name,
            path,
            methods,
            header,
            navigation_only: config.navigation_only,
            quota,
        })
    }

    fn matches(&self, path: &[u8], request: &Request) -> bool {
        if !self.path.is_match(path)
            || (!self.methods.is_empty()
                && !self
                    .methods
                    .iter()
                    .any(|method| method.eq_ignore_ascii_case(&request.method)))
        {
            return false;
        }
        if self.header.as_deref().is_some_and(|header| {
            !request.header.iter().any(|(name, values)| {
                name.eq_ignore_ascii_case(header) && values.as_ref().is_some_and(|v| !v.is_empty())
            })
        }) {
            return false;
        }
        !self.navigation_only || is_navigation(request)
    }
}

fn is_navigation(request: &Request) -> bool {
    request.header.iter().any(|(name, values)| {
        let Some(values) = values else {
            return false;
        };
        if name.eq_ignore_ascii_case("sec-fetch-dest") {
            return values
                .iter()
                .any(|value| value.eq_ignore_ascii_case("document"));
        }
        name.eq_ignore_ascii_case("accept")
            && values
                .iter()
                .any(|value| value.to_ascii_lowercase().contains("text/html"))
    })
}

struct Limiter {
    default: Quota,
    profiles: Vec<Profile>,
    skip_paths: Vec<Regex>,
    skip_path_patterns: Vec<String>,
    redis_on_failure: RedisFailure,
    shards: [Shard; SHARDS],
    redis: OnceLock<Client>,
    redis_ready: AtomicBool,
    redis_errors: AtomicU64,
    last_warning: Mutex<Option<Instant>>,
    janitor: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Limiter {
    fn new(config: Config) -> Result<Self, String> {
        let default = Quota::new(
            config.requests_per_second,
            config.burst,
            config.ban_seconds as u64,
        );
        let mut names = HashSet::from(["default".to_owned(), "static".to_owned()]);
        let profiles = config
            .profiles
            .into_iter()
            .map(|profile| {
                if !names.insert(profile.name.clone()) {
                    return Err(format!("duplicate rate-limit profile {:?}", profile.name));
                }
                Profile::compile(profile)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let skip_path_patterns = config.skip_paths;
        let redis_on_failure = config.redis_on_failure;
        let skip_paths = skip_path_patterns
            .iter()
            .map(|pattern| {
                if pattern.len() > 512 {
                    return Err("rate-limit skip path exceeds 512 bytes".to_owned());
                }
                RegexBuilder::new(pattern)
                    .unicode(false)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|error| format!("rate-limit skip path {pattern:?}: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            default,
            profiles,
            skip_paths,
            skip_path_patterns,
            redis_on_failure,
            redis: OnceLock::new(),
            redis_ready: AtomicBool::new(false),
            redis_errors: AtomicU64::new(0),
            last_warning: Mutex::new(None),
            janitor: Mutex::new(None),
        })
    }

    fn shard(&self, key: &str) -> &Shard {
        let mut hash = 2_166_136_261_u32;
        for byte in key.bytes() {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(16_777_619);
        }
        &self.shards[hash as usize % SHARDS]
    }

    fn local_retry_after(&self, key: &str, quota: Quota, now: Instant) -> Option<u64> {
        let mut buckets = self.shard(key).lock().expect("rate limit shard");
        if buckets.len() >= BUCKETS_PER_SHARD && !buckets.contains_key(key) {
            self.evict(&mut buckets, now);
            if buckets.len() >= BUCKETS_PER_SHARD {
                return Some(quota.ban_seconds);
            }
        }
        let bucket = buckets.entry(key.into()).or_insert(Bucket {
            tokens: quota.burst,
            last_fill: now,
            last_ban: None,
            ban: Duration::from_secs(quota.ban_seconds),
        });
        let now = now.max(bucket.last_fill);
        if let Some(until) = bucket.ban_until().filter(|until| now < *until) {
            let remaining = until - now;
            return Some(remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0));
        }
        let elapsed = (now - bucket.last_fill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * quota.requests_per_second).min(quota.burst);
        bucket.last_fill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return None;
        }
        bucket.last_ban = Some(now);
        Some(quota.ban_seconds)
    }

    fn evict(&self, buckets: &mut HashMap<String, Bucket>, now: Instant) {
        let expired = |bucket: &Bucket| bucket.ban_until().is_none_or(|until| now > until);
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
                    || bucket.ban_until().is_some_and(|until| now <= until)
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
        let path = request.uri.split('?').next().unwrap_or("/");
        let path = percent_decode_str(path).decode_utf8_lossy();
        let (profile, quota) = if let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.matches(path.as_bytes(), &request))
        {
            (profile.name.as_str(), profile.quota)
        } else if matches!(request.method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
            && self
                .skip_paths
                .iter()
                .any(|pattern| pattern.is_match(path.as_bytes()))
        {
            (
                "static",
                Quota::new(
                    self.default.requests_per_second * 4.0,
                    self.default.burst * 4.0,
                    self.default.ban_seconds,
                ),
            )
        } else {
            ("default", self.default)
        };
        let site = request.site.to_ascii_lowercase();
        let ip_key = waf::client_ip::rate_limit_key(client_ip);
        let key = format!("{}:{profile}:{}:{site}:{ip_key}", profile.len(), site.len());
        let shared = self.redis.get();
        let local_policy = shared.is_none() || self.redis_on_failure == RedisFailure::Local;
        if local_policy && let Some(retry) = self.local_retry_after(&key, quota, Instant::now()) {
            return Ok(Decision::limited(retry));
        }
        if let Some(redis) = shared {
            match SharedQuota::check(redis, &key, quota, &context).await {
                Ok(Some(retry_after)) => {
                    self.redis_ready.store(true, Ordering::Relaxed);
                    let mut buckets = self.shard(&key).lock().expect("rate limit shard");
                    if let Some(bucket) = buckets.get_mut(&key) {
                        bucket.last_ban = Some(Instant::now());
                    }
                    return Ok(Decision::limited(retry_after));
                }
                Ok(None) => self.redis_ready.store(true, Ordering::Relaxed),
                Err(error)
                    if matches!(
                        error.code(),
                        tonic::Code::Cancelled | tonic::Code::DeadlineExceeded
                    ) =>
                {
                    return Err(error);
                }
                Err(error) => {
                    self.redis_ready.store(false, Ordering::Relaxed);
                    self.record_redis_failure(error.code());
                    if self.redis_on_failure == RedisFailure::Unavailable {
                        return Err(Status::unavailable("shared rate-limit backend unavailable"));
                    }
                }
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
            let action = match self.redis_on_failure {
                RedisFailure::Local => "using local limits",
                RedisFailure::Unavailable => "rejecting requests",
            };
            eprintln!(
                "rate-limit: shared counter unavailable, {action} ({failures} failures, {code})"
            );
        }
    }

    async fn probe_redis(&self) {
        let Some(redis) = self.redis.get() else {
            return;
        };
        match redis
            .call_with_timeout::<_, Value>("redis.status", (), Duration::from_millis(500))
            .await
        {
            Ok(status) if status["ready"] == true => {
                if !self.redis_ready.swap(true, Ordering::Relaxed) {
                    eprintln!("rate-limit: shared Redis quota restored");
                }
            }
            Ok(_) => {
                self.redis_ready.store(false, Ordering::Relaxed);
                self.record_redis_failure(tonic::Code::Unavailable);
            }
            Err(error) => {
                self.redis_ready.store(false, Ordering::Relaxed);
                self.record_redis_failure(error.code());
            }
        }
    }

    fn status(&self) -> Value {
        let shared = self.redis.get().is_some();
        let failures = self.redis_errors.load(Ordering::Relaxed);
        let redis_ready = self.redis_ready.load(Ordering::Relaxed);
        let fallback = shared && !redis_ready && self.redis_on_failure == RedisFailure::Local;
        let ready = !shared || redis_ready || self.redis_on_failure == RedisFailure::Local;
        let mut profiles = vec![
            json!({
                "name": "default", "path": "", "methods": [], "navigation_only": false,
                "requests_per_second": self.default.requests_per_second,
                "burst": self.default.burst,
                "ban_seconds": self.default.ban_seconds,
            }),
            json!({
                "name": "static", "path": "",
                "methods": ["GET", "HEAD"], "navigation_only": false,
                "requests_per_second": self.default.requests_per_second * 4.0,
                "burst": self.default.burst * 4.0,
                "ban_seconds": self.default.ban_seconds,
            }),
        ];
        profiles.extend(self.profiles.iter().map(|profile| {
            json!({
                "name": profile.name,
                "path": profile.path.as_str(),
                "methods": profile.methods,
                "header": profile.header,
                "navigation_only": profile.navigation_only,
                "requests_per_second": profile.quota.requests_per_second,
                "burst": profile.quota.burst,
                "ban_seconds": profile.quota.ban_seconds,
            })
        }));
        json!({
            "enabled": true,
            "configurable": true,
            "backend": if shared { "redis" } else { "memory" },
            "fallback": fallback,
            "redis_errors": failures,
            "ready": ready,
            "redis_on_failure": match self.redis_on_failure {
                RedisFailure::Local => "local",
                RedisFailure::Unavailable => "unavailable",
            },
            "profiles": profiles,
            "skip_paths": self.skip_path_patterns,
            "active_bans": [],
            "ban_scope": "observed_on_this_instance",
        })
    }
}

struct SharedQuota;

impl SharedQuota {
    async fn check(
        redis: &Client,
        key: &str,
        quota: Quota,
        context: &CallContext,
    ) -> Result<Option<u64>, Status> {
        let seconds = quota.window_seconds();
        let ttl_ms = seconds.saturating_mul(2000);
        if ttl_ms > REDIS_MAX_TTL_MS {
            return Err(Status::invalid_argument(
                "shared rate limit window exceeds Redis TTL",
            ));
        }
        let mut operation_id = [0; 16];
        SystemRandom::new()
            .fill(&mut operation_id)
            .map_err(|_| Status::internal("secure random unavailable"))?;
        let operation_id = operation_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let reply: QuotaDecision = redis
            .call_with_context(
                context,
                "redis.quota.take",
                json!({
                    "key": key,
                    "rate": quota.requests_per_second,
                    "burst": quota.burst,
                    "ban_seconds": quota.ban_seconds,
                    "operation_id": operation_id
                }),
            )
            .await?;
        if reply.allowed {
            Ok(None)
        } else {
            Ok(Some(reply.retry_after_ms.div_ceil(1000).max(1)))
        }
    }
}

#[derive(Deserialize)]
struct QuotaDecision {
    allowed: bool,
    #[serde(default)]
    retry_after_ms: u64,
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
        "Per-site/IP token-bucket rate limiter with optional shared Redis quotas".into();
    manifest.capabilities = vec!["request.inspect".into(), "rate-limit.status".into()];
    manifest.optional.insert("redis".into(), "^1.0.0".into());
    manifest.requirements = Some(json!({
        "module": "rate-limit",
        "name": "Rate Limiter",
        "description": "Per-site, per-IP and profile rate limiting with optional shared Redis quotas",
        "provides": ["request.inspect"],
        "dependencies": [{
            "module": "redis", "required": false, "version": "^1.0.0", "active_when_missing": true,
            "fallback_behavior": "configurable_local_or_unavailable", "capabilities_used": ["storage.redis"],
            "description": "Optional Redis state. Redis failures use redis_on_failure; absent Redis uses local token buckets.",
        }],
        "subscribes": ["request.blocked"],
        "consumers": ["proxy"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        config.validate()?;
        let limiter = Arc::new(Limiter::new(config)?);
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
                    limiter.probe_redis().await;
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
                                _ = ticker.tick() => {
                                    task_limiter.prune(Instant::now());
                                    task_limiter.probe_redis().await;
                                },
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
            ..Config::default()
        })
        .unwrap();
        let key = "web/192.0.2.1";
        let quota = Quota::new(1.0, 2.0, 5);
        let now = Instant::now();
        assert_eq!(limiter.local_retry_after(key, quota, now), None);
        assert_eq!(limiter.local_retry_after(key, quota, now), None);
        assert_eq!(limiter.local_retry_after(key, quota, now), Some(5));
        assert_eq!(
            limiter.local_retry_after(key, quota, now + Duration::from_millis(4001)),
            Some(1)
        );
        assert_eq!(
            limiter.local_retry_after("other/192.0.2.1", quota, now),
            None
        );
        assert_eq!(limiter.local_retry_after("web/192.0.2.2", quota, now), None);
        assert_eq!(
            limiter.local_retry_after(key, quota, now + Duration::from_secs(5)),
            None
        );
    }
}
