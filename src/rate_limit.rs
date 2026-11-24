use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use http::{HeaderMap, HeaderName, Method, header};
use percent_encoding::percent_decode_str;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{sync::Semaphore, time::timeout};

use crate::config::{RateLimit, RateProfile, RedisFailure, RedisRateLimit};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limit<'a> {
    pub profile: &'a str,
    pub retry_after: u64,
    pub level: u64,
    pub banned: bool,
}

pub enum RateDecision<'a> {
    Allow,
    Limited(Limit<'a>),
    Unavailable,
}

pub(crate) fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => IpAddr::V6(ipnet::Ipv6Net::new(ip, 64).expect("IPv6 /64").network()),
    }
}

pub(crate) enum CrawlerKind {
    Preview,
    AiSearch,
}

pub(crate) struct CrawlerBudget {
    local: Limiter,
    shared: Option<waf::redis_state::Store>,
}

impl CrawlerBudget {
    pub fn new(shared: Option<waf::redis_state::Store>) -> Self {
        Self {
            local: Limiter::new(),
            shared,
        }
    }

    pub async fn allow(
        &self,
        kind: CrawlerKind,
        site: &str,
        ip: IpAddr,
    ) -> Result<bool, waf::redis_state::Error> {
        let (class, rate, burst) = match kind {
            CrawlerKind::Preview => ("preview", 0.5, 20),
            CrawlerKind::AiSearch => ("ai-search", 2.0, 60),
        };
        let key = format!("{class}:{}:{site}:{}", site.len(), client_key(ip));
        match &self.shared {
            Some(shared) => shared.take_crawler_quota(&key, rate, burst).await,
            None => Ok(self
                .local
                .decide_at(
                    &key,
                    Quota {
                        rate,
                        burst: f64::from(burst),
                        ban: 30,
                        max_ban: 30,
                        window: 30,
                    },
                    Instant::now(),
                )
                .is_none()),
        }
    }
}

#[derive(Clone, Copy)]
struct Quota {
    rate: f64,
    burst: f64,
    ban: u64,
    max_ban: u64,
    window: u64,
}

impl Quota {
    fn validate(self, shared: bool) -> bool {
        const MAX_REDIS_MS: f64 = (1_u64 << 52) as f64;
        self.rate.is_finite()
            && self.rate > 0.0
            && self.burst.is_finite()
            && self.burst >= 1.0
            && Instant::now()
                .checked_add(Duration::from_secs(self.max_ban.max(self.window)))
                .is_some()
            && (!shared
                || ((self.burst / self.rate * 1000.0).ceil() <= MAX_REDIS_MS
                    && self.max_ban.max(self.window) as f64 * 1000.0 <= MAX_REDIS_MS))
    }
}

struct Profile {
    name: String,
    path: Regex,
    methods: Vec<Method>,
    header: Option<HeaderName>,
    navigation: bool,
    quota: Quota,
}

impl Profile {
    fn compile(
        settings: &RateProfile,
        default: Quota,
        shared: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let quota = Quota {
            rate: settings.requests_per_second,
            burst: settings.burst,
            ban: settings.ban_seconds,
            max_ban: default.max_ban.max(settings.ban_seconds),
            window: default.window,
        };
        if settings.path.is_empty() || settings.ban_seconds == 0 || !quota.validate(shared) {
            return Err(format!("invalid rate_limit profile {:?}", settings.name).into());
        }
        let path = RegexBuilder::new(&settings.path)
            .unicode(false)
            .build()
            .map_err(|err| format!("rate_limit profile {:?} path: {err}", settings.name))?;
        let methods = settings
            .methods
            .iter()
            .map(|method| Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes()))
            .collect::<Result<_, _>>()?;
        let header = (!settings.header.is_empty())
            .then(|| HeaderName::from_bytes(settings.header.as_bytes()))
            .transpose()?;
        Ok(Self {
            name: settings.name.clone(),
            path,
            methods,
            header,
            navigation: settings.navigation_only,
            quota,
        })
    }

    fn matches(&self, path: &[u8], method: &Method, headers: &HeaderMap) -> bool {
        (!self.navigation
            || headers
                .get("sec-fetch-dest")
                .is_some_and(|value| value == "document")
            || headers
                .get(header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("text/html")))
            && self
                .header
                .as_ref()
                .is_none_or(|name| headers.get(name).is_some_and(|value| !value.is_empty()))
            && (self.methods.is_empty()
                || self
                    .methods
                    .iter()
                    .any(|value| value.as_str().eq_ignore_ascii_case(method.as_str())))
            && self.path.is_match(path)
    }
}

pub struct RateLimiter {
    enabled: bool,
    default: Quota,
    assets: Quota,
    skip_paths: RegexSet,
    profiles: Vec<Profile>,
    local: Limiter,
    shared: Option<SharedLimiter>,
    bans: Mutex<BanBook>,
}

impl RateLimiter {
    pub fn new(
        settings: &RateLimit,
        skip_paths: &[String],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let default = Quota {
            rate: settings.requests_per_second,
            burst: settings.burst,
            ban: settings.ban_seconds,
            max_ban: settings
                .max_ban_seconds
                .unwrap_or(settings.ban_seconds)
                .max(settings.ban_seconds),
            window: if settings.escalation_window_seconds == 0 {
                3600
            } else {
                settings.escalation_window_seconds
            },
        };
        let assets = Quota {
            rate: default.rate * 4.0,
            burst: default.burst * 4.0,
            ..default
        };
        let shared = settings.redis.is_some();
        if settings.enabled && (!default.validate(shared) || !assets.validate(false))
            || shared && !settings.enabled
        {
            return Err("invalid rate-limit settings".into());
        }
        let mut names = HashSet::from(["default", "static"]);
        let profiles = settings
            .profiles
            .iter()
            .map(|profile| {
                if profile.name.trim().is_empty() || !names.insert(&profile.name) {
                    return Err(format!(
                        "duplicate or reserved rate_limit profile {:?}",
                        profile.name
                    )
                    .into());
                }
                if settings
                    .max_ban_seconds
                    .is_some_and(|max| profile.ban_seconds > max)
                {
                    return Err(format!(
                        "rate_limit profile {:?} ban exceeds max_ban_seconds",
                        profile.name
                    )
                    .into());
                }
                Profile::compile(profile, default, shared)
            })
            .collect::<Result<_, Box<dyn std::error::Error>>>()?;
        let skip_paths = RegexSetBuilder::new(skip_paths)
            .unicode(false)
            .build()
            .map_err(|err| format!("skip_paths: {err}"))?;
        let shared = settings
            .redis
            .as_ref()
            .map(SharedLimiter::new)
            .transpose()?;
        Ok(Self {
            enabled: settings.enabled,
            default,
            assets,
            skip_paths,
            profiles,
            local: Limiter::new(),
            shared,
            bans: Mutex::new(BanBook::default()),
        })
    }

    pub async fn decide<'a>(
        &'a self,
        site: &str,
        ip: IpAddr,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
    ) -> RateDecision<'a> {
        if !self.enabled {
            return RateDecision::Allow;
        }
        let path = percent_decode_str(path).decode_utf8_lossy();
        let (profile, quota) = if let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.matches(path.as_bytes(), method, headers))
        {
            (profile.name.as_str(), profile.quota)
        } else if matches!(*method, Method::GET | Method::HEAD)
            && self.skip_paths.is_match(path.as_bytes())
        {
            ("static", self.assets)
        } else {
            ("default", self.default)
        };
        let site_key = site.to_lowercase();
        let key = if profile == "default" {
            format!("bucket:{}:{site_key}:{ip}", site_key.len())
        } else {
            format!(
                "profile:{}:{profile}:{}:{site_key}:{ip}",
                profile.len(),
                site_key.len()
            )
        };
        let shared = self.shared.as_ref().filter(|_| profile != "static");
        let local = if shared.is_none_or(|shared| shared.failure == RedisFailure::Local) {
            Some(self.local.decide_at(&key, quota, Instant::now()))
        } else {
            None
        };
        if let Some(shared) = shared {
            let observed = shared.retry_at.load(Ordering::Relaxed);
            if shared.failure != RedisFailure::Local || shared.now_ms() >= observed {
                if let Some(result) = shared.decide(&key, quota).await {
                    shared.clear_backoff(observed);
                    if let Some(violation) = result
                        && local.is_some()
                        && quota.ban > 0
                    {
                        self.local.sync_ban(&key, violation, Instant::now());
                    }
                    return self.verdict(key, site, ip, profile, result);
                }
                shared.mark_failure();
            }
        }
        match local {
            Some(result) => self.verdict(key, site, ip, profile, result),
            None => RateDecision::Unavailable,
        }
    }

    pub async fn ready(&self) -> bool {
        let Some(shared) = &self.shared else {
            return true;
        };
        let observed = shared.retry_at.load(Ordering::Relaxed);
        if shared.probe().await {
            shared.clear_backoff(observed);
            true
        } else {
            shared.mark_failure();
            shared.failure == RedisFailure::Local
        }
    }

    pub fn status(&self) -> RateStatus<'_> {
        let mut profiles = Vec::new();
        if self.enabled {
            for profile in &self.profiles {
                profiles.push(ProfileStatus {
                    name: &profile.name,
                    path: profile.path.as_str(),
                    methods: (!profile.methods.is_empty())
                        .then(|| profile.methods.iter().map(Method::as_str).collect()),
                    header: profile.header.as_ref().map(HeaderName::as_str),
                    navigation_only: profile.navigation,
                    requests_per_second: profile.quota.rate,
                    burst: profile.quota.burst,
                    ban_seconds: profile.quota.ban,
                });
            }
            profiles.push(ProfileStatus {
                name: "default",
                path: ".*",
                methods: None,
                header: None,
                navigation_only: false,
                requests_per_second: self.default.rate,
                burst: self.default.burst,
                ban_seconds: self.default.ban,
            });
        }
        let (backend, fallback, redis_errors) =
            self.shared.as_ref().map_or(("memory", false, 0), |shared| {
                (
                    "redis",
                    shared.retry_at.load(Ordering::Relaxed) != 0,
                    shared.errors.load(Ordering::Relaxed),
                )
            });
        let mut bans = self
            .bans
            .lock()
            .expect("rate ban tracker mutex poisoned")
            .active(Instant::now());
        bans.sort_unstable_by(|(at, a), (bt, b)| {
            at.cmp(bt)
                .then(a.site.cmp(&b.site))
                .then(a.ip.cmp(&b.ip))
                .then(a.profile.cmp(&b.profile))
        });
        let active_bans = bans.into_iter().map(|(_, ban)| ban).collect();
        RateStatus {
            enabled: self.enabled,
            configurable: self.enabled,
            profiles,
            skip_paths: self.skip_paths.patterns(),
            backend,
            fallback,
            redis_errors,
            active_bans,
            ban_scope: "observed_on_this_instance",
        }
    }

    fn verdict<'a>(
        &self,
        key: String,
        site: &str,
        ip: IpAddr,
        profile: &'a str,
        violation: Option<Violation>,
    ) -> RateDecision<'a> {
        let Some(violation) = violation else {
            return RateDecision::Allow;
        };
        if !violation.remaining.is_zero() {
            self.bans
                .lock()
                .expect("rate ban tracker mutex poisoned")
                .record(key, site, ip, profile, violation);
        }
        RateDecision::Limited(Limit {
            profile,
            retry_after: violation.retry_after,
            level: violation.level,
            banned: violation.banned,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Violation {
    retry_after: u64,
    level: u64,
    banned: bool,
    remaining: Duration,
}

#[derive(Serialize)]
pub struct RateStatus<'a> {
    pub enabled: bool,
    pub configurable: bool,
    profiles: Vec<ProfileStatus<'a>>,
    skip_paths: &'a [String],
    backend: &'static str,
    pub fallback: bool,
    pub redis_errors: u64,
    active_bans: Vec<ActiveBan>,
    ban_scope: &'static str,
}

#[derive(Serialize)]
struct ProfileStatus<'a> {
    name: &'a str,
    path: &'a str,
    methods: Option<Vec<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<&'a str>,
    navigation_only: bool,
    requests_per_second: f64,
    burst: f64,
    ban_seconds: u64,
}

#[derive(Clone, Serialize)]
struct ActiveBan {
    site: String,
    ip: IpAddr,
    profile: String,
    until: String,
    level: u64,
}

#[derive(Default)]
struct BanBook {
    bans: HashMap<String, (Instant, ActiveBan)>,
    swept: Option<Instant>,
}

impl BanBook {
    fn record(&mut self, key: String, site: &str, ip: IpAddr, profile: &str, violation: Violation) {
        let now = Instant::now();
        if self
            .swept
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.prune(now);
        }
        if self.bans.len() >= 10_000 && !self.bans.contains_key(&key) {
            return;
        }
        if violation.banned
            && self
                .bans
                .get(&key)
                .is_some_and(|(until, ban)| *until > now && ban.level == violation.level)
        {
            return;
        }
        let Some(expires) = now.checked_add(violation.remaining) else {
            return;
        };
        let Some(until) = time::Duration::try_from(violation.remaining)
            .ok()
            .and_then(|remaining| OffsetDateTime::now_utc().checked_add(remaining))
            .and_then(|until| until.format(&Rfc3339).ok())
        else {
            return;
        };
        self.bans.insert(
            key,
            (
                expires,
                ActiveBan {
                    site: site.into(),
                    ip,
                    profile: profile.into(),
                    until,
                    level: violation.level,
                },
            ),
        );
    }

    fn prune(&mut self, now: Instant) {
        self.bans.retain(|_, (until, _)| *until > now);
        self.swept = Some(now);
    }

    fn active(&mut self, now: Instant) -> Vec<(Instant, ActiveBan)> {
        self.prune(now);
        self.bans.values().cloned().collect()
    }
}

struct SharedLimiter {
    connection: ConnectionManager,
    script: redis::Script,
    prefix: String,
    deadline: Duration,
    pending: Semaphore,
    failure: RedisFailure,
    started: Instant,
    retry_at: AtomicU64,
    errors: AtomicU64,
}

impl SharedLimiter {
    fn new(redis: &RedisRateLimit) -> Result<Self, Box<dyn std::error::Error>> {
        const MAX_PENDING: usize = 256;
        if redis.namespace.is_empty()
            || redis.namespace.len() > 64
            || !redis
                .namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || !(1..=5000).contains(&redis.timeout_ms)
        {
            return Err("invalid Redis rate_limit namespace or timeout_ms".into());
        }
        let deadline = Duration::from_millis(redis.timeout_ms);
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(deadline))
            .set_response_timeout(Some(deadline))
            .set_concurrency_limit(MAX_PENDING)
            .set_number_of_retries(0);
        let connection = ConnectionManager::new_lazy_with_config(redis.client()?, options)?;
        Ok(Self {
            connection,
            script: redis::Script::new(include_str!("rate_limit.lua")),
            prefix: format!("{}:rate:v1", redis.namespace),
            deadline,
            pending: Semaphore::new(MAX_PENDING),
            failure: redis.on_failure,
            started: Instant::now(),
            retry_at: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn clear_backoff(&self, observed: u64) {
        if observed > 0
            && self
                .retry_at
                .compare_exchange(observed, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::info!("Redis rate limiter restored");
        }
    }

    fn mark_failure(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if self.failure == RedisFailure::Local
            && self
                .retry_at
                .fetch_max(self.now_ms() + 1000, Ordering::Relaxed)
                == 0
        {
            tracing::warn!("Redis rate limiter switched to local policy");
        }
    }
    async fn probe(&self) -> bool {
        let mut call = self.script.prepare_invoke();
        call.key(format!("{}:ready", self.prefix)).arg("probe");
        self.run(&call).await.is_some()
    }

    async fn decide(&self, key: &str, quota: Quota) -> Option<Option<Violation>> {
        let ttl_ms = ((quota.burst / quota.rate * 1000.0).ceil() as u64)
            .max(60_000)
            .max(quota.max_ban * 1000);
        let mut call = self.script.prepare_invoke();
        call.key(format!("{}:{key}", self.prefix))
            .key(format!("{}:strikes:{key}", self.prefix))
            .arg("decide")
            .arg(quota.rate)
            .arg(quota.burst)
            .arg(quota.ban * 1000)
            .arg(quota.max_ban * 1000)
            .arg(quota.window * 1000)
            .arg(ttl_ms);
        let (retry_after, level, banned, remaining_ms) = self.run(&call).await?;
        Some((retry_after > 0).then_some(Violation {
            retry_after,
            level,
            banned,
            remaining: Duration::from_millis(remaining_ms),
        }))
    }

    async fn run(&self, call: &redis::ScriptInvocation<'_>) -> Option<(u64, u64, bool, u64)> {
        let _permit = self.pending.try_acquire().ok()?;
        let mut connection = self.connection.clone();
        match timeout(self.deadline, call.invoke_async(&mut connection)).await {
            Ok(Ok(result)) => Some(result),
            Ok(Err(err)) => {
                tracing::debug!(kind = ?err.kind(), "Redis rate limiter failed");
                None
            }
            Err(_) => None,
        }
    }
}

struct Bucket {
    tokens: f64,
    updated: Instant,
    blocked_until: Option<Instant>,
    last_strike: Option<Instant>,
    level: u64,
    quota: Quota,
}

struct Buckets {
    entries: HashMap<String, Bucket>,
    last_sweep: Instant,
}

struct Limiter {
    shards: [Mutex<Buckets>; 64],
    hash: RandomState,
}

impl Limiter {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(Buckets {
                    entries: HashMap::new(),
                    last_sweep: Instant::now(),
                })
            }),
            hash: RandomState::new(),
        }
    }

    fn shard(&self, key: &str) -> &Mutex<Buckets> {
        &self.shards[(self.hash.hash_one(key) % self.shards.len() as u64) as usize]
    }

    fn decide_at(&self, key: &str, quota: Quota, now: Instant) -> Option<Violation> {
        let mut buckets = self.shard(key).lock().expect("rate limiter mutex poisoned");
        if now.saturating_duration_since(buckets.last_sweep) >= Duration::from_secs(60) {
            buckets.entries.retain(|_, bucket| {
                let idle = now.saturating_duration_since(bucket.updated);
                idle < Duration::from_secs(600)
                    || bucket.blocked_until.is_some_and(|until| now < until)
                    || bucket.last_strike.is_some_and(|then| {
                        now.saturating_duration_since(then).as_secs() < bucket.quota.window
                    })
                    || bucket.tokens + idle.as_secs_f64() * bucket.quota.rate < bucket.quota.burst
            });
            buckets.last_sweep = now;
        }
        let map = &mut buckets.entries;
        if map.len() >= 200_000 / self.shards.len() && !map.contains_key(key) {
            return Some(Violation {
                retry_after: 1,
                level: 0,
                banned: false,
                remaining: Duration::ZERO,
            });
        }
        let bucket = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: quota.burst,
            updated: now,
            blocked_until: None,
            last_strike: None,
            level: 0,
            quota,
        });
        let now = now.max(bucket.updated);
        if let Some(until) = bucket.blocked_until.filter(|until| now < *until) {
            return Some(Violation {
                retry_after: round_up(until.saturating_duration_since(now)),
                level: bucket.level,
                banned: true,
                remaining: until.saturating_duration_since(now),
            });
        }
        bucket.blocked_until = None;
        let elapsed = now.saturating_duration_since(bucket.updated);
        bucket.tokens = (bucket.tokens + elapsed.as_secs_f64() * quota.rate).min(quota.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return None;
        }
        if bucket
            .last_strike
            .is_none_or(|then| now.saturating_duration_since(then).as_secs() >= quota.window)
        {
            bucket.level = 0;
        }
        bucket.level = bucket.level.saturating_add(1);
        bucket.last_strike = Some(now);
        let duration = quota
            .ban
            .saturating_mul(1 << (bucket.level - 1).min(20))
            .min(quota.max_ban);
        bucket.blocked_until = now.checked_add(Duration::from_secs(duration));
        Some(Violation {
            retry_after: duration.max(1),
            level: bucket.level,
            banned: false,
            remaining: Duration::from_secs(duration),
        })
    }

    fn sync_ban(&self, key: &str, violation: Violation, now: Instant) {
        let mut buckets = self.shard(key).lock().expect("rate limiter mutex poisoned");
        if let Some(bucket) = buckets.entries.get_mut(key)
            && let Some(until) = now.checked_add(violation.remaining)
            && bucket.blocked_until.is_none_or(|current| current < until)
        {
            bucket.blocked_until = Some(until);
            bucket.level = violation.level;
            bucket.last_strike = Some(now);
        }
    }
}

fn round_up(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tokio::task::JoinSet;

    #[test]
    fn ban_escalates_only_on_new_violations_and_resets_after_the_window() {
        let limiter = Limiter::new();
        let quota = Quota {
            rate: 0.01,
            burst: 1.0,
            ban: 1,
            max_ban: 4,
            window: 10,
        };
        let start = Instant::now();
        let decide = |ms| limiter.decide_at("client", quota, start + Duration::from_millis(ms));
        assert_eq!(decide(0), None);
        for (ms, seconds, level, banned) in [
            (0, 1, 1, false),
            (500, 1, 1, true),
            (1000, 2, 2, false),
            (3000, 4, 3, false),
            (7000, 4, 4, false),
            (18000, 1, 1, false),
        ] {
            assert_eq!(
                decide(ms),
                Some(Violation {
                    retry_after: seconds,
                    level,
                    banned,
                    remaining: Duration::from_millis(if banned { 500 } else { seconds * 1000 }),
                })
            );
        }
    }

    #[tokio::test]
    async fn selects_first_matching_profile_then_asset_and_default_budgets() {
        let settings = serde_yaml::from_str(
            r#"
requests_per_second: 0.01
burst: 1.0
profiles:
  - name: navigation
    path: "^/app/"
    methods: [get]
    header: x-nav
    navigation_only: true
    requests_per_second: 0.01
    burst: 1.0
    ban_seconds: 2
  - name: app
    path: "^/app/"
    requests_per_second: 0.01
    burst: 1.5
    ban_seconds: 3
"#,
        )
        .unwrap();
        let limiter = RateLimiter::new(&settings, &[r"\.png$".into()]).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-nav", "1".parse().unwrap());
        let ip = "192.0.2.1".parse().unwrap();
        let app = "/app/cover.png";
        assert!(matches!(
            limiter
                .decide("site", ip, app, &Method::GET, &headers)
                .await,
            RateDecision::Allow
        ));
        assert!(matches!(
            limiter
                .decide("site", ip, app, &Method::GET, &headers)
                .await,
            RateDecision::Limited(Limit {
                profile: "app",
                retry_after: 3,
                ..
            })
        ));
        headers.insert(header::ACCEPT, "text/html".parse().unwrap());
        assert!(matches!(
            limiter
                .decide("site", ip, app, &Method::GET, &headers)
                .await,
            RateDecision::Allow
        ));
        assert!(matches!(
            limiter
                .decide("site", ip, app, &Method::GET, &headers)
                .await,
            RateDecision::Limited(Limit {
                profile: "navigation",
                retry_after: 2,
                ..
            })
        ));
        for _ in 0..4 {
            assert!(matches!(
                limiter
                    .decide("site", ip, "/assets/cover.png", &Method::HEAD, &headers)
                    .await,
                RateDecision::Allow
            ));
        }
        assert!(matches!(
            limiter
                .decide("site", ip, "/assets/cover.png", &Method::GET, &headers)
                .await,
            RateDecision::Limited(Limit {
                profile: "static",
                ..
            })
        ));
        assert!(matches!(
            limiter
                .decide("site", ip, "/assets/cover.png", &Method::POST, &headers)
                .await,
            RateDecision::Allow
        ));
        assert!(matches!(
            limiter
                .decide("site", ip, "/", &Method::GET, &headers)
                .await,
            RateDecision::Limited(Limit {
                profile: "default",
                ..
            })
        ));
    }

    #[test]
    fn observed_ban_status_expires_without_another_request() {
        let mut bans = BanBook::default();
        let ip = "192.0.2.1".parse().unwrap();
        bans.record(
            "site:default:192.0.2.1".into(),
            "site",
            ip,
            "default",
            Violation {
                retry_after: 60,
                remaining: Duration::from_secs(60),
                level: 2,
                banned: false,
            },
        );
        let current = bans.active(Instant::now());
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].1.ip, ip);
        assert_eq!(current[0].1.level, 2);
        assert!(current[0].1.until.ends_with('Z'));
        assert!(
            bans.active(Instant::now() + Duration::from_secs(61))
                .is_empty()
        );
    }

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
        let first = Arc::new(RateLimiter::new(&settings, &[]).unwrap());
        let second = Arc::new(RateLimiter::new(&settings, &[]).unwrap());
        assert!(first.ready().await);
        assert!(second.ready().await);

        let ip = "2001:db8:1::".parse().unwrap();
        let mut requests = JoinSet::new();
        for replica in [first.as_ref(), second.as_ref()] {
            assert!(matches!(
                replica
                    .decide("site", ip, "/", &Method::GET, &HeaderMap::new())
                    .await,
                RateDecision::Allow
            ));
        }
        for index in 0..30 {
            let replica = if index % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            };
            requests.spawn(async move {
                match replica
                    .decide("site", ip, "/", &Method::GET, &HeaderMap::new())
                    .await
                {
                    RateDecision::Allow => true,
                    RateDecision::Limited(violation) => {
                        assert!(violation.retry_after > 0);
                        false
                    }
                    RateDecision::Unavailable => panic!("expected a Redis rate-limit decision"),
                }
            });
        }
        let mut allowed = 2;
        while let Some(result) = requests.join_next().await {
            if result.unwrap() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 8);
        assert!(matches!(
            second
                .decide("another-site", ip, "/", &Method::GET, &HeaderMap::new())
                .await,
            RateDecision::Allow
        ));
    }
}
