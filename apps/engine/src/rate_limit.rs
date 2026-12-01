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

mod local;
mod profile;
mod shared;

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

pub(crate) enum CrawlerKind {
    Preview,
    AiSearch,
}

pub(crate) struct CrawlerBudget {
    local: Limiter,
    shared: Option<waf::redis_state::Store>,
}

#[derive(Clone, Copy)]
struct Quota {
    rate: f64,
    burst: f64,
    ban: u64,
    max_ban: u64,
    window: u64,
}

struct Profile {
    name: String,
    path: Regex,
    methods: Vec<Method>,
    header: Option<HeaderName>,
    navigation: bool,
    quota: Quota,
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

#[cfg(test)]
mod tests;
