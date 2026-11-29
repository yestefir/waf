use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Semaphore, watch},
    time::timeout,
};
use waf::modruntime::parse_duration;

use crate::path_policy::AllowedPaths;

mod auth;
mod page;
pub mod rpc;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    pages_dir: Option<PathBuf>,
    turnstile_site_key: String,
    logout_path: String,
    redis_url: String,
    state_key: String,
    version_key: String,
    auth_url: Option<String>,
    auth_origin: Option<String>,
    access_cookie: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            pages_dir: Some(PathBuf::from("pages")),
            turnstile_site_key: String::new(),
            logout_path: "/auth/logout".into(),
            redis_url: String::new(),
            state_key: "waf:maintenance:state".into(),
            version_key: "waf:maintenance:version".into(),
            auth_url: None,
            auth_origin: None,
            access_cookie: "access_token".into(),
            login_pages: AllowedPaths::patterns([r"^/auth/login$"]),
            auth_paths: AllowedPaths::patterns([
                r"^/auth/(?:login|refresh|logout)$",
                r"^/auth/two-factor/",
                r"^/auth/maintenance/(?:login|refresh)$",
                r"^/auth/maintenance/two-factor/",
            ]),
            static_paths: AllowedPaths::default(),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub enabled: bool,
    pub version: u64,
}

struct Cached {
    state: Option<State>,
    stale: bool,
}

pub enum SetError {
    Stale,
    Unavailable,
}

struct RedisState {
    connections: Vec<ConnectionManager>,
    next_connection: AtomicUsize,
    permits: Arc<Semaphore>,
    pool_timeout: Duration,
    script: redis::Script,
    state_key: String,
    version_key: String,
}

impl RedisState {
    async fn acquire(&self) -> Option<(ConnectionManager, tokio::sync::OwnedSemaphorePermit)> {
        let permits = self.permits.clone();
        let permit = if let Ok(permit) = permits.clone().try_acquire_owned() {
            permit
        } else {
            timeout(self.pool_timeout, permits.acquire_owned())
                .await
                .ok()?
                .ok()?
        };
        let index = self.next_connection.fetch_add(1, Ordering::Relaxed) % self.connections.len();
        Some((self.connections[index].clone(), permit))
    }
}

pub struct Maintenance {
    redis: Option<RedisState>,
    cached: RwLock<Cached>,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    authorizer: Option<auth::Authorizer>,
    page: Option<page::Page>,
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn resolve(&mut self, base: &Path) {
        if self.pages_dir.is_none() {
            self.pages_dir = Some(PathBuf::from("pages"));
        }
        if let Some(dir) = self.pages_dir.as_mut()
            && dir.is_relative()
        {
            *dir = base.join(&*dir);
        }
    }
}

impl Maintenance {
    pub fn open(config: &Config) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let site_key = std::env::var("WAF_TURNSTILE_SITE_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.turnstile_site_key.clone());
        let auth_token = std::env::var("WAF_MAINTENANCE_AUTH_TOKEN").unwrap_or_default();
        let proxy_token = std::env::var("WAF_MAINTENANCE_PROXY_TOKEN").unwrap_or_default();
        let authorizer = auth::Authorizer::open(config, &auth_token, &proxy_token)?;
        Self::build(config, &site_key, authorizer).map(Some)
    }

    fn build(
        config: &Config,
        site_key: &str,
        authorizer: Option<auth::Authorizer>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let redis = if config.redis_url.is_empty() {
            None
        } else {
            let mut url = parse_redis_url(&config.redis_url)?;
            let tcp = matches!(url.scheme(), "redis" | "rediss");
            let unix = url.scheme() == "unix";
            if !(tcp || unix)
                || unix && url.path().is_empty()
                || config.state_key.is_empty()
                || config.version_key.is_empty()
                || config.state_key == config.version_key
            {
                return Err("invalid maintenance Redis endpoint or keys".into());
            }
            let mut query: Vec<_> = url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            let mut seen = HashSet::new();
            query.reverse();
            query.retain(|(key, _)| seen.insert(key.clone()));
            query.reverse();
            let supported = [
                "db",
                "protocol",
                "client_name",
                "max_retries",
                "min_retry_backoff",
                "max_retry_backoff",
                "dial_timeout",
                "read_timeout",
                "write_timeout",
                "pool_fifo",
                "pool_size",
                "pool_timeout",
                "min_idle_conns",
                "max_idle_conns",
                "max_active_conns",
                "max_concurrent_dials",
                "conn_max_idle_time",
                "idle_timeout",
                "conn_max_lifetime",
                "max_conn_age",
                "conn_max_lifetime_jitter",
                "skip_verify",
            ];
            if query
                .iter()
                .any(|(key, _)| !supported.contains(&key.as_str()))
            {
                return Err("invalid maintenance Redis URL option".into());
            }
            validate_redis_query(&query)?;
            let option = |name: &str| {
                query
                    .iter()
                    .rev()
                    .find_map(|(key, value)| (key == name).then_some(value.as_str()))
            };
            let db = option("db")
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            if tcp {
                let path = percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy();
                let path_parts = path
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>();
                if path_parts.len() > 1
                    || path_parts
                        .first()
                        .is_some_and(|value| value.parse::<i64>().is_err())
                {
                    return Err("invalid maintenance Redis database path".into());
                }
            }
            let protocol = option("protocol")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|protocol| *protocol >= 2)
                .unwrap_or(3)
                .to_string();
            if option("skip_verify").is_some() && url.scheme() != "rediss" {
                return Err("skip_verify requires a rediss URL".into());
            }
            let skip_verify =
                option("skip_verify").is_some_and(|value| matches!(value, "true" | "1"));
            let connection_timeout =
                redis_timeout_option(option("dial_timeout"), Duration::from_secs(5))?;
            let response_timeout =
                redis_timeout_option(option("read_timeout"), Duration::from_secs(3))?;
            let min_retry_delay =
                redis_backoff_option(option("min_retry_backoff"), Duration::from_millis(8))?;
            let max_retry_delay =
                redis_backoff_option(option("max_retry_backoff"), Duration::from_millis(512))?;
            let pool_size = redis_pool_size(option("pool_size"))?;
            let max_active = option("max_active_conns")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .map(|value| value as usize);
            let connection_count = max_active.map_or(pool_size, |limit| limit.min(pool_size));
            let pool_timeout = redis_pool_timeout(
                option("pool_timeout"),
                response_timeout
                    .map(|timeout| timeout + Duration::from_secs(1))
                    .unwrap_or(Duration::from_secs(30)),
            )?;
            let retries = match option("max_retries") {
                None | Some("") | Some("0") => 3,
                Some("-1") => 0,
                Some(value) if value.starts_with('-') => 0,
                Some(value) => value
                    .parse::<usize>()
                    .map_err(|_| "invalid maintenance Redis retry count")?,
            };
            if let Some(db) = db.filter(|_| tcp) {
                db.parse::<i64>()
                    .map_err(|_| "invalid maintenance Redis database")?;
                url.set_path(&format!("/{db}"));
            }
            query.retain(|(key, _)| {
                !(tcp && key == "db") && key != "skip_verify" && key != "protocol"
            });
            query.push(("protocol".into(), protocol));
            url.set_query(None);
            if !query.is_empty() {
                url.query_pairs_mut().extend_pairs(query.iter());
            }
            url.set_fragment((url.scheme() == "rediss" && skip_verify).then_some("insecure"));
            let options = ConnectionManagerConfig::new()
                .set_min_delay(min_retry_delay)
                .set_max_delay(max_retry_delay)
                .set_exponent_base(2.0)
                .set_response_timeout(response_timeout)
                .set_connection_timeout(connection_timeout)
                .set_number_of_retries(retries);
            let client = redis::Client::open(url).map_err(|_| "invalid maintenance.redis_url")?;
            let connections = (0..connection_count)
                .map(|_| ConnectionManager::new_lazy_with_config(client.clone(), options.clone()))
                .collect::<Result<Vec<_>, _>>()?;
            Some(RedisState {
                connections,
                next_connection: AtomicUsize::new(0),
                permits: Arc::new(Semaphore::new(connection_count)),
                pool_timeout,
                script: redis::Script::new(SET_STATE),
                state_key: config.state_key.clone(),
                version_key: config.version_key.clone(),
            })
        };
        let state = redis.is_none().then(State::default);
        let page = config
            .pages_dir
            .as_ref()
            .map(|dir| page::Page::load(dir, &config.logout_path, site_key))
            .transpose()?;
        Ok(Arc::new(Self {
            redis,
            cached: RwLock::new(Cached {
                state,
                stale: false,
            }),
            login_pages: config.login_pages.clone(),
            auth_paths: config.auth_paths.clone(),
            static_paths: config.static_paths.clone(),
            authorizer,
            page,
        }))
    }

    pub fn state(&self) -> Option<State> {
        self.cached.read().expect("maintenance state").state
    }

    pub async fn current_state(&self) -> Option<State> {
        if self.state().is_none() {
            self.refresh().await;
        }
        self.state()
    }

    pub fn status(&self) -> &'static str {
        let current = self.cached.read().expect("maintenance state");
        if current.state.is_none() {
            "unavailable"
        } else if current.stale {
            "degraded"
        } else {
            "ok"
        }
    }

    pub async fn refresh(&self) {
        let Some(redis) = &self.redis else {
            return;
        };
        let read = async {
            let (mut connection, _permit) = redis.acquire().await?;
            let (enabled, version): (Option<String>, Option<String>) = redis::cmd("MGET")
                .arg(&redis.state_key)
                .arg(&redis.version_key)
                .query_async(&mut connection)
                .await
                .ok()?;
            let enabled = match enabled.as_deref() {
                None | Some("false" | "False" | "FALSE" | "0" | "f" | "F") => false,
                Some("true" | "True" | "TRUE" | "1" | "t" | "T") => true,
                _ => return None,
            };
            let version = version.map_or(Some(0), |version| version.parse::<u64>().ok())?;
            Some(State { enabled, version })
        };
        let next = timeout(Duration::from_millis(300), read)
            .await
            .ok()
            .flatten();
        let mut cached = self.cached.write().expect("maintenance state");
        if let Some(state) = next {
            cached.state = Some(state);
            cached.stale = false;
        } else {
            cached.stale = true;
        }
    }

    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        if self.redis.is_none() {
            return;
        }
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
            }
            self.refresh().await;
        }
    }

    pub async fn set(&self, next: State) -> Result<(), SetError> {
        if let Some(redis) = &self.redis {
            let (mut connection, _permit) = redis.acquire().await.ok_or(SetError::Unavailable)?;
            let mut command = redis.script.prepare_invoke();
            command
                .key(&redis.state_key)
                .key(&redis.version_key)
                .arg(next.enabled.to_string())
                .arg(next.version.to_string());
            let answer: bool = command
                .invoke_async(&mut connection)
                .await
                .map_err(|_| SetError::Unavailable)?;
            if !answer {
                return Err(SetError::Stale);
            }
        } else {
            let mut cached = self.cached.write().expect("maintenance state");
            if cached
                .state
                .is_some_and(|current| current.version > next.version)
            {
                return Err(SetError::Stale);
            }
            *cached = Cached {
                state: Some(next),
                stale: false,
            };
            return Ok(());
        }
        *self.cached.write().expect("maintenance state") = Cached {
            state: Some(next),
            stale: false,
        };
        Ok(())
    }

    pub fn exempt(&self, method: &str, path: &str) -> bool {
        (method == "GET"
            && self
                .login_pages
                .matches_decoded(path.strip_suffix('/').unwrap_or(path)))
            || (matches!(method, "GET" | "HEAD") && self.static_paths.matches_decoded(path))
            || (matches!(method, "POST" | "PUT") && self.auth_paths.matches_decoded(path))
    }

    pub async fn gate(
        &self,
        method: &Method,
        headers: &HeaderMap,
        version: u64,
    ) -> Option<Response<Body>> {
        let access = self.authorize(headers).await;
        if access.allowed {
            return None;
        }
        if *method == Method::GET
            && headers.get_all(header::ACCEPT).iter().any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
            })
        {
            return Some(self.render(access.user.as_ref()));
        }
        Some((StatusCode::SERVICE_UNAVAILABLE, [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error": "maintenance mode", "reason": "maintenance", "version": version}))).into_response())
    }

    async fn authorize(&self, headers: &HeaderMap) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize(headers).await,
            None => Arc::default(),
        }
    }

    fn render(&self, user: Option<&auth::User>) -> Response<Body> {
        self.page
            .as_ref()
            .and_then(|page| page.render(user))
            .unwrap_or_else(|| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CACHE_CONTROL, "no-store")],
                    "maintenance page is not configured\n",
                )
                    .into_response()
            })
    }
}

const SET_STATE: &str = "
local current = redis.call('GET', KEYS[2])
if current ~= false and tonumber(current) > tonumber(ARGV[2]) then
  return 0
end
redis.call('MSET', KEYS[1], ARGV[1], KEYS[2], ARGV[2])
return 1
";

fn parse_redis_url(value: &str) -> Result<url::Url, Box<dyn std::error::Error>> {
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

fn validate_redis_query(query: &[(String, String)]) -> Result<(), Box<dyn std::error::Error>> {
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

fn valid_redis_duration(value: &str) -> bool {
    value.is_empty()
        || value.parse::<i64>().is_ok()
        || parse_duration(value).is_some()
        || value.strip_prefix('-').is_some_and(|positive| {
            is_zero_go_duration(positive) || parse_duration(positive).is_some()
        })
        || is_zero_go_duration(value)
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

fn redis_timeout_option(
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

fn redis_backoff_option(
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

fn redis_pool_size(value: Option<&str>) -> Result<usize, Box<dyn std::error::Error>> {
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

fn redis_pool_timeout(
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
