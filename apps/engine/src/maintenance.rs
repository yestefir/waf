use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::timeout_at,
};
use waf::{modruntime::parse_duration, module::CallContext};

use crate::{page_assets, path_policy::AllowedPaths};

mod redis_pool;
mod redis_url;
use redis_url::*;
mod gate;
mod setup;
mod switches;

const STATE_CACHE_TTL: Duration = Duration::from_secs(1);
const STATE_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_SITES: usize = 256;

mod auth;
mod page;
pub mod rpc;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    pages_dir: Option<PathBuf>,
    /// Per-host page directories found below the top-level `pages_dir`.
    #[serde(skip)]
    host_pages: BTreeMap<String, PathBuf>,
    turnstile_site_key: String,
    logout_path: String,
    redis_url: String,
    state_key: String,
    version_key: String,
    auth_url: Option<String>,
    auth_origin: Option<String>,
    proxy_token_header: String,
    access_cookie: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    sites: BTreeMap<String, SitePolicy>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SitePolicy {
    /// `false` keeps the site online even while every other site is in maintenance.
    enabled: Option<bool>,
    /// Page files that replace the default maintenance page for this site.
    pages_dir: Option<PathBuf>,
}

/// A file of the built-in maintenance page, as an editor's starting point.
pub fn builtin_file(name: &str) -> Option<&'static str> {
    page_assets::builtin_text(page::BUILTIN, name)
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            pages_dir: None,
            host_pages: BTreeMap::new(),
            turnstile_site_key: String::new(),
            logout_path: "/auth/logout".into(),
            redis_url: String::new(),
            state_key: "waf:maintenance:state".into(),
            version_key: "waf:maintenance:version".into(),
            auth_url: None,
            auth_origin: None,
            proxy_token_header: "X-WAF-Proxy-Token".into(),
            access_cookie: "access_token".into(),
            login_pages: AllowedPaths::patterns([r"^/auth/login$"]),
            auth_paths: AllowedPaths::patterns([
                r"^/auth/(?:login|refresh|logout)$",
                r"^/auth/two-factor/",
                r"^/auth/maintenance/(?:login|refresh)$",
                r"^/auth/maintenance/two-factor/",
            ]),
            static_paths: AllowedPaths::default(),
            sites: BTreeMap::new(),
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
    loaded_at: Option<Instant>,
    retry_at: Option<Instant>,
}

pub enum SetError {
    Stale,
    Unavailable,
    UnknownSite,
    ExcludedSite,
}

/// One switch: the global one, or the one of a single site.
struct Slot {
    state_key: String,
    version_key: String,
    cached: RwLock<Cached>,
}

impl Slot {
    fn new(state_key: String, version_key: String, shared: bool) -> Arc<Self> {
        Arc::new(Self {
            state_key,
            version_key,
            cached: RwLock::new(Cached {
                state: (!shared).then(State::default),
                stale: false,
                loaded_at: None,
                retry_at: None,
            }),
        })
    }
}

/// A site's switch and what it means for traffic.
#[derive(Serialize)]
pub struct SiteView {
    pub enabled: bool,
    pub version: u64,
    /// `false` when the configuration excludes the site from maintenance.
    pub managed: bool,
    /// Whether visitors of the site currently get the maintenance response.
    pub active: bool,
}

struct RedisState {
    connections: Arc<Vec<Arc<RedisPoolSlot>>>,
    permits: Arc<Semaphore>,
    dial_permits: Arc<Semaphore>,
    available: Arc<Notify>,
    pool_timeout: Duration,
    pool_fifo: bool,
    idle_timeout: Option<Duration>,
    max_idle_conns: Option<usize>,
    min_idle_conns: usize,
    warming: AtomicBool,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    dial_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    client: redis::Client,
}

struct RedisPoolSlot {
    connection: StdMutex<Option<redis::Connection>>,
    permit: Arc<Semaphore>,
    expires_at: StdMutex<Option<Instant>>,
    last_used: StdMutex<Instant>,
    connected: AtomicBool,
    max_lifetime: Option<Duration>,
    max_lifetime_jitter: Duration,
}

struct RedisPoolLease {
    slot: Arc<RedisPoolSlot>,
    slot_permit: Option<OwnedSemaphorePermit>,
    pool_permit: Option<OwnedSemaphorePermit>,
    dial_permit: Option<OwnedSemaphorePermit>,
    available: Arc<Notify>,
    connections: Arc<Vec<Arc<RedisPoolSlot>>>,
    client: redis::Client,
    dial_timeout: Option<Duration>,
    operation_deadline: Option<Instant>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    max_idle_conns: Option<usize>,
}

pub struct Maintenance {
    redis: Option<Arc<RedisState>>,
    global: Arc<Slot>,
    site_slots: StdMutex<BTreeMap<String, Arc<Slot>>>,
    /// Sites served by this process; empty in the module, which accepts any name.
    sites: Vec<String>,
    excluded: HashSet<String>,
    state_key: String,
    version_key: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    authorizer: Option<auth::Authorizer>,
    page: page::Page,
    site_pages: BTreeMap<String, page::Page>,
    /// Pages of one host name, or of a site without hosts (`@<site>`).
    host_pages: BTreeMap<String, page::Page>,
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_host_pages(&mut self, dirs: BTreeMap<String, PathBuf>) {
        self.host_pages = dirs;
    }

    pub fn resolve(&mut self, base: &Path) {
        self.pages_dir = page_assets::resolve_dir(self.pages_dir.take(), base, "pages");
        for site in self.sites.values_mut() {
            if let Some(dir) = &mut site.pages_dir {
                *dir = base.join(&*dir);
            }
        }
    }

    /// Site names that have settings of their own.
    pub fn site_names(&self) -> impl Iterator<Item = &str> {
        self.sites.keys().map(String::as_str)
    }

    /// Drops the settings of sites that no longer exist.
    pub fn retain_sites(&mut self, names: &std::collections::HashSet<&str>) {
        self.sites.retain(|name, _| names.contains(name.as_str()));
    }
}

impl Maintenance {}

#[cfg(test)]
mod tests;
