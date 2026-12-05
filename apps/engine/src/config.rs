use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::HashMap,
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use waf::client_ip::deserialize_networks;

use crate::{
    path_policy::{AllowedPaths, InspectionPaths},
    rules::Exclusion,
};

mod validate;
pub use validate::normalize_host;
pub(crate) use validate::valid_migration_table;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sites: Vec<Site>,
    pub rules_dir: Option<PathBuf>,
    #[serde(default)]
    pub allow_empty_rules: bool,
    #[serde(default = "default_rule_reload_interval")]
    pub rule_reload_interval_seconds: u64,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub postgres: Postgres,
    #[serde(default)]
    pub redis: RedisState,
    #[serde(default)]
    pub reputation: Reputation,
    #[serde(default)]
    pub crawler: crate::crawler::Config,
    #[serde(default)]
    pub geoip: waf::geoip::Config,
    #[serde(default)]
    pub identity: waf::identity::Config,
    #[serde(default)]
    pub maintenance: crate::maintenance::Config,
    #[serde(default)]
    pub challenge: crate::challenge::Config,
    #[serde(skip)]
    pub(crate) identity_callback: Option<crate::admin::IdentityCallback>,
    #[serde(default)]
    pub rules: HashMap<String, bool>,
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
    #[serde(default)]
    pub paths: InspectionPaths,
    #[serde(default)]
    pub trusted_domains: Vec<String>,
    #[serde(default = "default_skip_paths")]
    pub skip_paths: Vec<String>,
    #[serde(default)]
    pub ip_filter: IpFilter,
    #[serde(default, deserialize_with = "deserialize_networks")]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default, deserialize_with = "deserialize_networks")]
    pub cloudflare_proxies: Vec<IpNet>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub rate_limit: RateLimit,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub upstream_pool: UpstreamPool,
    #[serde(default)]
    pub tls: Tls,
    pub acme: Option<crate::acme::Settings>,
    #[serde(default)]
    pub data_api: DataApi,
    #[serde(default)]
    pub metrics_listen: Option<String>,
    /// Where drafts, published site settings and their history are kept.
    /// Defaults to `managed` beside the configuration file.
    #[serde(default)]
    pub managed_dir: Option<PathBuf>,
    /// Root of the per-host page directories: `<pages_dir>/<host>/challenge` and
    /// `<pages_dir>/<host>/maintenance`, `_default` for a site without hosts.
    /// Relative to the configuration file; unset turns the feature off.
    #[serde(default)]
    pub pages_dir: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub file: Option<PathBuf>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Reputation {
    pub enabled: bool,
    pub auto_ban: bool,
    pub window_hours: i32,
    pub threshold: i64,
    pub ban_hours: i32,
    pub scan_interval_seconds: u64,
    pub refresh_interval_seconds: u64,
}

impl Default for Reputation {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_ban: true,
            window_hours: 24,
            threshold: 20,
            ban_hours: 24,
            scan_interval_seconds: 30,
            refresh_interval_seconds: 15,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Postgres {
    pub url: String,
    pub retention_days: i64,
    pub purge_interval_minutes: i64,
    pub migrations_run: bool,
    pub migrations_allow_drift: bool,
    pub migrations_table: String,
    pub migrations_lock_timeout_seconds: i64,
    pub migrations_timeout_seconds: i64,
}

impl Default for Postgres {
    fn default() -> Self {
        Self {
            url: String::new(),
            retention_days: 90,
            purge_interval_minutes: 60,
            migrations_run: true,
            migrations_allow_drift: false,
            migrations_table: "waf_migrations".into(),
            migrations_lock_timeout_seconds: 60,
            migrations_timeout_seconds: 600,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedisState {
    url: String,
    namespace: String,
    timeout_ms: u64,
}

impl Default for RedisState {
    fn default() -> Self {
        Self {
            url: String::new(),
            namespace: "waf:module:".into(),
            timeout_ms: 2000,
        }
    }
}

impl RedisState {
    pub fn store(&self) -> Result<Option<waf::redis_state::Store>, waf::redis_state::Error> {
        let url = self.url.trim();
        if url.is_empty() {
            return Ok(None);
        }
        waf::redis_state::Store::new(
            url,
            &self.namespace,
            std::time::Duration::from_millis(self.timeout_ms),
        )
        .map(Some)
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataApi {
    pub enabled: bool,
    pub listen: String,
    pub access_key: String,
    pub secret_key: String,
}

impl Default for DataApi {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:9090".into(),
            access_key: String::new(),
            secret_key: String::new(),
        }
    }
}

impl DataApi {
    pub fn address(&self) -> Result<Option<SocketAddr>, Box<dyn std::error::Error>> {
        if !self.enabled {
            return Ok(None);
        }
        if !(16..=128).contains(&self.access_key.len())
            || !self
                .access_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err("data_api.enabled requires a 16..128 character access_key using letters, digits, _ or -".into());
        }
        if !(32..=256).contains(&self.secret_key.len())
            || self.secret_key.trim() != self.secret_key
            || self.secret_key.contains("${")
            || self
                .secret_key
                .bytes()
                .any(|byte| byte.is_ascii_whitespace())
        {
            return Err(
                "data_api.enabled requires a secret_key of at least 32 bytes without whitespace"
                    .into(),
            );
        }
        let listen = self.listen.trim();
        let addr = if listen.starts_with(':') {
            format!("0.0.0.0{listen}").parse::<SocketAddr>()
        } else {
            listen.parse::<SocketAddr>()
        };
        Ok(Some(addr.map_err(|err| {
            format!("invalid data_api.listen: {err}")
        })?))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, serde::Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Block,
    Monitor,
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub enabled: bool,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SiteTls {
    Http,
    Automatic,
    Manual {
        cert_file: Option<PathBuf>,
        key_file: Option<PathBuf>,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpFilter {
    #[serde(deserialize_with = "deserialize_networks")]
    pub allow: Vec<IpNet>,
    #[serde(deserialize_with = "deserialize_networks")]
    pub block: Vec<IpNet>,
    pub block_empty_user_agent: bool,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub name: String,
    pub listen: String,
    pub upstream: String,
    /// Overrides the global `mode` for this site.
    pub mode: Option<Mode>,
    pub rules_overlay_dir: Option<PathBuf>,
    pub ws_upstream: Option<String>,
    #[serde(default)]
    pub ws_routes: Vec<WsRoute>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub automatic_https: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<SiteTls>,
    #[serde(default = "default_allowed_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_packs: Option<Vec<waf::rule_packs::Pack>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nextjs: Option<waf::rule_packs::nextjs::Settings>,
    #[serde(default)]
    pub nextjs_image_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_paths: AllowedPaths,
    #[serde(default)]
    pub max_upload_bytes: Option<u64>,
    pub max_body_bytes: Option<u64>,
    pub max_action_bytes: Option<u64>,
    pub max_chunk_bytes: Option<u64>,
    #[serde(
        default,
        deserialize_with = "waf::module::deserialize_go_optional_string_vec"
    )]
    pub chunk_paths: Option<Vec<String>>,
    pub max_concurrent_requests: Option<usize>,
    #[serde(default)]
    pub challenge: bool,
    pub identity: Option<bool>,
}

impl Site {
    pub fn nextjs_image_hosts(&self) -> &[String] {
        self.nextjs
            .as_ref()
            .and_then(|settings| settings.image_hosts.as_deref())
            .unwrap_or(&self.nextjs_image_hosts)
    }

    pub fn nextjs_max_action_bytes(&self, limits: &Limits) -> u64 {
        self.nextjs
            .as_ref()
            .and_then(|settings| settings.max_action_bytes)
            .or(self.max_action_bytes)
            .unwrap_or(limits.max_action_bytes)
    }
}

fn default_allowed_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_rule_reload_interval() -> u64 {
    30
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct WsRoute {
    pub path: String,
    #[serde(default)]
    pub strip_prefix: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub max_url_length: usize,
    pub max_body_bytes: u64,
    pub max_action_bytes: u64,
    pub max_upload_bytes: u64,
    pub max_chunk_bytes: u64,
    #[serde(default, deserialize_with = "waf::module::deserialize_go_string_vec")]
    pub chunk_paths: Vec<String>,
    pub max_concurrent_requests: usize,
    pub request_inspection_bytes: usize,
    pub max_inspection_memory_bytes: usize,
    pub max_request_spool_bytes: u64,
    pub response_inspection_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 2048,
            max_header_bytes: 64 * 1024,
            max_url_length: 16 * 1024,
            max_body_bytes: 1024 * 1024,
            max_action_bytes: 1024 * 1024,
            max_upload_bytes: 512 * 1024 * 1024,
            max_chunk_bytes: 64 * 1024 * 1024,
            chunk_paths: vec!["upload/chunk".into(), "chunked/chunk".into()],
            max_concurrent_requests: 1024,
            request_inspection_bytes: 1024 * 1024,
            max_inspection_memory_bytes: 64 * 1024 * 1024,
            max_request_spool_bytes: 2 * 1024 * 1024 * 1024,
            response_inspection_bytes: 512 * 1024,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    pub enabled: bool,
    pub requests_per_second: f64,
    pub burst: f64,
    pub ban_seconds: u64,
    pub max_ban_seconds: Option<u64>,
    pub escalation_window_seconds: u64,
    pub profiles: Vec<RateProfile>,
    pub redis: Option<RedisRateLimit>,
}
impl Default for RateLimit {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 100.0,
            burst: 300.0,
            ban_seconds: 5,
            max_ban_seconds: None,
            escalation_window_seconds: 3600,
            profiles: Vec::new(),
            redis: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateProfile {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub navigation_only: bool,
    pub requests_per_second: f64,
    pub burst: f64,
    pub ban_seconds: u64,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisRateLimit {
    url: String,
    pub namespace: String,
    #[serde(default = "default_redis_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub on_failure: RedisFailure,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RedisFailure {
    #[default]
    Unavailable,
    Local,
}

impl RedisRateLimit {
    pub fn client(&self) -> Result<redis::Client, &'static str> {
        let url = url::Url::parse(&self.url).map_err(|_| "invalid rate_limit.redis.url")?;
        if !matches!(url.scheme(), "redis" | "rediss")
            || url.host().is_none()
            || url.fragment().is_some()
            || url.query().is_some()
        {
            return Err("rate_limit.redis.url must be a redis:// or rediss:// TCP endpoint");
        }
        redis::Client::open(url).map_err(|_| "invalid rate_limit.redis.url")
    }
}

fn default_redis_timeout() -> u64 {
    200
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    pub request_body_seconds: u64,
    pub read_header_seconds: u64,
    pub read_seconds: Option<u64>,
    pub write_seconds: u64,
    pub idle_seconds: u64,
    pub upstream_seconds: u64,
    pub upload_seconds: u64,
    pub shutdown_seconds: u64,
    pub tls_handshake_seconds: u64,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            request_body_seconds: 10,
            read_header_seconds: 10,
            read_seconds: None,
            write_seconds: 60,
            idle_seconds: 120,
            upstream_seconds: 30,
            upload_seconds: 900,
            shutdown_seconds: 30,
            tls_handshake_seconds: 10,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamPool {
    pub max_idle_conns: usize,
    pub max_idle_conns_per_host: usize,
    pub max_in_flight_per_origin: usize,
    pub idle_conn_seconds: Option<u64>,
    pub dial_timeout_seconds: u64,
    pub response_header_seconds: Option<u64>,
}

impl Default for UpstreamPool {
    fn default() -> Self {
        Self {
            max_idle_conns: 1024,
            max_idle_conns_per_host: 256,
            max_in_flight_per_origin: 0,
            idle_conn_seconds: None,
            dial_timeout_seconds: 5,
            response_header_seconds: None,
        }
    }
}
