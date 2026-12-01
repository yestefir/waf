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
    #[serde(default)]
    pub data_api: DataApi,
    #[serde(default)]
    pub metrics_listen: Option<String>,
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

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub enabled: bool,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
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

#[derive(Clone, Debug, Deserialize)]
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
    #[serde(default = "default_allowed_methods")]
    pub allowed_methods: Vec<String>,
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

fn default_allowed_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_rule_reload_interval() -> u64 {
    30
}

#[derive(Clone, Debug, Deserialize)]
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

pub(crate) fn valid_migration_table(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && matches!(bytes[0], b'a'..=b'z' | b'_')
        && bytes[1..]
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

impl Config {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let selected = PathBuf::from(path);
        let raw = fs::read_to_string(&selected)?;
        let expanded = expand_env(&raw)?;
        let mut cfg: Self = serde_yaml::from_str(&expanded)?;
        cfg.validate(&selected)?;
        Ok(cfg)
    }
    pub(crate) fn validate(&mut self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(address) = &self.metrics_listen {
            validate_metrics_listen(address)?;
        }
        self.trusted_domains.append(&mut self.paths.trusted_domains);
        self.postgres.url = self.postgres.url.trim().to_owned();
        self.identity_callback = crate::admin::callback_options(self)?;
        if self.reputation.enabled
            && (self.postgres.url.is_empty()
                || !(1..=8760).contains(&self.reputation.window_hours)
                || self.reputation.threshold < 1
                || !(0..=8760).contains(&self.reputation.ban_hours)
                || !(1..=86400).contains(&self.reputation.scan_interval_seconds)
                || !(1..=86400).contains(&self.reputation.refresh_interval_seconds))
        {
            return Err("invalid reputation policy or missing postgres.url".into());
        }
        if self.postgres.retention_days <= 0 {
            self.postgres.retention_days = 90;
        }
        if self.postgres.purge_interval_minutes <= 0 {
            self.postgres.purge_interval_minutes = 60;
        }
        if !valid_migration_table(&self.postgres.migrations_table) {
            return Err(format!(
                "config: database.migrations_table {:?} is not a valid lowercase identifier",
                self.postgres.migrations_table
            )
            .into());
        }
        if self.sites.is_empty() {
            return Err("configuration must define at least one site".into());
        }
        if proxy_networks_cover_family(
            self.trusted_proxies
                .iter()
                .chain(self.cloudflare_proxies.iter()),
        ) {
            return Err("trusted proxy ranges must not cover all IPv4 or IPv6 addresses".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut listens = std::collections::HashMap::<String, Vec<&str>>::new();
        for site in &mut self.sites {
            if site.name.is_empty() || !names.insert(site.name.clone()) || site.listen.is_empty() {
                return Err("unique site names and listen addresses required".into());
            }
            let mut allowed_methods = std::collections::HashSet::new();
            for method in &site.allowed_methods {
                if http::Method::from_bytes(method.as_bytes()).is_err()
                    || matches!(method.as_str(), "CONNECT" | "TRACE" | "TRACK")
                    || !allowed_methods.insert(method)
                {
                    return Err(format!(
                        "site {}: invalid, reserved or duplicate allowed method {method:?}",
                        site.name
                    )
                    .into());
                }
            }
            let listen_address = if site.listen.starts_with(':') {
                format!("0.0.0.0{}", site.listen)
            } else {
                site.listen.clone()
            };
            let listen = listen_address
                .parse::<http::uri::Authority>()
                .map_err(|error| format!("site {} listen address: {error}", site.name))?;
            if listen.host().is_empty() || listen.port_u16().is_none() {
                return Err(format!("site {}: invalid listen address", site.name).into());
            }
            site.upstream = normalize_upstream(&site.upstream)
                .map_err(|err| format!("site {} upstream: {err}", site.name))?;
            if let Some(upstream) = &mut site.ws_upstream {
                *upstream = normalize_upstream(upstream)
                    .map_err(|err| format!("site {} ws_upstream: {err}", site.name))?;
                if site.ws_routes.is_empty() {
                    site.ws_routes.push(WsRoute {
                        path: "/socket.io".into(),
                        strip_prefix: String::new(),
                    });
                }
                for route in &mut site.ws_routes {
                    if !route.path.starts_with('/')
                        || route.path.contains(['?', '#', '\\'])
                        || route.path.chars().any(char::is_control)
                        || !route.strip_prefix.is_empty() && !route.strip_prefix.starts_with('/')
                    {
                        return Err(format!(
                            "site {}: invalid WebSocket route {:?}",
                            site.name, route.path
                        )
                        .into());
                    }
                    route.path = route.path.trim_end_matches('/').to_owned();
                }
            } else if !site.ws_routes.is_empty() {
                return Err(format!("site {}: ws_routes requires ws_upstream", site.name).into());
            }
            if site.challenge && !self.challenge.enabled() {
                return Err(
                    format!("site {}: challenge requires challenge.enabled", site.name).into(),
                );
            }
            if site.max_body_bytes == Some(0)
                || site.max_action_bytes == Some(0)
                || site.max_concurrent_requests == Some(0)
                || site
                    .max_concurrent_requests
                    .is_some_and(|limit| limit > tokio::sync::Semaphore::MAX_PERMITS)
            {
                return Err(format!(
                    "site {}: body/action/concurrency limits must be positive",
                    site.name
                )
                .into());
            }
            for host in &mut site.hosts {
                *host = normalize_host(host);
            }
            let mut image_hosts = std::collections::HashSet::new();
            for host in &mut site.nextjs_image_hosts {
                let parsed = url::Host::parse(host.trim()).map_err(|_| {
                    format!(
                        "site {}: invalid nextjs_image_hosts entry {host:?}",
                        site.name
                    )
                })?;
                *host = match parsed {
                    url::Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
                    url::Host::Ipv4(address) => address.to_string(),
                    url::Host::Ipv6(address) => address.to_string(),
                };
                if host.is_empty() || !image_hosts.insert(host.clone()) {
                    return Err(format!(
                        "site {}: duplicate or empty nextjs_image_hosts entry {host:?}",
                        site.name
                    )
                    .into());
                }
            }
            let hosts = listens.entry(site.listen.clone()).or_default();
            if site.hosts.is_empty() {
                hosts.push("");
            } else {
                for host in &site.hosts {
                    if host.is_empty() {
                        return Err(format!("duplicate or empty host {host:?}").into());
                    }
                    hosts.push(host);
                }
            }
        }
        if let Some(site) = self
            .maintenance
            .site_names()
            .find(|site| !names.contains(*site))
        {
            return Err(format!("maintenance.sites: unknown site {site:?}").into());
        }
        for hosts in listens.values() {
            let mut seen = std::collections::HashSet::new();
            for host in hosts {
                if !seen.insert(host) {
                    return Err(format!("duplicate or empty host {host:?}").into());
                }
            }
        }
        if let Some(admin) = self.data_api.address()? {
            if !admin.ip().is_loopback() && !self.tls.enabled {
                return Err("data_api.listen requires TLS when bound outside loopback".into());
            }
            if admin.port() != 0
                && self.sites.iter().any(|site| {
                    let Some((host, port)) = site.listen.rsplit_once(':') else {
                        return false;
                    };
                    port.parse::<u16>().is_ok_and(|port| {
                        admin.port() == port
                            && site.listen.parse::<SocketAddr>().map_or(true, |listen| {
                                admin.ip() == listen.ip()
                                    || admin.ip().is_unspecified()
                                    || listen.ip().is_unspecified()
                                    || host.eq_ignore_ascii_case("localhost")
                            })
                    })
                })
            {
                return Err("data_api.listen overlaps a proxy listener".into());
            }
        }
        if self.limits.chunk_paths.is_empty() {
            self.limits.chunk_paths = vec!["upload/chunk".into(), "chunked/chunk".into()];
        }
        if self.limits.max_connections == 0
            || self.limits.max_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.limits.max_url_length == 0
            || self.limits.max_header_bytes == 0
            || self.limits.max_body_bytes == 0
            || self.limits.max_action_bytes == 0
            || self.limits.max_concurrent_requests == 0
            || self.limits.max_concurrent_requests > tokio::sync::Semaphore::MAX_PERMITS
            || self.limits.max_request_spool_bytes == 0
            || self.limits.max_inspection_memory_bytes < crate::inspection_memory::UNIT_BYTES
            || self
                .limits
                .max_inspection_memory_bytes
                .div_ceil(crate::inspection_memory::UNIT_BYTES)
                > tokio::sync::Semaphore::MAX_PERMITS as usize
        {
            return Err(
                "invalid connection/URL/header/body/concurrency/inspection-memory limits".into(),
            );
        }
        if self.upstream_pool.max_in_flight_per_origin > tokio::sync::Semaphore::MAX_PERMITS
            || self.upstream_pool.dial_timeout_seconds == 0
        {
            return Err("invalid upstream pool limits".into());
        }
        let now = tokio::time::Instant::now();
        let seconds = [
            self.timeouts.request_body_seconds,
            self.timeouts.read_header_seconds,
            self.timeouts.read_seconds.unwrap_or_default(),
            self.timeouts.write_seconds,
            self.timeouts.idle_seconds,
            self.timeouts.upstream_seconds,
            self.timeouts.upload_seconds,
            self.timeouts.shutdown_seconds,
            self.timeouts.tls_handshake_seconds,
            self.upstream_pool.dial_timeout_seconds,
            self.upstream_pool.idle_conn_seconds.unwrap_or_default(),
            self.upstream_pool
                .response_header_seconds
                .unwrap_or_default(),
        ];
        if seconds.into_iter().any(|seconds| {
            now.checked_add(std::time::Duration::from_secs(seconds))
                .is_none()
        }) {
            return Err("configured timeout is out of range".into());
        }
        let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
        self.maintenance.resolve(config_dir);
        self.challenge.resolve(config_dir);
        self.log.file = self
            .log
            .file
            .take()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| config_dir.join(path));
        for dir in self.rules_dir.iter_mut().chain(
            self.sites
                .iter_mut()
                .filter_map(|site| site.rules_overlay_dir.as_mut()),
        ) {
            if dir.as_os_str().is_empty() {
                return Err("rule directory must not be empty".into());
            }
            *dir = config_dir.join(&dir);
        }
        if now
            .checked_add(std::time::Duration::from_secs(
                self.rule_reload_interval_seconds,
            ))
            .is_none()
        {
            return Err("rule reload interval is out of range".into());
        }
        if self.tls.enabled {
            if self.tls.cert_file.as_os_str().is_empty()
                || self.tls.key_file.as_os_str().is_empty()
                || self.timeouts.tls_handshake_seconds == 0
            {
                return Err(
                    "TLS requires cert_file, key_file and a positive handshake timeout".into(),
                );
            }
            self.tls.cert_file = config_dir.join(&self.tls.cert_file);
            self.tls.key_file = config_dir.join(&self.tls.key_file);
        }
        Ok(())
    }
}

fn validate_metrics_listen(address: &str) -> Result<(), Box<dyn std::error::Error>> {
    let (host, port) = if let Some(value) = address.strip_prefix('[') {
        let (host, suffix) = value
            .split_once(']')
            .ok_or("metrics_listen: invalid address")?;
        let port = suffix
            .strip_prefix(':')
            .ok_or("metrics_listen: invalid address")?;
        (host, port)
    } else {
        let (host, port) = address
            .rsplit_once(':')
            .ok_or("metrics_listen: invalid address")?;
        if host.contains(':') {
            return Err("metrics_listen: IPv6 addresses must be bracketed".into());
        }
        (host, port)
    };
    port.parse::<u16>()
        .map_err(|_| "metrics_listen: invalid port")?;
    if host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    {
        Ok(())
    } else {
        Err("metrics_listen must be a loopback address".into())
    }
}

fn proxy_networks_cover_family<'a>(networks: impl Iterator<Item = &'a IpNet>) -> bool {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for network in networks {
        match network {
            IpNet::V4(network) => ipv4.push((
                u128::from(u32::from(network.network())),
                u128::from(u32::from(network.broadcast())),
            )),
            IpNet::V6(network) => ipv6.push((
                u128::from(network.network()),
                u128::from(network.broadcast()),
            )),
        }
    }
    covers_entire_range(&mut ipv4, u128::from(u32::MAX))
        || covers_entire_range(&mut ipv6, u128::MAX)
}

fn covers_entire_range(ranges: &mut [(u128, u128)], max: u128) -> bool {
    ranges.sort_unstable_by_key(|range| range.0);
    let mut next = 0;
    for (start, end) in ranges.iter().copied() {
        if start > next {
            return false;
        }
        if end >= max {
            return true;
        }
        next = next.max(end + 1);
    }
    false
}
pub fn normalize_host(host: &str) -> String {
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((host, suffix)) if suffix.is_empty() || suffix.starts_with(':') => host,
            _ => host,
        }
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map_or(host, |(host, _)| host)
    } else {
        host
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_upstream(value: &str) -> Result<String, &'static str> {
    let upstream = url::Url::parse(value).map_err(|_| "invalid upstream URL")?;
    if !matches!(upstream.scheme(), "http" | "https")
        || upstream.host_str().is_none()
        || upstream.query().is_some()
        || upstream.fragment().is_some()
        || !upstream.username().is_empty()
        || upstream.password().is_some()
    {
        return Err("expected an HTTP(S) upstream without credentials, query or fragment");
    }
    Ok(upstream.as_str().trim_end_matches('/').to_owned())
}
fn expand_env(raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        result.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let end = rest.find('}').ok_or("unterminated ${ENV} expression")?;
        let name = &rest[..end];
        let value = env::var(name)
            .map_err(|_| format!("required environment variable {name} is not set"))?;
        result.push_str(
            &value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r"),
        );
        rest = &rest[end + 1..];
    }
    result.push_str(rest);
    Ok(result)
}
