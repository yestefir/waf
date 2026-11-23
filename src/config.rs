use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de};
use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sites: Vec<Site>,
    pub rules_dir: Option<PathBuf>,
    #[serde(default)]
    pub ip_filter: IpFilter,
    #[serde(default, deserialize_with = "deserialize_networks")]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub rate_limit: RateLimit,
    #[serde(default)]
    pub timeouts: Timeouts,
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
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub max_upload_bytes: Option<u64>,
    pub max_body_bytes: Option<u64>,
    pub max_action_bytes: Option<u64>,
    pub max_chunk_bytes: Option<u64>,
    pub chunk_paths: Option<Vec<String>>,
    pub max_concurrent_requests: Option<usize>,
    #[serde(default)]
    pub challenge: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_header_bytes: usize,
    pub max_url_length: usize,
    pub max_body_bytes: u64,
    pub max_action_bytes: u64,
    pub max_upload_bytes: u64,
    pub max_chunk_bytes: u64,
    pub chunk_paths: Vec<String>,
    pub max_concurrent_requests: usize,
    pub request_inspection_bytes: usize,
    pub response_inspection_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_url_length: 16 * 1024,
            max_body_bytes: 1024 * 1024,
            max_action_bytes: 1024 * 1024,
            max_upload_bytes: 512 * 1024 * 1024,
            max_chunk_bytes: 64 * 1024 * 1024,
            chunk_paths: vec!["upload/chunk".into(), "chunked/chunk".into()],
            max_concurrent_requests: 1024,
            request_inspection_bytes: 1024 * 1024,
            response_inspection_bytes: 512 * 1024,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    pub enabled: bool,
    pub requests_per_second: f64,
    pub burst: u32,
    pub ban_seconds: u64,
    pub redis: Option<RedisRateLimit>,
}
impl Default for RateLimit {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 100.0,
            burst: 300,
            ban_seconds: 5,
            redis: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisRateLimit {
    url: String,
    pub namespace: String,
    #[serde(default = "default_redis_timeout")]
    pub timeout_ms: u64,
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
    #[serde(alias = "read_header_seconds")]
    pub request_body_seconds: u64,
    pub idle_seconds: u64,
    pub upstream_seconds: u64,
    pub shutdown_seconds: u64,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            request_body_seconds: 10,
            idle_seconds: 120,
            upstream_seconds: 30,
            shutdown_seconds: 30,
        }
    }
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
    fn validate(&mut self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if self.sites.is_empty() {
            return Err("configuration must define at least one site".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut listens = std::collections::HashMap::<SocketAddr, Vec<&str>>::new();
        for site in &mut self.sites {
            if site.name.trim().is_empty() || !names.insert(site.name.to_lowercase()) {
                return Err(format!("site name is empty or duplicated: {}", site.name).into());
            }
            let listen: SocketAddr = site
                .listen
                .parse()
                .map_err(|e| format!("site {} listen address: {e}", site.name))?;
            let upstream = url::Url::parse(&site.upstream)?;
            if !matches!(upstream.scheme(), "http" | "https")
                || upstream.host_str().is_none()
                || upstream.query().is_some()
                || upstream.fragment().is_some()
                || !upstream.username().is_empty()
                || upstream.password().is_some()
            {
                return Err(format!("site {} upstream must be an http(s) URL", site.name).into());
            }
            site.listen = listen.to_string();
            site.upstream = upstream.as_str().trim_end_matches('/').to_owned();
            if site.challenge {
                return Err(format!("site {}: challenge is unavailable", site.name).into());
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
            let hosts = listens.entry(listen).or_default();
            if site.hosts.is_empty() {
                hosts.push("");
            } else {
                for host in &site.hosts {
                    if host.is_empty()
                        || !host
                            .parse::<http::uri::Authority>()
                            .is_ok_and(|authority| authority.host() == host)
                    {
                        return Err(format!("site {}: invalid host {host:?}", site.name).into());
                    }
                    hosts.push(host);
                }
            }
        }
        for (listen, hosts) in listens {
            let mut seen = std::collections::HashSet::new();
            for host in hosts {
                if !seen.insert(host) {
                    return Err(format!("duplicate host {host} on listener {listen}").into());
                }
            }
        }
        if self.limits.max_url_length == 0
            || self.limits.max_header_bytes == 0
            || self.limits.max_body_bytes == 0
            || self.limits.max_action_bytes == 0
            || self.limits.max_concurrent_requests == 0
            || self.limits.max_concurrent_requests > tokio::sync::Semaphore::MAX_PERMITS
        {
            return Err("invalid URL/header/body/concurrency limits".into());
        }
        if self.rate_limit.enabled
            && (!self.rate_limit.requests_per_second.is_finite()
                || self.rate_limit.requests_per_second <= 0.0
                || self.rate_limit.burst == 0
                || std::time::Instant::now()
                    .checked_add(std::time::Duration::from_secs(self.rate_limit.ban_seconds))
                    .is_none())
        {
            return Err("invalid rate-limit settings".into());
        }
        if let Some(redis) = &self.rate_limit.redis {
            redis.client()?;
            if redis.namespace.is_empty()
                || redis.namespace.len() > 64
                || !redis
                    .namespace
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(
                    "rate_limit.redis.namespace must be 1–64 ASCII letters, digits, '-' or '_'"
                        .into(),
                );
            }
            if !(1..=5_000).contains(&redis.timeout_ms) {
                return Err("rate_limit.redis.timeout_ms must be between 1 and 5000".into());
            }
            // Leave room for the Redis epoch timestamp in Lua's exact integer range.
            const MAX_TTL_MS: f64 = (1_u64 << 52) as f64;
            let refill_ms =
                (f64::from(self.rate_limit.burst) / self.rate_limit.requests_per_second * 1000.0)
                    .ceil();
            if !self.rate_limit.enabled
                || refill_ms > MAX_TTL_MS
                || self.rate_limit.ban_seconds as f64 * 1000.0 > MAX_TTL_MS
            {
                return Err("Redis requires an enabled rate limiter with representable refill and ban durations".into());
            }
        }
        if let Some(dir) = &mut self.rules_dir {
            if dir.as_os_str().is_empty() {
                return Err("rules_dir must not be empty".into());
            }
            *dir = path.parent().unwrap_or_else(|| Path::new(".")).join(&dir);
        }
        Ok(())
    }
}
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn deserialize_networks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| {
            let network = value
                .trim()
                .parse::<IpNet>()
                .or_else(|_| value.trim().parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| de::Error::custom(format!("invalid IP address or CIDR {value:?}")))?;
            if let IpNet::V6(v6) = network
                && v6.prefix_len() >= 96
                && let Some(ip) = v6.addr().to_ipv4_mapped()
            {
                return ipnet::Ipv4Net::new(ip, v6.prefix_len() - 96)
                    .map(IpNet::V4)
                    .map_err(de::Error::custom);
            }
            Ok(network)
        })
        .collect()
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
