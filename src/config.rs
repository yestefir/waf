use ipnet::IpNet;
use serde::Deserialize;
use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sites: Vec<Site>,
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub rate_limit: RateLimit,
    #[serde(default)]
    pub timeouts: Timeouts,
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
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_header_bytes: usize,
    pub max_url_length: usize,
    pub max_body_bytes: u64,
    pub max_concurrent_requests: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_url_length: 16 * 1024,
            max_body_bytes: 1024 * 1024,
            max_concurrent_requests: 1024,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    pub enabled: bool,
    pub requests_per_second: f64,
    pub burst: u32,
    pub ban_seconds: u64,
}
impl Default for RateLimit {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 100.0,
            burst: 300,
            ban_seconds: 5,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    pub read_header_seconds: u64,
    pub idle_seconds: u64,
    pub upstream_seconds: u64,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            read_header_seconds: 10,
            idle_seconds: 120,
            upstream_seconds: 30,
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
        let mut listens = std::collections::HashMap::<&str, Vec<&str>>::new();
        for site in &mut self.sites {
            if site.name.trim().is_empty() || !names.insert(site.name.to_lowercase()) {
                return Err(format!("site name is empty or duplicated: {}", site.name).into());
            }
            let _: SocketAddr = site
                .listen
                .parse()
                .map_err(|e| format!("site {} listen address: {e}", site.name))?;
            let upstream = url::Url::parse(&site.upstream)?;
            if !matches!(upstream.scheme(), "http" | "https") || upstream.host_str().is_none() {
                return Err(format!("site {} upstream must be an http(s) URL", site.name).into());
            }
            if site.upstream.ends_with('/') {
                site.upstream.pop();
            }
            for host in &mut site.hosts {
                *host = normalize_host(host);
            }
            for host in &site.hosts {
                listens.entry(&site.listen).or_default().push(host);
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
            || self.limits.max_body_bytes == 0
            || self.limits.max_concurrent_requests == 0
        {
            return Err("URL/body/concurrency limits must be positive".into());
        }
        let _ = path;
        Ok(())
    }
}
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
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
