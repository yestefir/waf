use std::{net::IpAddr, time::Duration};

use axum::http::HeaderValue;
use futures_util::StreamExt;
use moka::future::Cache;
use serde::Deserialize;
use tokio::sync::Semaphore;
use url::Url;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Level {
    Clean,
    Unknown,
    Suspicious,
    Malicious,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Unknown => "unknown",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
        }
    }

    pub fn extra_bits(self) -> u32 {
        match self {
            Self::Clean => 0,
            Self::Unknown => 1,
            Self::Suspicious => 3,
            Self::Malicious => 5,
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    #[default]
    Challenge,
    Allow,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Config {
    pub enabled: bool,
    pub risky_ttl_seconds: i64,
    pub clean_difficulty_cap: Option<u32>,
    reputation_url: String,
    timeout_ms: u64,
    cache_seconds: u64,
    fail_mode: Failure,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            risky_ttl_seconds: 900,
            clean_difficulty_cap: None,
            reputation_url: String::new(),
            timeout_ms: 500,
            cache_seconds: 300,
            fail_mode: Failure::Challenge,
        }
    }
}

pub(super) struct Provider {
    endpoint: Url,
    authorization: Option<HeaderValue>,
    client: reqwest::Client,
    cache: Cache<IpAddr, Level>,
    pending: Semaphore,
    fallback: Level,
}

impl Provider {
    pub fn open(config: &Config) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        if !(1..=86_400).contains(&config.risky_ttl_seconds)
            || config
                .clean_difficulty_cap
                .is_some_and(|value| !(1..=20).contains(&value))
            || !(1..=5_000).contains(&config.timeout_ms)
            || !(1..=86_400).contains(&config.cache_seconds)
        {
            return Err("invalid challenge risk TTL, reputation timeout or cache TTL".into());
        }
        if !config.enabled {
            return Ok(None);
        }
        let endpoint = env(
            "WAF_CHALLENGE_REPUTATION_URL",
            "WAF_JS_CHALLENGE_REPUTATION_URL",
        )
        .unwrap_or_else(|| config.reputation_url.clone());
        if endpoint.trim().is_empty() {
            return Ok(None);
        }
        let endpoint =
            Url::parse(endpoint.trim()).map_err(|_| "invalid challenge reputation URL")?;
        if !matches!(endpoint.scheme(), "https" | "http")
            || endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("challenge reputation URL requires a host and http or https".into());
        }
        let authorization = env(
            "WAF_CHALLENGE_REPUTATION_TOKEN",
            "WAF_JS_CHALLENGE_REPUTATION_TOKEN",
        )
        .map(|token| {
            let mut header = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| "invalid challenge reputation token")?;
            header.set_sensitive(true);
            Ok::<_, &'static str>(header)
        })
        .transpose()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Some(Self {
            endpoint,
            authorization,
            client,
            pending: Semaphore::new(64),
            cache: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(config.cache_seconds))
                .build(),
            fallback: match config.fail_mode {
                Failure::Challenge => Level::Unknown,
                Failure::Allow => Level::Clean,
            },
        }))
    }

    pub async fn lookup(&self, ip: IpAddr) -> Level {
        self.cache
            .try_get_with(ip, async {
                let _permit = self.pending.try_acquire().map_err(|_| ())?;
                Ok::<_, ()>(self.fetch(ip).await.unwrap_or(self.fallback))
            })
            .await
            .unwrap_or(self.fallback)
    }

    async fn fetch(&self, ip: IpAddr) -> Option<Level> {
        let mut endpoint = self.endpoint.clone();
        let query: Vec<_> = self
            .endpoint
            .query_pairs()
            .filter(|(key, _)| key != "ip")
            .collect();
        endpoint
            .query_pairs_mut()
            .clear()
            .extend_pairs(query)
            .append_pair("ip", &ip.to_string());
        let mut request = self
            .client
            .get(endpoint)
            .header("accept", "application/json");
        if let Some(authorization) = &self.authorization {
            request = request.header("authorization", authorization);
        }
        let response = request.send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.ok()?;
            if chunk.len() > 4096 - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        let result: RiskResponse = serde_json::from_slice(&bytes).ok()?;
        match result.risk.trim().to_ascii_lowercase().as_str() {
            "clean" => Some(Level::Clean),
            "unknown" => Some(Level::Unknown),
            "suspicious" => Some(Level::Suspicious),
            "malicious" => Some(Level::Malicious),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct RiskResponse {
    risk: String,
}

fn env(primary: &str, legacy: &str) -> Option<String> {
    [primary, legacy]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}
