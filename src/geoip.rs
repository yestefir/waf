use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use moka::future::Cache;
use reqwest::{Client, StatusCode, Url, header::HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const MAX_BODY: usize = 65_536;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub api_url: String,
    pub timeout_ms: u64,
    pub cache_ttl_seconds: u64,
    pub cache_entries: u64,
    #[serde(skip)]
    pub timeout: Option<Duration>,
    #[serde(skip)]
    pub cache_ttl: Option<Duration>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            api_url: "https://api.yestefir.com/v1/geoip".into(),
            timeout_ms: 1500,
            cache_ttl_seconds: 600,
            cache_entries: 10_000,
            timeout: None,
            cache_ttl: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Hosting,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Info {
    pub country: Option<String>,
    pub city: Option<String>,
    pub location: Option<(f64, f64)>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Network,
}

impl Default for Info {
    fn default() -> Self {
        Self {
            country: None,
            city: None,
            location: None,
            asn: None,
            organization: None,
            network: Network::Unknown,
        }
    }
}

#[derive(Deserialize)]
struct WireInfo {
    ip: String,
    country: Option<Country>,
    city: Option<String>,
    location: Option<Location>,
    asn: Option<u32>,
    organization: Option<String>,
    net: Network,
}

#[derive(Deserialize)]
struct Country {
    code: Option<String>,
}

#[derive(Deserialize)]
struct Location {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

pub struct Resolver {
    client: Client,
    endpoint: Url,
    key: HeaderValue,
    cache: Cache<IpAddr, Arc<Info>>,
    pending: Semaphore,
    started: Instant,
    retry_at: AtomicU64,
}

impl Resolver {
    pub fn open(config: &Config) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let endpoint = Url::parse(&config.api_url).map_err(|_| "invalid geoip.api_url")?;
        if endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !(endpoint.scheme() == "https"
                || endpoint.scheme() == "http"
                    && matches!(
                        endpoint.host_str(),
                        Some("127.0.0.1" | "[::1]" | "localhost")
                    ))
        {
            return Err("geoip.api_url requires HTTPS or a loopback HTTP endpoint".into());
        }
        let timeout = config
            .timeout
            .unwrap_or_else(|| Duration::from_millis(config.timeout_ms));
        let cache_ttl = config
            .cache_ttl
            .unwrap_or_else(|| Duration::from_secs(config.cache_ttl_seconds));
        if timeout.is_zero()
            || timeout > Duration::from_secs(10)
            || cache_ttl.is_zero()
            || cache_ttl > Duration::from_secs(86400)
            || !(1..=1_000_000).contains(&config.cache_entries)
        {
            return Err("invalid geoip timeout or cache settings".into());
        }
        let key = std::env::var("WAF_SERVICE_API_KEY").unwrap_or_default();
        let key = key.trim();
        if !(32..=1024).contains(&key.len()) {
            return Err("geoip.enabled requires WAF_SERVICE_API_KEY of 32..1024 bytes".into());
        }
        let mut key = HeaderValue::from_str(key).map_err(|_| "invalid WAF_SERVICE_API_KEY")?;
        key.set_sensitive(true);
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("Go-http-client/1.1")
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(32)
            .build()?;
        Ok(Some(Self {
            client,
            endpoint,
            key,
            cache: Cache::builder()
                .max_capacity(config.cache_entries)
                .time_to_live(cache_ttl)
                .build(),
            pending: Semaphore::new(32),
            started: Instant::now(),
            retry_at: AtomicU64::new(0),
        }))
    }

    pub async fn lookup(&self, ip: IpAddr) -> Result<Arc<Info>, &'static str> {
        let ip = ip.to_canonical();
        self.cache
            .try_get_with(ip, async {
                if (self.started.elapsed().as_nanos() as u64) < self.retry_at.load(Relaxed) {
                    return Err("GeoIP service temporarily unavailable");
                }
                let result = if let Ok(_permit) = self.pending.try_acquire() {
                    self.fetch(ip).await
                } else {
                    return Err("GeoIP service temporarily unavailable");
                };
                if result.is_err() {
                    self.retry_at.fetch_max(
                        self.started.elapsed().as_nanos() as u64 + 5_000_000_000,
                        Relaxed,
                    );
                }
                result.map(Arc::new)
            })
            .await
            .map_err(|err| *err)
    }

    async fn fetch(&self, ip: IpAddr) -> Result<Info, &'static str> {
        let mut response = self
            .client
            .get(self.endpoint.clone())
            .query(&[("ip", ip.to_string())])
            .header("Accept", "application/json")
            .header("X-API-Key", self.key.clone())
            .send()
            .await
            .map_err(|_| "GeoIP request failed")?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(Info::default()),
            StatusCode::OK => {}
            _ => return Err("GeoIP service rejected request"),
        }
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "GeoIP response read failed")?
        {
            if data.len() + chunk.len() > MAX_BODY {
                return Err("GeoIP response too large");
            }
            data.extend_from_slice(&chunk);
        }
        parse(ip, &data)
    }
}

fn parse(ip: IpAddr, data: &[u8]) -> Result<Info, &'static str> {
    let wire: WireInfo = serde_json::from_slice(data).map_err(|_| "invalid GeoIP response")?;
    if wire.ip != ip.to_string() {
        return Err("GeoIP response address mismatch");
    }
    let country = wire.country.and_then(|country| country.code);
    if country
        .as_ref()
        .is_some_and(|code| code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        return Err("invalid GeoIP country code");
    }
    let location = match wire
        .location
        .map(|location| (location.latitude, location.longitude))
    {
        None | Some((None, None)) => None,
        Some((Some(lat), Some(lon)))
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
        {
            Some((lat, lon))
        }
        _ => return Err("invalid GeoIP coordinates"),
    };
    Ok(Info {
        country,
        city: wire.city,
        location,
        asn: wire.asn,
        organization: wire.organization,
        network: wire.net,
    })
}
