use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tonic::Status;
use waf::{
    geoip::{Config as ResolverConfig, Info, Network, Resolver},
    module::{self, Hooks, Manifest},
};

const API_URL: &str = "https://api.yestefir.com/v1/geoip";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    timeout: String,
    cache_ttl: String,
    cache_entries: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            timeout: "1500ms".into(),
            cache_ttl: "10m".into(),
            cache_entries: 10_000,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LookupRequest {
    #[serde(deserialize_with = "null_default")]
    ip: String,
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Serialize)]
struct LookupResult {
    info: WireInfo,
    has_location: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    organization: String,
}

#[derive(Serialize)]
struct WireInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    cc: Option<String>,
    #[serde(skip_serializing_if = "is_empty_option")]
    city: Option<String>,
    #[serde(skip_serializing_if = "is_zero")]
    lat: f64,
    #[serde(skip_serializing_if = "is_zero")]
    lon: f64,
    #[serde(skip_serializing_if = "is_zero_option")]
    asn: Option<u32>,
    net: Network,
}

impl From<&Info> for WireInfo {
    fn from(info: &Info) -> Self {
        let (lat, lon) = info.location.unwrap_or_default();
        Self {
            cc: info.country.clone(),
            city: info.city.clone(),
            lat,
            lon,
            asn: info.asn,
            net: info.network,
        }
    }
}

fn is_zero(value: &f64) -> bool {
    *value == 0.0
}

fn is_zero_option(value: &Option<u32>) -> bool {
    value.is_none_or(|value| value == 0)
}

fn is_empty_option(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}

struct Service {
    resolver: Option<Resolver>,
    last_warning: AtomicU64,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("geoip", "1.2.0");
    manifest.description = "Remote GeoIP and ASN lookup".into();
    manifest.capabilities = vec!["geo.lookup".into()];
    manifest.requirements = Some(json!({
        "module":"geoip", "name":"GeoIP & ASN Lookup",
        "description":"Authenticated REST GeoIP City and ASN lookup with bounded caching",
        "provides":manifest.capabilities,"dependencies":[],
        "consumers":["rule-engine","ip-filter","reputation","rest-api"]
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let timeout = parse_duration(&config.timeout).ok_or("invalid GeoIP timeout")?;
        let cache_ttl = parse_duration(&config.cache_ttl).ok_or("invalid GeoIP cache TTL")?;
        let timeout = if timeout.is_zero() {
            Duration::from_millis(1500)
        } else {
            timeout
        };
        let cache_ttl = if cache_ttl.is_zero() {
            Duration::from_secs(600)
        } else {
            cache_ttl
        };
        let cache_entries = if config.cache_entries == 0 {
            10_000
        } else {
            config.cache_entries
        };
        let api_key = std::env::var("WAF_SERVICE_API_KEY").unwrap_or_default();
        let resolver = if api_key.trim().is_empty() {
            tracing::info!("WAF_SERVICE_API_KEY is not set; GeoIP lookups return unknown metadata");
            None
        } else {
            let resolver_config = ResolverConfig {
                enabled: true,
                api_url: API_URL.into(),
                timeout_ms: (timeout.as_millis() as u64).max(1),
                cache_ttl_seconds: cache_ttl.as_secs().max(1),
                cache_entries,
                timeout: Some(timeout),
                cache_ttl: Some(cache_ttl),
            };
            Resolver::open(&resolver_config)?
        };
        let service = Arc::new(Service {
            resolver,
            last_warning: AtomicU64::new(0),
        });
        host.handle("geo.lookup", move |value| {
            let service = service.clone();
            async move { lookup(&service, value).await }
        })?;
        Ok(Hooks::default())
    })
    .await
}

async fn lookup(service: &Service, value: Value) -> Result<LookupResult, Status> {
    let request = serde_json::from_value::<Option<LookupRequest>>(value)
        .map_err(|_| Status::invalid_argument("invalid GeoIP lookup request"))?
        .unwrap_or_default();
    let ip = request
        .ip
        .parse::<IpAddr>()
        .map_err(|_| Status::invalid_argument("invalid IP address"))?
        .to_canonical();
    let info = match &service.resolver {
        Some(resolver) => match resolver.lookup(ip).await {
            Ok(info) => info,
            Err(error) => {
                warn_rate_limited(service, error);
                Arc::new(Info::default())
            }
        },
        None => Arc::new(Info::default()),
    };
    Ok(LookupResult {
        info: WireInfo::from(info.as_ref()),
        has_location: info.location.is_some(),
        organization: info.organization.clone().unwrap_or_default(),
    })
}

fn warn_rate_limited(service: &Service, error: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let previous = service.last_warning.load(Ordering::Relaxed);
    if now.saturating_sub(previous) >= 60
        && service
            .last_warning
            .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(%error, "GeoIP service unavailable or invalid response; using unknown metadata");
    }
}

fn parse_duration(value: &str) -> Option<Duration> {
    let mut chars = value.chars().peekable();
    let mut total_nanos = 0.0;
    while chars.peek().is_some() {
        let mut number = String::new();
        while chars
            .peek()
            .is_some_and(|character| character.is_ascii_digit() || *character == '.')
        {
            number.push(chars.next()?);
        }
        if number.is_empty() {
            return None;
        }
        let amount = number.parse::<f64>().ok()?;
        let mut unit = String::new();
        while chars
            .peek()
            .is_some_and(|character| character.is_ascii_alphabetic() || *character == 'µ')
        {
            unit.push(chars.next()?);
        }
        let multiplier = match unit.as_str() {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => return None,
        };
        if !amount.is_finite() || amount < 0.0 {
            return None;
        }
        total_nanos += amount * multiplier;
        if !total_nanos.is_finite() || total_nanos > u64::MAX as f64 {
            return None;
        }
    }
    Some(Duration::from_nanos(total_nanos as u64))
}
