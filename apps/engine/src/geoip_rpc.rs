use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, Visitor},
};
use serde_json::{json, value::RawValue};
use tonic::Status;
use waf::{
    geoip::{Config as ResolverConfig, Info, Network, Resolver},
    modruntime::parse_duration_allow_zero,
    module::{self, CallContext, Hooks, Manifest},
};

const API_URL: &str = "https://api.yestefir.com/v1/geoip";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "deserialize_zero_duration")]
    timeout: String,
    #[serde(deserialize_with = "deserialize_zero_duration")]
    cache_ttl: String,
    #[serde(deserialize_with = "deserialize_go_int")]
    cache_entries: i64,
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

#[derive(Default)]
struct LookupRequest {
    ip: String,
}

impl<'de> Deserialize<'de> for LookupRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> serde::de::Visitor<'de> for RequestVisitor {
            type Value = LookupRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GeoIP lookup request")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LookupRequest::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut request = LookupRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "ip") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.ip = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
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
    manifest.capabilities = vec!["geo.lookup".into(), "geo.status".into()];
    manifest.requirements = Some(json!({
        "module":"geoip", "name":"GeoIP & ASN Lookup",
        "description":"Authenticated REST GeoIP City and ASN lookup with bounded caching",
        "provides":manifest.capabilities,"dependencies":[],
        "consumers":["rule-engine","ip-filter","reputation","rest-api"]
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let timeout = parse_duration_allow_zero(&config.timeout).ok_or("invalid GeoIP timeout")?;
        let cache_ttl =
            parse_duration_allow_zero(&config.cache_ttl).ok_or("invalid GeoIP cache TTL")?;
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
            u64::try_from(config.cache_entries).unwrap_or_default()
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
        let status_service = service.clone();
        host.handle_raw_with_context_presence(
            "geo.lookup",
            move |context, input, payload_present| {
                let service = service.clone();
                async move { lookup(&service, context, input, payload_present).await }
            },
        )?;
        host.handle_raw_with_context("geo.status", move |context, _raw| {
            let service = status_service.clone();
            async move {
                let ready = match &service.resolver {
                    Some(resolver) => match tokio::select! {
                        biased;
                        _ = context_cancelled(&context) => return Err(context_error(&context).unwrap_or_else(|| Status::cancelled("context canceled"))),
                        result = resolver.health_check() => result,
                    } {
                        Ok(()) => true,
                        Err(error) => {
                            warn_rate_limited(&service, error);
                            false
                        }
                    },
                    None => true,
                };
                Ok(json!({"ready": ready, "enabled": service.resolver.is_some()}))
            }
        })?;
        Ok(Hooks::default())
    })
    .await
}

async fn lookup(
    service: &Service,
    context: CallContext,
    input: Box<RawValue>,
    payload_present: bool,
) -> Result<LookupResult, Status> {
    if let Some(error) = context_error(&context) {
        return Err(error);
    }
    if !payload_present {
        return Err(Status::unknown("unexpected end of JSON input"));
    }
    let request: LookupRequest =
        serde_json::from_str(input.get()).map_err(|error| Status::unknown(error.to_string()))?;
    let ip = request
        .ip
        .parse::<IpAddr>()
        .map_err(|_| Status::unknown("invalid IP address"))?
        .to_canonical();
    let info = match &service.resolver {
        Some(resolver) => match tokio::select! {
            biased;
            _ = context_cancelled(&context) => return Err(context_error(&context).unwrap_or_else(|| Status::cancelled("context canceled"))),
            result = resolver.lookup(ip) => result,
        } {
            Ok(info) => info,
            Err(error) => {
                warn_rate_limited(service, error);
                return Err(Status::unavailable(error));
            }
        },
        None => Arc::new(Info::default()),
    };
    if service.resolver.is_some()
        && let Some(error) = context_error(&context)
    {
        return Err(error);
    }
    Ok(LookupResult {
        info: WireInfo::from(info.as_ref()),
        has_location: info.location.is_some(),
        organization: info.organization.clone().unwrap_or_default(),
    })
}

async fn context_cancelled(context: &CallContext) {
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            () = context.cancelled() => {},
            () = tokio::time::sleep_until(deadline.into()) => {},
        }
    } else {
        context.cancelled().await;
    }
}

fn context_error(context: &CallContext) -> Option<Status> {
    if context
        .deadline()
        .is_some_and(|deadline| deadline <= Instant::now())
    {
        Some(Status::deadline_exceeded("context deadline exceeded"))
    } else if context.is_cancelled() {
        Some(Status::cancelled("context canceled"))
    } else {
        None
    }
}

fn deserialize_zero_duration<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(|| "0s".into()))
}

fn deserialize_go_int<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoIntVisitor;

    impl Visitor<'_> for GoIntVisitor {
        type Value = i64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an integer-compatible Go YAML value")
        }

        fn visit_i64<E>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            i64::try_from(value).map_err(E::custom)
        }

        fn visit_f64<E>(self, value: f64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            if !value.is_finite() || value < i64::MIN as f64 || value >= 9_223_372_036_854_775_808.0
            {
                return Err(E::custom("value out of range for int64"));
            }
            Ok(value as i64)
        }

        fn visit_unit<E>(self) -> Result<i64, E> {
            Ok(0)
        }
    }

    deserializer.deserialize_any(GoIntVisitor)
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
