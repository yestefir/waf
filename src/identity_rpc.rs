use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tonic::Status;
use waf::{
    geoip::Network,
    identity::{Claims, Signer},
    module::{self, CallContext, Client, Hooks, Manifest},
};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    secret_env: String,
    callback_env: String,
    max_skew: String,
    dependency_errors: String,
    call_timeout_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            secret_env: "WAF_ASSERTION_SECRET".into(),
            callback_env: "WAF_CALLBACK_TOKEN".into(),
            max_skew: "1m".into(),
            dependency_errors: "fail".into(),
            call_timeout_seconds: 5,
        }
    }
}

#[derive(Default, Deserialize)]
struct AssertionRequest {
    ip: String,
}

#[derive(Default, Deserialize)]
struct VerifyRequest {
    token: String,
}

#[derive(Default, Deserialize)]
struct GeoLookup {
    #[serde(default)]
    info: GeoInfo,
    has_location: bool,
}

#[derive(Default, Deserialize)]
struct GeoInfo {
    cc: Option<String>,
    city: Option<String>,
    lat: f64,
    lon: f64,
    asn: Option<u32>,
    net: Option<Network>,
}

#[derive(Deserialize)]
struct VisitorTouch {
    first_seen: String,
}

#[derive(Default)]
struct Backends {
    geoip: Option<Client>,
    postgres: Option<Client>,
}

struct Service {
    signer: Signer,
    backends: Arc<RwLock<Backends>>,
    max_skew: Duration,
    dependency_errors_omit: bool,
    timeout: Duration,
    last_warning: AtomicI64,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("identity", "1.1.0");
    manifest.capabilities = vec!["identity.assert".into(), "identity.verify".into()];
    manifest.optional.insert("geoip".into(), "^1.0.0".into());
    manifest.optional.insert("postgres".into(), "^1.1.0".into());
    manifest.requirements = Some(json!({
        "module":"identity", "name":"Client Identity",
        "description":"Signed client assertions, HMAC/JWT verification and authenticated callbacks",
        "provides":manifest.capabilities,
        "dependencies":[
            {"module":"geoip","version":"^1.0.0","required":false,"active_when_missing":true,
             "fallback_behavior":"ip_only","capabilities_used":["geo.lookup"]},
            {"module":"postgres","version":"^1.1.0","required":false,"active_when_missing":true,
             "fallback_behavior":"omit_seen_history","capabilities_used":["postgres.visitors.touch"]}
        ],"consumers":["proxy","rule-engine"]
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let max_skew = parse_duration(&config.max_skew).ok_or("invalid max_skew")?;
        if max_skew.is_zero() || max_skew > Duration::from_secs(300) {
            return Err("max_skew must be within 0..5m".into());
        }
        if config.call_timeout_seconds == 0 || config.call_timeout_seconds > 60 {
            return Err("call_timeout_seconds must be 1..60".into());
        }
        let omit = match config.dependency_errors.as_str() {
            "fail" => false,
            "omit" => true,
            _ => return Err("dependency_errors must be fail or omit".into()),
        };
        let explicit = std::env::var(&config.secret_env).unwrap_or_default();
        let signer = if explicit.is_empty() {
            let shared = std::env::var(&config.callback_env).unwrap_or_default();
            Signer::from_callback_secret(&shared)?
        } else {
            Signer::new(&explicit)?
        };
        let timeout = Duration::from_secs(config.call_timeout_seconds);
        let backends = Arc::new(RwLock::new(Backends::default()));
        let service = Arc::new(Service {
            signer,
            backends: backends.clone(),
            max_skew,
            dependency_errors_omit: omit,
            timeout,
            last_warning: AtomicI64::new(0),
        });
        let asserting = service.clone();
        host.handle_with_context("identity.assert", move |context, value| {
            let service = asserting.clone();
            async move { assertion(&service, &context, value).await }
        })?;
        let verifying = service.clone();
        host.handle("identity.verify", move |value| {
            let service = verifying.clone();
            async move {
                let request: VerifyRequest = serde_json::from_value(value).map_err(|_| {
                    Status::invalid_argument("invalid identity verification request")
                })?;
                let claims = service
                    .signer
                    .verify_at(&request.token, OffsetDateTime::now_utc(), service.max_skew)
                    .map_err(Status::unauthenticated)?;
                serde_json::to_value(claims)
                    .map_err(|_| Status::internal("identity claims unavailable"))
            }
        })?;
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let backends = backends.clone();
                Box::pin(async move {
                    let geoip = host.optional_service("geoip")?;
                    let postgres = host.optional_service("postgres")?;
                    for (id, client) in [("geoip", &geoip), ("postgres", &postgres)] {
                        if let Some(client) = client {
                            let status: Value = client
                                .call_with_timeout("runtime.status", json!({}), timeout)
                                .await?;
                            if status["ready"].as_bool() != Some(true) {
                                return Err(Status::failed_precondition(format!("{id} not ready")));
                            }
                        }
                    }
                    *backends
                        .write()
                        .map_err(|_| Status::internal("identity state unavailable"))? =
                        Backends { geoip, postgres };
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

async fn assertion(
    service: &Service,
    context: &CallContext,
    value: Value,
) -> Result<Value, Status> {
    let request: AssertionRequest = serde_json::from_value(value)
        .map_err(|_| Status::invalid_argument("invalid identity assertion request"))?;
    let ip = request
        .ip
        .parse::<IpAddr>()
        .map_err(|_| Status::invalid_argument("invalid IP"))?
        .to_canonical();
    let mut claims = Claims::new(ip);
    let (geoip, postgres) = {
        let backends = service
            .backends
            .read()
            .map_err(|_| Status::internal("identity state unavailable"))?;
        (backends.geoip.clone(), backends.postgres.clone())
    };
    if let Some(geoip) = geoip {
        let result = geoip
            .call_with_context_timeout::<_, Value>(
                context,
                "geo.lookup",
                json!({"ip":claims.ip}),
                service.timeout,
            )
            .await
            .and_then(|value| {
                serde_json::from_value::<GeoLookup>(value)
                    .map_err(|_| Status::invalid_argument("invalid GeoIP response"))
            })
            .and_then(validate_geo);
        match result {
            Ok(result) => {
                claims.country = result.info.cc.filter(|value| !value.is_empty());
                claims.city = result.info.city.filter(|value| !value.is_empty());
                claims.asn = result.info.asn.filter(|value| *value != 0).map(u64::from);
                claims.network = result.info.net.map(|network| match network {
                    Network::Hosting => "hosting".into(),
                    Network::Unknown => "unknown".into(),
                });
                if result.has_location {
                    claims.lat = result.info.lat;
                    claims.lon = result.info.lon;
                    claims.has_location = true;
                }
            }
            Err(error) => dependency_failure(service, "geoip", error)?,
        }
    }
    if let Some(postgres) = postgres {
        let result = postgres
            .call_with_context_timeout::<_, Value>(
                context,
                "postgres.visitors.touch",
                json!({"ip":claims.ip}),
                service.timeout,
            )
            .await
            .and_then(|value| {
                serde_json::from_value::<VisitorTouch>(value)
                    .map_err(|_| Status::invalid_argument("missing first-seen record"))
            })
            .and_then(|result| {
                OffsetDateTime::parse(&result.first_seen, &Rfc3339)
                    .map_err(|_| Status::invalid_argument("invalid first-seen record"))
            });
        match result {
            Ok(first_seen) => {
                let now = OffsetDateTime::now_utc();
                if first_seen.unix_timestamp_nanos() != -62_135_596_800i128 * 1_000_000_000 {
                    claims.first_seen = Some(first_seen.unix_timestamp());
                    let age = now.unix_timestamp_nanos() - first_seen.unix_timestamp_nanos();
                    if age > 0 {
                        let days = (age / 86_400_000_000_000) as i64;
                        claims.seen_days = (days != 0).then_some(days);
                    }
                }
            }
            Err(error) => dependency_failure(service, "postgres", error)?,
        }
    }
    claims.ts = OffsetDateTime::now_utc().unix_timestamp();
    let assertion = service.signer.sign(&claims).map_err(Status::internal)?;
    Ok(json!({"assertion":assertion}))
}

fn validate_geo(result: GeoLookup) -> Result<GeoLookup, Status> {
    if result.info.net.is_none()
        || result.has_location
            && (!result.info.lat.is_finite()
                || !result.info.lon.is_finite()
                || result.info.lat.abs() > 90.0
                || result.info.lon.abs() > 180.0)
    {
        return Err(Status::invalid_argument("invalid GeoIP response"));
    }
    Ok(result)
}

fn dependency_failure(service: &Service, dependency: &str, error: Status) -> Result<(), Status> {
    if !service.dependency_errors_omit {
        return Err(Status::unavailable(format!("{dependency} unavailable")));
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let previous = service.last_warning.swap(now, Ordering::Relaxed);
    if previous < now - 60 {
        tracing::warn!(dependency, %error, "identity dependency unavailable; signing without it");
    }
    Ok(())
}

fn parse_duration(value: &str) -> Option<Duration> {
    let mut chars = value.trim().chars().peekable();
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
