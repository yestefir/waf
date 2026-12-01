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

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::{Value, json, value::RawValue};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tonic::Status;
use waf::{
    identity::{Claims, Signer},
    modruntime::parse_duration_allow_zero,
    module::{self, CallContext, Client, Hooks, Manifest},
};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "deserialize_null_string")]
    secret_env: String,
    #[serde(deserialize_with = "deserialize_null_string")]
    callback_env: String,
    #[serde(deserialize_with = "deserialize_null_duration")]
    max_skew: String,
    #[serde(deserialize_with = "deserialize_null_string")]
    dependency_errors: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            secret_env: "WAF_ASSERTION_SECRET".into(),
            callback_env: "WAF_CALLBACK_TOKEN".into(),
            max_skew: "1m".into(),
            dependency_errors: "fail".into(),
        }
    }
}

fn deserialize_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_null_duration<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(|| "0".into()))
}

#[derive(Default)]
struct AssertionRequest {
    ip: String,
}

impl<'de> Deserialize<'de> for AssertionRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> serde::de::Visitor<'de> for RequestVisitor {
            type Value = AssertionRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an identity assertion request")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(AssertionRequest::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut request = AssertionRequest::default();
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

#[derive(Default)]
struct VerifyRequest {
    token: String,
}

impl<'de> Deserialize<'de> for VerifyRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> serde::de::Visitor<'de> for RequestVisitor {
            type Value = VerifyRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an identity verification request")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(VerifyRequest::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut request = VerifyRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "token") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.token = value;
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

#[derive(Default)]
struct GeoLookup {
    info: GeoInfo,
    has_location: bool,
}

#[derive(Default)]
struct GeoInfo {
    cc: String,
    city: String,
    lat: f64,
    lon: f64,
    asn: u64,
    net: String,
}

impl<'de> Deserialize<'de> for GeoLookup {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GeoLookupVisitor;

        impl<'de> serde::de::Visitor<'de> for GeoLookupVisitor {
            type Value = GeoLookup;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GeoIP lookup result")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(GeoLookup::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut result = GeoLookup::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "info") {
                        map.next_value_seed(GeoInfoSeed(&mut result.info))?;
                    } else if module::go_json_field_eq(&key, "has_location") {
                        if let Some(value) = map.next_value::<Option<bool>>()? {
                            result.has_location = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(result)
            }
        }

        deserializer.deserialize_any(GeoLookupVisitor)
    }
}

struct GeoInfoSeed<'a>(&'a mut GeoInfo);

impl<'de> serde::de::DeserializeSeed<'de> for GeoInfoSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GeoInfoVisitor<'a>(&'a mut GeoInfo);

        impl<'de> serde::de::Visitor<'de> for GeoInfoVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("GeoIP information")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "cc") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            self.0.cc = value;
                        }
                    } else if module::go_json_field_eq(&key, "city") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            self.0.city = value;
                        }
                    } else if module::go_json_field_eq(&key, "lat") {
                        if let Some(value) = map.next_value::<Option<f64>>()? {
                            self.0.lat = value;
                        }
                    } else if module::go_json_field_eq(&key, "lon") {
                        if let Some(value) = map.next_value::<Option<f64>>()? {
                            self.0.lon = value;
                        }
                    } else if module::go_json_field_eq(&key, "asn") {
                        if let Some(value) = map.next_value::<Option<u64>>()? {
                            self.0.asn = value;
                        }
                    } else if module::go_json_field_eq(&key, "net") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            self.0.net = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }
        }

        deserializer.deserialize_any(GeoInfoVisitor(self.0))
    }
}

#[derive(Default)]
struct VisitorTouch {
    first_seen: Option<String>,
}

impl<'de> Deserialize<'de> for VisitorTouch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VisitorTouchVisitor;

        impl<'de> serde::de::Visitor<'de> for VisitorTouchVisitor {
            type Value = VisitorTouch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a visitor touch result")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(VisitorTouch::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut result = VisitorTouch::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "first_seen") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            result.first_seen = Some(value);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(result)
            }
        }

        deserializer.deserialize_any(VisitorTouchVisitor)
    }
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
    last_warning: AtomicI64,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("identity", "1.1.0");
    manifest.capabilities = vec![
        "identity.assert".into(),
        "identity.verify".into(),
        "identity.status".into(),
    ];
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
        let max_skew = parse_duration_allow_zero(&config.max_skew).ok_or("invalid max_skew")?;
        if max_skew.is_zero() || max_skew > Duration::from_secs(300) {
            return Err("max_skew must be within 0..5m".into());
        }
        let omit = match config.dependency_errors.as_str() {
            "" | "fail" => false,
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
        let backends = Arc::new(RwLock::new(Backends::default()));
        let service = Arc::new(Service {
            signer,
            backends: backends.clone(),
            max_skew,
            dependency_errors_omit: omit,
            last_warning: AtomicI64::new(0),
        });
        let asserting = service.clone();
        host.handle_raw_with_context_presence(
            "identity.assert",
            move |context, input, payload_present| {
                let service = asserting.clone();
                async move {
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    assertion(&service, &context, input).await
                }
            },
        )?;
        let status = service.clone();
        host.handle_raw_with_context("identity.status", move |context, _raw| {
            let service = status.clone();
            async move { dependency_status(&service, &context).await }
        })?;
        let verifying = service.clone();
        host.handle_raw_with_presence("identity.verify", move |input, payload_present| {
            let service = verifying.clone();
            async move {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request: VerifyRequest = serde_json::from_str(input.get())
                    .map_err(|error| Status::unknown(error.to_string()))?;
                let claims = service
                    .signer
                    .verify_at(&request.token, OffsetDateTime::now_utc(), service.max_skew)
                    .map_err(Status::unknown)?;
                serde_json::to_value(claims)
                    .map_err(|_| Status::internal("identity claims unavailable"))
            }
        })?;
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let backends = backends.clone();
                let cancellation = host.context();
                Box::pin(async move {
                    let geoip = host.optional_service("geoip")?;
                    let postgres = host.optional_service("postgres")?;
                    for (id, client) in [("geoip", &geoip), ("postgres", &postgres)] {
                        if let Some(client) = client {
                            let status: Value = client
                                .call_with_cancellation(&cancellation, "runtime.status", json!({}))
                                .await?;
                            if status["ready"].as_bool() != Some(true) {
                                return Err(Status::unknown(format!("{id} not ready")));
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

async fn dependency_status(service: &Service, context: &CallContext) -> Result<Value, Status> {
    if service.dependency_errors_omit {
        return Ok(json!({"ready": true}));
    }
    let (geoip, postgres) = {
        let backends = service
            .backends
            .read()
            .map_err(|_| Status::internal("identity state unavailable"))?;
        (backends.geoip.clone(), backends.postgres.clone())
    };
    for (client, operation) in [
        (geoip.as_ref(), "geo.status"),
        (postgres.as_ref(), "postgres.status"),
    ] {
        if let Some(client) = client {
            let status: Value = client.call_with_context(context, operation, ()).await?;
            if status["ready"].as_bool() != Some(true) {
                return Ok(json!({"ready": false}));
            }
        }
    }
    Ok(json!({"ready": true}))
}

async fn assertion(
    service: &Service,
    context: &CallContext,
    input: Box<RawValue>,
) -> Result<Value, Status> {
    let request: AssertionRequest =
        serde_json::from_str(input.get()).map_err(|error| Status::unknown(error.to_string()))?;
    let ip = request
        .ip
        .parse::<IpAddr>()
        .map_err(|_| Status::unknown("invalid IP"))?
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
            .call_with_context::<_, Value>(context, "geo.lookup", json!({"ip":claims.ip}))
            .await
            .and_then(|value| {
                serde_json::from_value::<GeoLookup>(value)
                    .map_err(|_| Status::unknown("invalid GeoIP response"))
            })
            .and_then(validate_geo);
        match result {
            Ok(result) => {
                claims.country = (!result.info.cc.is_empty()).then_some(result.info.cc);
                claims.city = (!result.info.city.is_empty()).then_some(result.info.city);
                claims.asn = (result.info.asn != 0).then_some(result.info.asn);
                claims.network = (!result.info.net.is_empty()).then_some(result.info.net);
                claims.lat = result.info.lat;
                claims.lon = result.info.lon;
                claims.has_location = result.has_location;
            }
            Err(error) => dependency_failure(service, "geoip", error)?,
        }
    }
    if let Some(postgres) = postgres {
        let result = postgres
            .call_with_context::<_, Value>(
                context,
                "postgres.visitors.touch",
                json!({"ip":claims.ip}),
            )
            .await
            .and_then(|value| {
                serde_json::from_value::<VisitorTouch>(value)
                    .map_err(|_| Status::unknown("missing first-seen record"))
            })
            .and_then(|result| {
                let first_seen = result
                    .first_seen
                    .ok_or_else(|| Status::unknown("missing first-seen record"))?;
                let first_seen = OffsetDateTime::parse(&first_seen, &Rfc3339)
                    .map_err(|_| Status::unknown("invalid first-seen record"))?;
                if first_seen.unix_timestamp_nanos() == -62_135_596_800i128 * 1_000_000_000 {
                    return Err(Status::unknown("missing first-seen record"));
                }
                Ok(first_seen)
            });
        match result {
            Ok(first_seen) => {
                let now = OffsetDateTime::now_utc();
                claims.first_seen = Some(first_seen.unix_timestamp());
                let age = now.unix_timestamp_nanos() - first_seen.unix_timestamp_nanos();
                if age > 0 {
                    let days = (age / 86_400_000_000_000) as i64;
                    claims.seen_days = (days != 0).then_some(days);
                }
            }
            Err(error) => dependency_failure(service, "postgres", error)?,
        }
    }
    claims.ts = OffsetDateTime::now_utc().unix_timestamp();
    let assertion = service.signer.sign(&claims).map_err(Status::unknown)?;
    Ok(json!({"assertion":assertion}))
}

fn validate_geo(result: GeoLookup) -> Result<GeoLookup, Status> {
    if result.info.net.is_empty()
        || result.has_location
            && (!result.info.lat.is_finite()
                || !result.info.lon.is_finite()
                || result.info.lat.abs() > 90.0
                || result.info.lon.abs() > 180.0)
    {
        return Err(Status::unknown("invalid GeoIP response"));
    }
    Ok(result)
}

fn dependency_failure(service: &Service, dependency: &str, error: Status) -> Result<(), Status> {
    if !service.dependency_errors_omit {
        return Err(error);
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let previous = service.last_warning.swap(now, Ordering::Relaxed);
    if previous < now - 60 {
        tracing::warn!(dependency, %error, "identity dependency unavailable; signing without it");
    }
    Ok(())
}
