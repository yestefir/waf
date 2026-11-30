use std::{
    fmt,
    time::{Duration, Instant},
};

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json};
use tonic::Status;
use waf::{
    module::{self, CallContext, Hooks, Manifest},
    redis_state::{Error, Store},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "null_default")]
    url_env: String,
    #[serde(deserialize_with = "null_default")]
    namespace: String,
}

#[derive(Default)]
struct Request {
    key: String,
    value: String,
    expected: Option<String>,
    delta: i64,
    ttl_ms: i64,
    rate: f64,
    burst: f64,
    ban_seconds: u64,
    operation_id: String,
    epoch: i64,
    window_buckets: i64,
    blocked: bool,
    cooldown_seconds: i64,
    blocked_thresholds: Option<[u64; 3]>,
    offender_thresholds: Option<[usize; 3]>,
    blocked_ratio: Option<[f64; 3]>,
    rps_multipliers: Option<[f64; 3]>,
    min_baseline_rps: f64,
    client_ip: Option<String>,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a Redis request object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "key") {
                        decode_string(map.next_value()?, &mut request.key)?;
                    } else if waf::module::go_json_field_eq(&key, "value") {
                        decode_string(map.next_value()?, &mut request.value)?;
                    } else if waf::module::go_json_field_eq(&key, "expected") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        request.expected = if raw.get().trim() == "null" {
                            None
                        } else {
                            Some(
                                serde_json::from_str(raw.get())
                                    .map_err(serde::de::Error::custom)?,
                            )
                        };
                    } else if waf::module::go_json_field_eq(&key, "delta") {
                        decode_i64(map.next_value()?, &mut request.delta)?;
                    } else if waf::module::go_json_field_eq(&key, "ttl_ms") {
                        decode_i64(map.next_value()?, &mut request.ttl_ms)?;
                    } else if waf::module::go_json_field_eq(&key, "rate") {
                        decode_f64(map.next_value()?, &mut request.rate)?;
                    } else if waf::module::go_json_field_eq(&key, "burst") {
                        decode_f64(map.next_value()?, &mut request.burst)?;
                    } else if waf::module::go_json_field_eq(&key, "ban_seconds") {
                        decode_u64(map.next_value()?, &mut request.ban_seconds)?;
                    } else if waf::module::go_json_field_eq(&key, "operation_id") {
                        decode_string(map.next_value()?, &mut request.operation_id)?;
                    } else if waf::module::go_json_field_eq(&key, "epoch") {
                        decode_i64(map.next_value()?, &mut request.epoch)?;
                    } else if waf::module::go_json_field_eq(&key, "window_buckets") {
                        decode_i64(map.next_value()?, &mut request.window_buckets)?;
                    } else if waf::module::go_json_field_eq(&key, "blocked") {
                        decode_bool(map.next_value()?, &mut request.blocked)?;
                    } else if waf::module::go_json_field_eq(&key, "cooldown_seconds") {
                        decode_i64(map.next_value()?, &mut request.cooldown_seconds)?;
                    } else if waf::module::go_json_field_eq(&key, "blocked_thresholds") {
                        request.blocked_thresholds = decode_array(map.next_value()?)?;
                    } else if waf::module::go_json_field_eq(&key, "offender_thresholds") {
                        request.offender_thresholds = decode_array(map.next_value()?)?;
                    } else if waf::module::go_json_field_eq(&key, "blocked_ratio") {
                        request.blocked_ratio = decode_array(map.next_value()?)?;
                    } else if waf::module::go_json_field_eq(&key, "rps_multipliers") {
                        request.rps_multipliers = decode_array(map.next_value()?)?;
                    } else if waf::module::go_json_field_eq(&key, "min_baseline_rps") {
                        decode_f64(map.next_value()?, &mut request.min_baseline_rps)?;
                    } else if waf::module::go_json_field_eq(&key, "client_ip") {
                        request.client_ip = decode_array(map.next_value()?)?;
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

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn decode_string<E>(raw: Box<serde_json::value::RawValue>, value: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_i64<E>(raw: Box<serde_json::value::RawValue>, value: &mut i64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_f64<E>(raw: Box<serde_json::value::RawValue>, value: &mut f64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_u64<E>(raw: Box<serde_json::value::RawValue>, value: &mut u64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_bool<E>(raw: Box<serde_json::value::RawValue>, value: &mut bool) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_array<E, T>(raw: Box<serde_json::value::RawValue>) -> Result<Option<T>, E>
where
    E: serde::de::Error,
    T: DeserializeOwned,
{
    if raw.get().trim() == "null" {
        Ok(None)
    } else {
        serde_json::from_str(raw.get()).map(Some).map_err(E::custom)
    }
}

const OPERATIONS: [&str; 10] = [
    "redis.get",
    "redis.set",
    "redis.delete",
    "redis.increment",
    "redis.quota.take",
    "redis.compare-set",
    "redis.adaptive.observe",
    "redis.adaptive.snapshot",
    "redis.adaptive.evaluate",
    "redis.status",
];

fn status(error: Error) -> Status {
    match error {
        Error::Invalid(message) => Status::unknown(match message {
            "invalid Redis state key" => "invalid storage key",
            "Redis state TTL must be 1ms..30d" => "TTL must be 1ms..30d",
            "Redis state value exceeds 256 KiB" => "value too large",
            "Redis counter delta must be 0..1000000" => "counter delta must be 0..1000000",
            "invalid adaptive Redis window" => "invalid adaptive Redis window",
            "invalid adaptive evaluation parameters" => "invalid adaptive evaluation parameters",
            "invalid adaptive client IP" => "invalid adaptive client IP",
            "invalid Redis quota" => "invalid quota rate, burst, or ban duration",
            "Redis quota window exceeds maximum TTL" => "quota window exceeds maximum TTL",
            message => message,
        }),
        Error::ContextCancelled => Status::cancelled("context canceled"),
        error => Status::unknown(error.to_string()),
    }
}

fn status_with_context(error: Error, context: &CallContext) -> Status {
    if matches!(error, Error::ContextCancelled) {
        context_error(context)
    } else {
        status(error)
    }
}

fn context_error(context: &CallContext) -> Status {
    if context
        .deadline()
        .is_some_and(|deadline| deadline <= Instant::now())
    {
        Status::deadline_exceeded("context deadline exceeded")
    } else {
        Status::cancelled("context canceled")
    }
}

async fn dispatch(
    store: Store,
    method: &str,
    input: Box<serde_json::value::RawValue>,
    context: CallContext,
) -> Result<Value, Status> {
    let request = serde_json::from_str::<Option<Request>>(input.get())
        .map_err(|error| Status::unknown(error.to_string()))?
        .unwrap_or_default();
    if request.ttl_ms < 0 || request.ttl_ms > (30 * 24 * 60 * 60 * 1000) {
        return Err(Status::unknown("invalid TTL"));
    }
    let ttl = Duration::from_millis(request.ttl_ms as u64);
    let key = &request.key;
    match method {
        "redis.get" => {
            let value = store
                .get_with_context(key, &context)
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"found": value.is_some(), "value": value.unwrap_or_default()}))
        }
        "redis.set" => {
            store
                .set_with_context(key, &request.value, ttl, &context)
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({}))
        }
        "redis.delete" => {
            store
                .delete_with_context(key, &context)
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({}))
        }
        "redis.increment" => {
            let value = store
                .increment_with_context(key, request.delta, ttl, &context)
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"value": value}))
        }
        "redis.quota.take" => {
            let (allowed, retry_after_ms) = store
                .take_quota_with_context(
                    key,
                    request.rate,
                    request.burst,
                    request.ban_seconds,
                    &request.operation_id,
                    &context,
                )
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"allowed": allowed, "retry_after_ms": retry_after_ms}))
        }
        "redis.compare-set" => {
            let updated = store
                .compare_and_swap_with_context(
                    key,
                    request.expected.as_deref(),
                    &request.value,
                    ttl,
                    &context,
                )
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"updated": updated}))
        }
        "redis.adaptive.observe" => {
            let (total, blocked, offenders) = store
                .adaptive_observe_with_context(
                    key,
                    request.epoch,
                    request.window_buckets,
                    request.blocked,
                    request.client_ip.as_deref(),
                    &context,
                )
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"total": total, "blocked": blocked, "offenders": offenders}))
        }
        "redis.adaptive.snapshot" => {
            let (total, blocked, offenders) = store
                .adaptive_snapshot_with_context(
                    key,
                    request.epoch,
                    request.window_buckets,
                    &context,
                )
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"total": total, "blocked": blocked, "offenders": offenders}))
        }
        "redis.adaptive.evaluate" => {
            let (total, blocked, offenders, rps, baseline, gear, attack_start, escalations) = store
                .adaptive_evaluate_with_context(
                    key,
                    request.epoch,
                    request.window_buckets,
                    request.cooldown_seconds,
                    request
                        .blocked_thresholds
                        .ok_or(Status::unknown("invalid adaptive evaluation parameters"))?,
                    request
                        .offender_thresholds
                        .ok_or(Status::unknown("invalid adaptive evaluation parameters"))?,
                    request
                        .blocked_ratio
                        .ok_or(Status::unknown("invalid adaptive evaluation parameters"))?,
                    request
                        .rps_multipliers
                        .ok_or(Status::unknown("invalid adaptive evaluation parameters"))?,
                    request.min_baseline_rps,
                    &context,
                )
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(
                json!({"total": total, "blocked": blocked, "offenders": offenders, "rps": rps,
                "baseline": baseline, "gear": gear, "attack_start": attack_start,
                "escalations": escalations}),
            )
        }
        "redis.status" => {
            store
                .ping_with_context(&context)
                .await
                .map_err(|error| status_with_context(error, &context))?;
            Ok(json!({"ready": true}))
        }
        _ => Err(Status::unimplemented("unknown Redis operation")),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("redis", "1.1.0");
    manifest.capabilities = vec!["storage.redis".into()];
    manifest.requirements = Some(json!({
        "module": "redis",
        "name": "Shared Redis State",
        "description": "Cluster-wide key-value caching, atomic counters and pub/sub broker",
        "provides": manifest.capabilities,
        "dependencies": [],
        "consumers": ["rate-limit", "challenge", "challenge-agear", "maintenance", "reputation", "rest-api"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        let url = std::env::var(&config.url_env)
            .ok()
            .filter(|url| !url.is_empty())
            .ok_or("Redis connection secret is missing")?;
        let store = Store::new_for_module(&url, &config.namespace)?;
        for method in OPERATIONS {
            let store = store.clone();
            host.handle_raw_with_context(method, move |context, input| {
                dispatch(store.clone(), method, input, context)
            })?;
        }
        let preflight_store = store.clone();
        let stop_store = store.clone();
        Ok(Hooks {
            preflight: Some(std::sync::Arc::new(move |host| {
                let store = preflight_store.clone();
                let context = host.context();
                Box::pin(async move {
                    tokio::select! {
                        biased;
                        () = context.cancelled() => Err(Status::cancelled("context canceled")),
                        result = tokio::time::timeout(Duration::from_secs(5), store.ping()) => {
                            match result {
                                Ok(result) => result.map_err(status),
                                Err(_) => Err(Status::deadline_exceeded("context deadline exceeded")),
                            }
                        },
                    }
                })
            })),
            stop: Some(std::sync::Arc::new(move |_| {
                let store = stop_store.clone();
                Box::pin(async move {
                    store.close();
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    }))
    .await
}
