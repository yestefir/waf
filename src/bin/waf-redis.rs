use std::time::Duration;

use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Value, json};
use tonic::Status;
use waf::{
    module::{self, Hooks, Manifest},
    redis_state::{Error, Store},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    url_env: String,
    namespace: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    #[serde(deserialize_with = "null_default")]
    key: String,
    #[serde(deserialize_with = "null_default")]
    value: String,
    expected: Option<String>,
    #[serde(deserialize_with = "null_default")]
    delta: i64,
    #[serde(deserialize_with = "null_default")]
    ttl_ms: u64,
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

const OPERATIONS: [&str; 6] = [
    "redis.get",
    "redis.set",
    "redis.delete",
    "redis.increment",
    "redis.compare-set",
    "redis.status",
];

fn status(error: Error) -> Status {
    match error {
        Error::Invalid(message) => Status::invalid_argument(message),
        Error::Busy => Status::resource_exhausted(error.to_string()),
        Error::Timeout => Status::deadline_exceeded(error.to_string()),
        Error::Redis(_) => Status::unavailable(error.to_string()),
    }
}

async fn dispatch(store: Store, method: &str, input: Value) -> Result<Value, Status> {
    let request: Request = serde_json::from_value::<Option<Request>>(input)
        .map_err(|_| Status::invalid_argument("invalid Redis request"))?
        .unwrap_or_default();
    let ttl = Duration::from_millis(request.ttl_ms);
    if ttl > Duration::from_secs(30 * 24 * 60 * 60) {
        return Err(Status::invalid_argument("invalid TTL"));
    }
    let key = &request.key;
    match method {
        "redis.get" => {
            let value = store.get(key).await.map_err(status)?;
            Ok(json!({"found": value.is_some(), "value": value.unwrap_or_default()}))
        }
        "redis.set" => {
            store.set(key, &request.value, ttl).await.map_err(status)?;
            Ok(json!({}))
        }
        "redis.delete" => {
            store.delete(key).await.map_err(status)?;
            Ok(json!({}))
        }
        "redis.increment" => {
            let value = store
                .increment(key, request.delta, ttl)
                .await
                .map_err(status)?;
            Ok(json!({"value": value}))
        }
        "redis.compare-set" => {
            let updated = store
                .compare_and_swap(key, request.expected.as_deref(), &request.value, ttl)
                .await
                .map_err(status)?;
            Ok(json!({"updated": updated}))
        }
        "redis.status" => {
            store.ping().await.map_err(status)?;
            Ok(json!({"ready": true}))
        }
        _ => Err(Status::unimplemented("unknown Redis operation")),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("redis", "1.0.0");
    manifest.capabilities = vec!["storage.redis".into()];
    manifest.requirements = Some(json!({
        "module": "redis",
        "name": "Shared Redis State",
        "description": "Cluster-wide key-value caching, atomic counters and pub/sub broker",
        "provides": manifest.capabilities,
        "dependencies": [],
        "consumers": ["rate-limit", "challenge", "maintenance", "reputation", "rest-api"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        let url = std::env::var(&config.url_env)
            .ok()
            .filter(|url| !url.is_empty())
            .ok_or("Redis connection secret is missing")?;
        let store = Store::new(&url, &config.namespace, Duration::from_secs(5))?;
        for method in OPERATIONS {
            let store = store.clone();
            host.handle(method, move |input| dispatch(store.clone(), method, input))?;
        }
        Ok(Hooks {
            start: Some(std::sync::Arc::new(move |_| {
                let store = store.clone();
                Box::pin(async move { store.ping().await.map_err(status) })
            })),
            ..Hooks::default()
        })
    }))
    .await
}
