use std::{error::Error, ffi::OsString, path::PathBuf, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tonic::Status;
use waf::module::{self, Client, Event as ModuleEvent, Hooks, Manifest};

use super::{Event, LogWriter, Store};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    log_file: String,
    call_timeout_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_file: "data/events.jsonl".into(),
            call_timeout_seconds: 5,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RecentRequest {
    limit: i64,
}

struct Runtime {
    store: RwLock<Option<Arc<Store>>>,
    writer: Mutex<Option<LogWriter>>,
    postgres: RwLock<Option<Client>>,
    timeout: Duration,
    stopped: RwLock<bool>,
    log_path: Option<PathBuf>,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("events", "1.1.0");
    manifest.description = "Security event ring, redacted event log and request statistics".into();
    manifest.capabilities = vec![
        "events.store".into(),
        "events.recent".into(),
        "events.stats".into(),
    ];
    manifest.optional.insert("postgres".into(), "^1.0.0".into());
    manifest.subscriptions = vec!["security.event".into()];
    manifest.requirements = Some(json!({
        "module":"events", "name":"Security Event Ring", "provides":manifest.capabilities,
        "dependencies":[{"module":"postgres","version":"^1.0.0","required":false,
            "active_when_missing":true,"fallback_behavior":"in_memory_ring_buffer",
            "capabilities_used":["postgres.events.add","postgres.requests.add"]}],
        "subscribes":manifest.subscriptions,"consumers":["audit","rest-api","proxy","rule-engine","challenge-agear"]
    }));
    module::run_with_args(manifest, args, |host| {
        let mut config: Config = module::load_config(host.directory())?;
        if config.call_timeout_seconds == 0 {
            config.call_timeout_seconds = 5;
        }
        if config.call_timeout_seconds > 60 {
            return Err("call_timeout_seconds must be 1..60".into());
        }
        let log_path = if config.log_file.is_empty() {
            None
        } else {
            let path = PathBuf::from(&config.log_file);
            let path = if path.is_absolute() {
                path
            } else {
                host.directory().join(path)
            };
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            Some(path)
        };
        let timeout = Duration::from_secs(config.call_timeout_seconds);
        let runtime = Arc::new(Runtime {
            store: RwLock::new(None),
            writer: Mutex::new(None),
            postgres: RwLock::new(None),
            timeout,
            stopped: RwLock::new(false),
            log_path,
        });

        for method in [
            "events.add",
            "events.count-request",
            "events.stats",
            "events.recent",
        ] {
            let runtime = runtime.clone();
            host.handle(method, move |input| {
                let runtime = runtime.clone();
                let method = method.to_owned();
                async move {
                    let _active = runtime.stopped.read().await;
                    if *_active {
                        return Err(Status::unavailable("event store is stopped"));
                    }
                    let store = runtime
                        .store
                        .read()
                        .await
                        .clone()
                        .ok_or_else(|| Status::unavailable("event store is starting"))?;
                    match method.as_str() {
                        "events.add" => {
                            let event: Event = serde_json::from_value(input)
                                .map_err(|_| Status::invalid_argument("invalid event"))?;
                            let event = store
                                .add_module_event(event)
                                .map_err(Status::invalid_argument)?;
                            archive_event(&runtime, &event).await;
                            Ok(json!({}))
                        }
                        "events.count-request" => {
                            store.count_module_request();
                            archive_request(&runtime).await;
                            Ok(json!({}))
                        }
                        "events.stats" => serde_json::to_value(store.stats())
                            .map_err(|_| Status::internal("event statistics unavailable")),
                        "events.recent" => {
                            let request: RecentRequest =
                                serde_json::from_value(input).map_err(|_| {
                                    Status::invalid_argument("invalid recent events request")
                                })?;
                            if !(1..=1000).contains(&request.limit) {
                                return Err(Status::invalid_argument(
                                    "limit must be between 1 and 1000",
                                ));
                            }
                            serde_json::to_value(store.recent(&super::Filter {
                                limit: request.limit as usize,
                                ..super::Filter::default()
                            }))
                            .map_err(|_| Status::internal("recent events unavailable"))
                        }
                        _ => Err(Status::unimplemented("event operation unavailable")),
                    }
                }
            })?;
        }

        let stopped = runtime.clone();
        let received = runtime.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let runtime = runtime.clone();
                Box::pin(async move {
                    let postgres = host.optional_service("postgres")?;
                    let (store, writer) = Store::open(runtime.log_path.as_deref(), None)
                        .await
                        .map_err(|error| Status::internal(error.to_string()))?;
                    *runtime.store.write().await = Some(Arc::new(store));
                    *runtime.writer.lock().await = writer;
                    *runtime.postgres.write().await = postgres;
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let runtime = stopped.clone();
                Box::pin(async move {
                    let mut stopped = runtime.stopped.write().await;
                    *stopped = true;
                    if let Some(writer) = runtime.writer.lock().await.take() {
                        writer.close().await;
                    }
                    Ok(())
                })
            })),
            event: Some(Arc::new(move |event: ModuleEvent| {
                let runtime = received.clone();
                Box::pin(async move {
                    if event.name != "security.event" {
                        return Ok(());
                    }
                    let _active = runtime.stopped.read().await;
                    if *_active {
                        return Err(Status::unavailable("event store is stopped"));
                    }
                    let store = runtime
                        .store
                        .read()
                        .await
                        .clone()
                        .ok_or_else(|| Status::unavailable("event store is starting"))?;
                    let event: Event = serde_json::from_value(event.data)
                        .map_err(|_| Status::invalid_argument("invalid security event"))?;
                    let event = store
                        .add_module_event(event)
                        .map_err(Status::invalid_argument)?;
                    archive_event(&runtime, &event).await;
                    Ok(())
                })
            })),
        })
    })
    .await
}

async fn archive_event(runtime: &Runtime, event: &Event) {
    if let Some(postgres) = runtime.postgres.read().await.clone() {
        let _ = postgres
            .call_with_timeout::<_, Value>(
                "postgres.events.add",
                json!({"event":event}),
                runtime.timeout,
            )
            .await;
    }
}

async fn archive_request(runtime: &Runtime) {
    if let Some(postgres) = runtime.postgres.read().await.clone() {
        let _ = postgres
            .call_with_timeout::<_, Value>("postgres.requests.add", json!({}), runtime.timeout)
            .await;
    }
}
