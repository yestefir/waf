use std::{error::Error, ffi::OsString, path::PathBuf, sync::Arc};

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::{json, value::RawValue};
use tokio::sync::{Mutex, RwLock};
use tonic::Status;
use waf::module::{self, Event as ModuleEvent, Hooks, Manifest};

use super::{Event, LogWriter, Store};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    log_file: Option<String>,
}

#[derive(Default)]
struct RecentRequest {
    limit: i64,
}

impl<'de> Deserialize<'de> for RecentRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RecentRequestVisitor;

        impl<'de> serde::de::Visitor<'de> for RecentRequestVisitor {
            type Value = RecentRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a recent events request")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RecentRequest::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut request = RecentRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "limit") {
                        if let Some(value) = map.next_value::<Option<i64>>()? {
                            request.limit = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RecentRequestVisitor)
    }
}

struct Runtime {
    store: RwLock<Option<Arc<Store>>>,
    writer: Mutex<Option<LogWriter>>,
    stopped: RwLock<bool>,
    log_path: Option<PathBuf>,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("events", "1.1.0");
    manifest.description = "Security event ring, redacted event log and request statistics".into();
    manifest.capabilities = vec!["events.store".into(), "events.write-stats".into()];
    manifest.subscriptions = vec!["security.event".into()];
    manifest.requirements = Some(json!({
        "module":"events", "name":"Security Event Ring",
        "description":"In-memory ring buffer, redacted JSON event log and live security statistics",
        "provides":["events.store","events.recent","events.stats","events.write-stats"],
        "dependencies":[{"module":"postgres","required":false,"version":"^1.0.0",
            "active_when_missing":true,"fallback_behavior":"in_memory_ring_buffer",
            "capabilities_used":["storage.postgres"],
            "description":"Optional relational database archiving. When missing, uses circular memory ring buffer and local files."}],
        "subscribes":["security.event","request.blocked"],
        "consumers":["audit","rest-api","proxy","rule-engine","challenge-agear"]
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let log_file = config.log_file.as_deref().unwrap_or_default();
        let log_path = if log_file.is_empty() {
            None
        } else {
            let path = PathBuf::from(log_file);
            let path = if path.is_absolute() {
                path
            } else {
                host.directory().join(path)
            };
            if let Some(parent) = path.parent() {
                create_log_parent(parent)?;
            }
            Some(path)
        };
        let runtime = Arc::new(Runtime {
            store: RwLock::new(None),
            writer: Mutex::new(None),
            stopped: RwLock::new(false),
            log_path,
        });

        for method in [
            "events.add",
            "events.count-request",
            "events.stats",
            "events.write.stats",
            "events.recent",
        ] {
            let runtime = runtime.clone();
            host.handle_raw_with_presence(method, move |input: Box<RawValue>, payload_present| {
                let runtime = runtime.clone();
                let method = method.to_owned();
                async move {
                    let _active = runtime.stopped.read().await;
                    if *_active {
                        return Err(Status::unknown("event store is stopped"));
                    }
                    let store = runtime
                        .store
                        .read()
                        .await
                        .clone()
                        .ok_or_else(|| Status::unavailable("event store is starting"))?;
                    match method.as_str() {
                        "events.add" => {
                            if !payload_present {
                                return Err(Status::unknown("unexpected end of JSON input"));
                            }
                            let event: Event = serde_json::from_str(input.get())
                                .map_err(|error| Status::unknown(error.to_string()))?;
                            store.add_module_event(event).map_err(Status::unknown)?;
                            Ok(json!({}))
                        }
                        "events.count-request" => {
                            store.count_module_request();
                            Ok(json!({}))
                        }
                        "events.stats" => serde_json::to_value(store.stats())
                            .map_err(|_| Status::internal("event statistics unavailable")),
                        "events.write.stats" => {
                            let (log_dropped, log_write_errors) = store.log_stats();
                            Ok(json!({"log_dropped":log_dropped,"log_write_errors":log_write_errors}))
                        }
                        "events.recent" => {
                            if !payload_present {
                                return Err(Status::unknown("unexpected end of JSON input"));
                            }
                            let request: RecentRequest = serde_json::from_str(input.get())
                                .map_err(|error| Status::unknown(error.to_string()))?;
                            if !(1..=1000).contains(&request.limit) {
                                return Err(Status::unknown("limit must be between 1 and 1000"));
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
            preflight: Some(Arc::new(move |_| {
                let runtime = runtime.clone();
                Box::pin(async move {
                    let (store, writer) = Store::open(runtime.log_path.as_deref(), None)
                        .await
                        .map_err(|error| Status::internal(error.to_string()))?;
                    *runtime.store.write().await = Some(Arc::new(store));
                    *runtime.writer.lock().await = writer;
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
                        return Err(Status::unknown("event store is stopped"));
                    }
                    let store = runtime
                        .store
                        .read()
                        .await
                        .clone()
                        .ok_or_else(|| Status::unavailable("event store is starting"))?;
                    let event: Event = serde_json::from_str(event.data.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    store.add_module_event(event).map_err(Status::unknown)?;
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

fn create_log_parent(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}
