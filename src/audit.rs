use std::{
    error::Error,
    ffi::OsString,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::Deserialize;
use serde_json::json;
use waf::module::{self, Event, Hooks, Manifest};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(default, deserialize_with = "null_default")]
    prefix: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            prefix: String::new(),
        }
    }
}

fn null_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("audit", "1.1.0");
    manifest.capabilities = vec!["audit.stats".into()];
    manifest.subscriptions = vec!["request.blocked".into()];
    manifest.requirements = Some(json!({
        "module":"audit", "name":"Audit Observer", "provides":manifest.capabilities,
        "description":"Example module subscribing to blocked request security events for external audit feeds",
        "dependencies":[{"module":"events","version":"^1.0.0","required":false,
          "active_when_missing":true,"fallback_behavior":"idle_listener",
          "capabilities_used":["events.recent","events.stats"],
          "description":"Optional event stream ingestion."}],
        "subscribes":manifest.subscriptions,"consumers":["rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let blocked = Arc::new(AtomicU64::new(0));
        let stats = blocked.clone();
        host.handle("audit.stats", move |_| {
            let count = stats.load(Ordering::Relaxed);
            async move { Ok(json!({"blocked_notifications": count})) }
        })?;
        let count = blocked.clone();
        let start_prefix = config.prefix.clone();
        let event_prefix = config.prefix;
        Ok(Hooks {
            start: Some(Arc::new(move |_| {
                let prefix = start_prefix.clone();
                Box::pin(async move {
                    tracing::info!("{} module started", prefix);
                    Ok(())
                })
            })),
            event: Some(Arc::new(move |event: Event| {
                let count = count.clone();
                let prefix = event_prefix.clone();
                Box::pin(async move {
                    if event.name == "request.blocked" {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::info!("{}: {} from {}", prefix, event.name, event.source);
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
