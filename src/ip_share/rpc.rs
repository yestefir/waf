mod reporter;

use std::{error::Error, ffi::OsString, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};
use tonic::Status;
use waf::{
    modruntime::parse_duration,
    module::{self, Client, Hooks, Manifest, ModuleStatus},
};

use crate::{config::Mode, reputation};

use super::{Config, Lists, ShareMode, push};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    mode: ShareMode,
    timeout: String,
    pull_interval: String,
    push_interval: String,
    batch_size: usize,
    ban_weight: i32,
    trust_weight: i32,
    trust_min_age: String,
    trust_min_clean: i64,
    trust_scan_interval: String,
    trust_refresh: String,
    offender_weight: i32,
    offender_window: String,
    offender_min_events: i64,
    offender_min_days: i64,
    offender_scan_interval: String,
    offender_resend: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: ShareMode::Monitor,
            timeout: "5s".into(),
            pull_interval: "30s".into(),
            push_interval: "30s".into(),
            batch_size: 500,
            ban_weight: 40,
            trust_weight: 60,
            trust_min_age: "72h".into(),
            trust_min_clean: 50,
            trust_scan_interval: "1h".into(),
            trust_refresh: "24h".into(),
            offender_weight: 30,
            offender_window: "168h".into(),
            offender_min_events: 200,
            offender_min_days: 2,
            offender_scan_interval: "10m".into(),
            offender_resend: "24h".into(),
        }
    }
}

struct Policy {
    interval: Duration,
    batch_size: usize,
    ban_weight: i32,
    trust_weight: i32,
    trust_min_age: time::Duration,
    trust_min_clean: i64,
    trust_scan: time::Duration,
    trust_refresh: time::Duration,
    offender_weight: i32,
    offender_window_hours: u64,
    offender_min_events: i64,
    offender_min_days: i64,
    offender_scan: time::Duration,
    offender_resend: time::Duration,
}

impl Settings {
    fn configure(&self) -> Result<(Option<Arc<Lists>>, Option<Policy>), Box<dyn Error>> {
        let key = std::env::var("WAF_SERVICE_API_KEY").unwrap_or_default();
        let key = key.trim();
        if key.is_empty() {
            return Ok((None, None));
        }
        if !(32..=1024).contains(&key.len()) || key.contains(['\r', '\n']) {
            return Err("ip-share: api_key must contain 32..1024 characters".into());
        }
        let (_, timeout) = duration(&self.timeout, 1)?;
        if timeout > Duration::from_secs(60) {
            return Err("ip-share: timeout must be between 1s and 1m".into());
        }
        let (_, pull) = duration(&self.pull_interval, 1)?;
        let push_interval = duration(&self.push_interval, 1)?.1;
        let lists = Lists::open_with_timing(
            &Config {
                mode: self.mode,
                ..Config::default()
            },
            timeout,
            pull,
        )?;
        if !(1..=1000).contains(&self.batch_size) {
            return Err("ip-share: batch_size must be between 1 and 1000".into());
        }
        if !(1..=100).contains(&self.ban_weight) || !(1..=100).contains(&self.trust_weight) {
            return Err("ip-share: ban_weight and trust_weight must be between 1 and 100".into());
        }
        if self.trust_min_clean < 1
            || duration(&self.trust_min_age, 3600).is_err()
            || duration(&self.trust_scan_interval, 60).is_err()
            || duration(&self.trust_refresh, 3600).is_err()
        {
            return Err("ip-share: invalid trusted visitor policy".into());
        }
        let (offender_window_hours, offender_scan, offender_resend) = if self.offender_weight < 0
            || self.offender_weight > 100
        {
            return Err("ip-share: offender_weight must be between 0 and 100".into());
        } else if self.offender_weight > 0 {
            if self.offender_min_events < 1
                || self.offender_min_days < 1
                || duration(&self.offender_window, 3600).is_err()
                || duration(&self.offender_scan_interval, 60).is_err()
                || duration(&self.offender_resend, 3600).is_err()
            {
                return Err("ip-share: invalid offender policy".into());
            }
            (
                duration(&self.offender_window, 3600)?.1.as_secs() / 3600,
                duration(&self.offender_scan_interval, 60)?.0,
                duration(&self.offender_resend, 3600)?.0,
            )
        } else {
            (
                168,
                time::Duration::seconds(600),
                time::Duration::seconds(86400),
            )
        };
        Ok((
            lists,
            Some(Policy {
                interval: push_interval,
                batch_size: self.batch_size,
                ban_weight: self.ban_weight,
                trust_weight: self.trust_weight,
                trust_min_age: duration(&self.trust_min_age, 3600)?.0,
                trust_min_clean: self.trust_min_clean,
                trust_scan: duration(&self.trust_scan_interval, 60)?.0,
                trust_refresh: duration(&self.trust_refresh, 3600)?.0,
                offender_weight: self.offender_weight,
                offender_window_hours,
                offender_min_events: self.offender_min_events,
                offender_min_days: self.offender_min_days,
                offender_scan,
                offender_resend,
            }),
        ))
    }
}

fn duration(input: &str, minimum: u64) -> Result<(time::Duration, Duration), Box<dyn Error>> {
    let std = parse_duration(input)
        .filter(|duration| duration.as_secs() >= minimum)
        .ok_or("invalid IP share interval")?;
    Ok((time::Duration::try_from(std)?, std))
}

#[derive(Deserialize, Serialize)]
pub struct Inspection {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub attacker: bool,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub mode: ShareMode,
}

struct RawFields(Vec<(String, Box<serde_json::value::RawValue>)>);

impl<'de> Deserialize<'de> for RawFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldsVisitor;

        impl<'de> serde::de::Visitor<'de> for FieldsVisitor {
            type Value = RawFields;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value()?));
                }
                Ok(RawFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

fn decode_client_ip(raw: &serde_json::value::RawValue) -> Result<String, Status> {
    if raw.get().trim() == "null" {
        return Ok(String::new());
    }

    let fields: RawFields =
        serde_json::from_str(raw.get()).map_err(|_| Status::unknown("invalid IP share request"))?;
    let mut client_ip = String::new();
    for (key, value) in fields.0 {
        if key.eq_ignore_ascii_case("client_ip") && value.get().trim() != "null" {
            client_ip = serde_json::from_str(value.get())
                .map_err(|_| Status::unknown("invalid IP share request"))?;
        }
    }
    Ok(client_ip)
}

struct Service {
    mode: ShareMode,
    lists: Option<Arc<Lists>>,
    push: push::Status,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Service {
    fn inspect(&self, ip: Option<IpAddr>) -> Inspection {
        let mut result = Inspection {
            allowed: true,
            status: None,
            reason: None,
            attacker: false,
            trusted: false,
            mode: self.mode,
        };
        if let (Some(lists), Some(ip)) = (&self.lists, ip) {
            let ip = ip.to_canonical();
            if let Some(mode) = lists.attacker(ip, Mode::Block) {
                result.attacker = true;
                result.reason = Some("ip-share:attacker".into());
                if mode == Mode::Block {
                    result.allowed = false;
                    result.status = Some(403);
                }
            } else {
                result.trusted = lists.trusted.load().ips.contains(&ip);
            }
        }
        result
    }

    fn status(&self) -> Value {
        let mut status = self.lists.as_ref().map_or_else(
            || json!({"enabled": false, "mode": self.mode, "attackers": 0, "trusted": 0, "matched": 0, "blocked": 0,
                "pull": {"last_ok": 0, "last_error": 0, "failures": 0}}),
            |lists| lists.status(),
        );
        status["push"] = self.push.module_json();
        status
    }
}

#[derive(Clone)]
pub struct Peer {
    client: Client,
    timeout: Duration,
}

impl Peer {
    pub fn new(client: Client, timeout: Duration) -> Self {
        Self { client, timeout }
    }

    pub async fn inspect(&self, site: &str, ip: IpAddr) -> Result<Inspection, Status> {
        self.client
            .call_with_timeout(
                "ipshare.inspect",
                json!({"site": site, "client_ip": ip}),
                self.timeout,
            )
            .await
    }

    pub async fn status(&self) -> Result<Value, Status> {
        self.client
            .call_with_timeout("ipshare.status", (), self.timeout)
            .await
    }

    pub async fn ready(&self) -> bool {
        self.client
            .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
            .await
            .is_ok_and(|status| status.ready)
    }
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("ip-share", "1.0.0");
    manifest.description = "Shared IP lists and sequenced evidence reporting".into();
    manifest.capabilities = vec!["ipshare.inspect".into(), "ipshare.status".into()];
    for id in ["postgres", "reputation"] {
        manifest.optional.insert(id.into(), "^1.0.0".into());
    }
    manifest.requirements = Some(json!({
        "module": "ip-share", "name": "IP Share", "provides": manifest.capabilities,
        "dependencies": [
            {"module": "reputation", "version": "^1.0.0", "required": false, "active_when_missing": true,
             "fallback_behavior": "no_attacker_reports", "capabilities_used": ["reputation.bans.list"]},
            {"module": "postgres", "version": "^1.0.0", "required": false, "active_when_missing": true,
             "fallback_behavior": "no_visitor_reports", "capabilities_used": ["postgres.visitors.load-page", "postgres.events.offenders"]},
        ], "consumers": ["proxy", "rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let cfg: Settings = module::load_config(host.directory())?;
        let (lists, policy) = cfg.configure()?;
        let state = Arc::new(Service {
            mode: cfg.mode,
            lists,
            push: push::Status::default(),
            tasks: Mutex::default(),
        });
        let inspect = state.clone();
        host.handle_raw("ipshare.inspect", move |raw| {
            let inspect = inspect.clone();
            async move { Ok(inspect.inspect(decode_client_ip(&raw)?.parse().ok())) }
        })?;
        let service = state.clone();
        host.handle("ipshare.status", move |_| {
            let service = service.clone();
            async move { Ok(service.status()) }
        })?;
        let policy = policy.map(Arc::new);
        let path: PathBuf = host.directory().join("state.json");
        let starting = state.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let (service, policy, path) = (starting.clone(), policy.clone(), path.clone());
                Box::pin(async move {
                    let Some(lists) = &service.lists else {
                        return Ok(());
                    };
                    let pull = lists.clone();
                    let cancel = host.context();
                    let mut tasks = service.tasks.lock().await;
                    if cancel.is_cancelled() {
                        return Err(Status::unavailable("IP share stopping"));
                    }
                    let pusher = if let Some(policy) = policy {
                        let reputation = host.optional_service("reputation")?.map(|client| {
                            reputation::rpc::Peer::new(client, Duration::from_secs(2))
                        });
                        let postgres = host.optional_service("postgres")?;
                        Some(
                            reporter::Reporter::new(
                                path,
                                lists.clone(),
                                policy,
                                reputation,
                                postgres,
                            )
                            .map_err(|error| Status::failed_precondition(error.to_string()))?,
                        )
                    } else {
                        None
                    };
                    let initial_pull = pull.clone();
                    let initial_stop = cancel.clone();
                    tasks.push(tokio::spawn(async move {
                        let (_send, stop) = watch::channel(false);
                        tokio::select! {
                            () = initial_stop.cancelled() => {}
                            () = initial_pull.run(stop) => {}
                        }
                    }));
                    if let Some(pusher) = pusher {
                        let worker = service.clone();
                        let stop = cancel.clone();
                        tasks.push(tokio::spawn(
                            async move { pusher.run(&worker.push, stop).await },
                        ));
                    }
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let service = state.clone();
                Box::pin(async move {
                    let tasks = std::mem::take(&mut *service.tasks.lock().await);
                    for task in tasks {
                        task.await
                            .map_err(|_| Status::internal("IP share task failed"))?;
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
