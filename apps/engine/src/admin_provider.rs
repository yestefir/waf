use std::{
    collections::BTreeMap,
    error::Error,
    ffi::OsString,
    sync::{Arc, RwLock},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use tonic::Status;
use waf::module::{self, Client, Hooks, Manifest, Peer};

mod wire;
use wire::*;
mod replies;
use replies::*;
mod dispatch;
use dispatch::*;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    identity_link_ttl_seconds: i64,
    call_timeout_seconds: i64,
}

#[derive(Serialize)]
struct AdminStatsTotals {
    total_requests: u64,
    total_events: u64,
    by_category: BTreeMap<String, u64>,
}

#[derive(Serialize)]
struct AdminStatsResponse {
    capabilities: BTreeMap<String, bool>,
    db: bool,
    mode: String,
    rate_limit: Box<RawValue>,
    rules: Box<RawValue>,
    stats: AdminStatsTotals,
}

#[derive(Clone, Serialize)]
struct Endpoint {
    method: &'static str,
    path: &'static str,
}

#[derive(Serialize)]
struct Registration {
    peer: Peer,
    endpoints: Vec<Endpoint>,
}

struct Request {
    method: String,
    uri: String,
    _header: BTreeMap<String, Option<Vec<String>>>,
    body: Vec<u8>,
    _principal: String,
}

#[derive(Serialize)]
struct Response {
    status: u16,
    header: BTreeMap<String, Vec<String>>,
    #[serde(with = "module::go_bytes", skip_serializing_if = "Vec::is_empty")]
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct Backends {
    postgres: Option<Client>,
    events: Option<Client>,
    reputation: Option<Client>,
    rules: Option<Client>,
    rate: Option<Client>,
    challenge: Option<Client>,
    gear: Option<Client>,
    maintenance: Option<Client>,
}

const ENDPOINTS: &[(&str, &str)] = &[
    ("GET", "/readyz"),
    ("GET", "/v1/auth/verify"),
    ("GET", "/v1/stats"),
    ("GET", "/v1/events"),
    ("GET", "/v1/history"),
    ("GET", "/v1/top-ips"),
    ("GET", "/v1/rules"),
    ("GET", "/v1/rules/status"),
    ("GET", "/v1/runtime/status"),
    ("GET", "/v1/bans"),
    ("POST", "/v1/bans"),
    ("DELETE", "/v1/bans"),
    ("GET", "/v1/challenge"),
    ("GET", "/v1/challenge/sites"),
    ("PUT", "/internal/challenge/sites"),
    ("GET", "/v1/rate-limit"),
    ("GET", "/v1/defense"),
    ("GET", "/v1/migrations"),
    ("GET", "/v1/maintenance"),
    ("PUT", "/internal/maintenance"),
    ("POST", "/internal/identity/link"),
    ("GET", "/metrics"),
];

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("admin", "1.0.0");
    manifest.description = "REST management API served from the modular WAF".into();
    manifest.requires.insert("rest-api".into(), "^1.0.0".into());
    for (id, version) in [
        ("postgres", "^1.0.0"),
        ("events", "^1.1.0"),
        ("reputation", "^1.0.0"),
        ("rule-engine", "^1.1.0"),
        ("rate-limit", "^1.2.0"),
        ("challenge", "^1.3.0"),
        ("challenge-agear", "^1.1.0"),
        ("maintenance", "^1.2.0"),
    ] {
        manifest.optional.insert(id.into(), version.into());
    }
    manifest.capabilities.push("rest-api.handle".into());
    manifest.requirements = Some(json!({
        "module":"admin", "name":"Management API provider",
        "description":"Serves the WAF management REST endpoints (stats, events, bans, rules, maintenance, metrics) through rest-api, reading and writing only via module RPC.",
        "provides":["rest-api.handle"],
        "dependencies":[
          {"module":"rest-api","required":true,"version":"^1.0.0","capabilities_used":["rest-api.register"],"description":"Owns HTTP and authorisation; this module is only a provider."},
          {"module":"postgres","required":false,"version":"^1.0.0","active_when_missing":true,"fallback_behavior":"empty_history","capabilities_used":["postgres.events.history","postgres.events.top-ips","postgres.events.stats","postgres.requests.stats","postgres.write-stats","postgres.migrations","postgres.identity.link"],"description":"Events, request totals, write statistics and migrations. Without it history endpoints return empty lists and totals are zero."},
          {"module":"events","required":false,"version":"^1.1.0","active_when_missing":true,"fallback_behavior":"no_event_log_stats","capabilities_used":["events.write-stats"],"description":"Event ring and JSONL write statistics."},
          {"module":"reputation","required":false,"version":"^1.0.0","active_when_missing":true,"fallback_behavior":"bans_unavailable","capabilities_used":["reputation.bans.list","reputation.bans.add","reputation.bans.remove"],"description":"Ban management; 503 when missing."},
          {"module":"rule-engine","required":false,"version":"^1.1.0","active_when_missing":true,"fallback_behavior":"rules_unavailable","capabilities_used":["rules.status","rules.categories","rules.runtime"],"description":"Rule and runtime status; readiness is false without it."},
          {"module":"rate-limit","required":false,"version":"^1.2.0","active_when_missing":true,"fallback_behavior":"rate_limit_disabled","capabilities_used":["rate-limit.status"],"description":"Rate limiter status."},
          {"module":"challenge","required":false,"version":"^1.3.0","active_when_missing":true,"fallback_behavior":"challenge_unavailable","capabilities_used":["challenge.status","challenge.vouch","challenge.sites","challenge.site.set"],"description":"Challenge status, per-site switches and identity vouching."},
          {"module":"challenge-agear","required":false,"version":"^1.1.0","active_when_missing":true,"fallback_behavior":"defense_disabled","capabilities_used":["challenge.status"],"description":"Adaptive defense status."},
          {"module":"maintenance","required":false,"version":"^1.2.0","active_when_missing":true,"fallback_behavior":"maintenance_unavailable","capabilities_used":["maintenance.state","maintenance.set"],"description":"Maintenance mode state."},
        ],
        "consumers":["rest-api"]
    }));
    module::run_with_args(manifest, args, |host| {
        let mut config: Config = module::load_config(host.directory())?;
        if !(0..=604800).contains(&config.identity_link_ttl_seconds) {
            return Err("identity_link_ttl_seconds must be 0..604800".into());
        }
        if config.call_timeout_seconds == 0 {
            config.call_timeout_seconds = 5;
        }
        if !(1..=60).contains(&config.call_timeout_seconds) {
            return Err("call_timeout_seconds must be 1..60".into());
        }
        let timeout = Duration::from_secs(config.call_timeout_seconds as u64);
        let identity_ttl = config.identity_link_ttl_seconds;
        let backends = Arc::new(RwLock::new(Backends::default()));
        let handler_backends = backends.clone();
        host.handle_raw_with_context_presence(
            "rest-api.handle",
            move |context, raw, payload_present| {
                let backends = handler_backends.clone();
                async move {
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    let request = serde_json::from_str::<Request>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    dispatch(backends, timeout, identity_ttl, context, request).await
                }
            },
        )?;
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let backends = backends.clone();
                Box::pin(async move {
                    let services = Backends {
                        postgres: host.optional_service("postgres")?,
                        events: host.optional_service("events")?,
                        reputation: host.optional_service("reputation")?,
                        rules: host.optional_service("rule-engine")?,
                        rate: host.optional_service("rate-limit")?,
                        challenge: host.optional_service("challenge")?,
                        gear: host.optional_service("challenge-agear")?,
                        maintenance: host.optional_service("maintenance")?,
                    };
                    *backends
                        .write()
                        .map_err(|_| Status::internal("admin state unavailable"))? = services;
                    let registration = Registration {
                        peer: host.self_peer()?,
                        endpoints: ENDPOINTS
                            .iter()
                            .map(|(method, path)| Endpoint { method, path })
                            .collect(),
                    };
                    host.service("rest-api")?
                        .call_with_timeout::<_, Value>("rest-api.register", registration, timeout)
                        .await?;
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

#[derive(Default)]
struct RawObject(Vec<(String, Box<RawValue>)>);
