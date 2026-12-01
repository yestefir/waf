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

impl Default for Request {
    fn default() -> Self {
        Self {
            method: String::new(),
            uri: String::new(),
            _header: BTreeMap::new(),
            body: Vec::new(),
            _principal: String::new(),
        }
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a REST API provider request")
            }

            fn visit_unit<E>(self) -> Result<Request, E> {
                Ok(Request::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Box<RawValue>>()?;
                    if module::go_json_field_eq(&key, "method") {
                        decode_provider_string(value.as_ref(), &mut request.method)?;
                    } else if module::go_json_field_eq(&key, "uri") {
                        decode_provider_string(value.as_ref(), &mut request.uri)?;
                    } else if module::go_json_field_eq(&key, "principal") {
                        decode_provider_string(value.as_ref(), &mut request._principal)?;
                    } else if module::go_json_field_eq(&key, "body") {
                        if value.get() == "null" {
                            request.body.clear();
                        } else {
                            let encoded = serde_json::from_str::<String>(value.get())
                                .map_err(serde::de::Error::custom)?;
                            request.body = module::go_bytes::decode(&encoded)
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if module::go_json_field_eq(&key, "header") {
                        if value.get() == "null" {
                            request._header.clear();
                        } else {
                            let headers = serde_json::from_str::<
                                BTreeMap<String, Option<Vec<String>>>,
                            >(value.get())
                            .map_err(serde::de::Error::custom)?;
                            request._header.extend(headers);
                        }
                    } else {
                        let _ = serde_json::from_str::<IgnoredAny>(value.get())
                            .map_err(serde::de::Error::custom)?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

fn decode_provider_string<E>(value: &RawValue, target: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if value.get() != "null" {
        *target = serde_json::from_str(value.get()).map_err(E::custom)?;
    }
    Ok(())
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
    ip_share: Option<Client>,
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
    ("GET", "/v1/ip-share"),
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
        ("ip-share", "^1.0.0"),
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
          {"module":"ip-share","required":false,"version":"^1.0.0","active_when_missing":true,"fallback_behavior":"status_disabled","capabilities_used":["ipshare.status"],"description":"Optional IP-share status."}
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
                        ip_share: host.optional_service("ip-share")?,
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

async fn dispatch(
    backends: Arc<RwLock<Backends>>,
    timeout: Duration,
    identity_ttl: i64,
    context: module::CallContext,
    request: Request,
) -> Result<Response, Status> {
    if request.body.len() > 256 * 1024 {
        return Err(Status::unknown("request exceeds RPC body limit"));
    }
    let url = match url::Url::parse(&format!("http://localhost{}", request.uri)) {
        Ok(url) => url,
        Err(_) => return make_response(400, json!({"error":"invalid request uri"})),
    };
    let services = {
        backends
            .read()
            .map_err(|_| Status::internal("admin state unavailable"))?
            .clone()
    };
    let (status, body) = match (request.method.as_str(), url.path()) {
        ("GET", "/v1/auth/verify") => (200, json!({"authenticated":true,"api_version":"v1"})),
        ("GET", "/readyz") => {
            let mut checks = serde_json::Map::new();
            let mut ready = true;
            let mut rules = json!({"version":0,"digest":""});
            match services.rules.as_ref() {
                None => {
                    checks.insert("rules".into(), json!("not_configured"));
                    ready = false;
                }
                Some(client) => match client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "rules.status",
                        json!({}),
                        timeout,
                    )
                    .await
                {
                    Ok(state)
                        if state["version"].as_u64().unwrap_or(0) > 0
                            && state["digest"].as_str().is_some_and(|d| !d.is_empty()) =>
                    {
                        checks.insert("rules".into(), json!("ok"));
                        rules = json!({"version":state["version"],"digest":state["digest"]});
                    }
                    _ => {
                        checks.insert("rules".into(), json!("not_ready"));
                        ready = false;
                    }
                },
            }
            if let Some(client) = services.maintenance.as_ref() {
                if client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "maintenance.state",
                        json!({}),
                        timeout,
                    )
                    .await
                    .is_ok()
                {
                    checks.insert("maintenance".into(), json!("ok"));
                } else {
                    checks.insert("maintenance".into(), json!("unavailable"));
                    ready = false;
                }
            } else {
                checks.insert("maintenance".into(), json!("disabled"));
            }
            match services.postgres.as_ref() {
                None => {
                    checks.insert("database".into(), json!("disabled"));
                    false
                }
                Some(client) => {
                    let healthy = client
                        .call_with_context_timeout::<_, Value>(
                            &context,
                            "postgres.status",
                            json!({}),
                            timeout,
                        )
                        .await
                        .is_ok_and(|v| v["ready"].as_bool() == Some(true));
                    checks.insert(
                        "database".into(),
                        if healthy {
                            json!("ok")
                        } else {
                            json!("degraded")
                        },
                    );
                    healthy
                }
            };
            match services.rate.as_ref() {
                None => {
                    checks.insert("rate_limit".into(), json!("disabled"));
                    false
                }
                Some(client) => {
                    let healthy = client
                        .call_with_context_timeout::<_, Value>(
                            &context,
                            "rate-limit.status",
                            json!({}),
                            timeout,
                        )
                        .await
                        .is_ok_and(|v| v["fallback"].as_bool() != Some(true));
                    checks.insert(
                        "rate_limit".into(),
                        if healthy {
                            json!("ok")
                        } else {
                            json!("degraded")
                        },
                    );
                    healthy
                }
            };
            (
                if ready { 200 } else { 503 },
                json!({"status":if ready{"ready"}else{"not_ready"},"ready":ready,"checks":checks,"rules":rules}),
            )
        }
        ("GET", "/v1/stats") => {
            let requests = match optional_call(
                &context,
                services.postgres.as_ref(),
                "postgres.requests.stats",
                json!({}),
                timeout,
            )
            .await
            {
                Ok(value) => value.unwrap_or(json!(0)),
                Err(_) => return make_response(503, json!({"error":"event stats unavailable"})),
            };
            let events = match optional_call(
                &context,
                services.postgres.as_ref(),
                "postgres.events.stats",
                json!({}),
                timeout,
            )
            .await
            {
                Ok(value) => value.unwrap_or(json!({"total_events":0,"by_category":{}})),
                Err(_) => return make_response(503, json!({"error":"event stats unavailable"})),
            };
            let runtime = optional_call(
                &context,
                services.rules.as_ref(),
                "rules.runtime",
                json!({"mode":"block"}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({"mode":"block"}));
            let rate_limit = match services.rate.as_ref() {
                Some(client) => client
                    .call_with_context_timeout::<_, Box<RawValue>>(
                        &context,
                        "rate-limit.status",
                        json!({}),
                        timeout,
                    )
                    .await
                    .unwrap_or_else(|_| disabled_rate_status()),
                None => disabled_rate_status(),
            };
            let rules = match services.rules.as_ref() {
                Some(client) => client
                    .call_with_context_timeout::<_, Box<RawValue>>(
                        &context,
                        "rules.status",
                        json!({}),
                        timeout,
                    )
                    .await
                    .unwrap_or_else(|_| RawValue::from_string("{}".into()).unwrap()),
                None => RawValue::from_string("{}".into()).unwrap(),
            };
            let total_requests = counter_value(&requests);
            let total_events = counter_value(&events["total_events"]);
            let by_category = category_totals(&events["by_category"]);
            return make_serialized_response(
                200,
                &AdminStatsResponse {
                    capabilities: BTreeMap::from([
                        ("challenge".into(), services.challenge.is_some()),
                        ("database".into(), services.postgres.is_some()),
                        ("maintenance".into(), services.maintenance.is_some()),
                        ("reputation".into(), services.reputation.is_some()),
                    ]),
                    db: services.postgres.is_some(),
                    mode: runtime["mode"]
                        .as_str()
                        .filter(|mode| !mode.is_empty())
                        .unwrap_or("block")
                        .to_owned(),
                    rate_limit,
                    rules,
                    stats: AdminStatsTotals {
                        total_requests,
                        total_events,
                        by_category,
                    },
                },
            );
        }
        ("GET", "/v1/rules") => {
            let Some(client) = services.rules.as_ref() else {
                return make_response(503, json!({"error":"waf data unavailable"}));
            };
            match client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "rules.categories",
                    json!({}),
                    timeout,
                )
                .await
            {
                Ok(value) => return make_raw_response(200, value),
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            }
        }
        ("GET", "/v1/rules/status") => {
            let Some(client) = services.rules.as_ref() else {
                return make_response(503, json!({"error":"waf data unavailable"}));
            };
            match client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "rules.status",
                    json!({}),
                    timeout,
                )
                .await
            {
                Ok(value) => return make_raw_response(200, value),
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            }
        }
        ("GET", "/v1/runtime/status") => {
            let (mode, categories, applied_version) = match services.rules.as_ref() {
                None => ("block".to_owned(), json!({}), 0),
                Some(client) => {
                    let runtime = match client
                        .call_with_context_timeout::<_, Value>(
                            &context,
                            "rules.runtime",
                            json!({}),
                            timeout,
                        )
                        .await
                    {
                        Ok(value) => value,
                        Err(_) => {
                            return make_response(503, json!({"error":"waf data unavailable"}));
                        }
                    };
                    (
                        runtime["mode"].as_str().unwrap_or("").to_owned(),
                        runtime.get("categories").cloned().unwrap_or(Value::Null),
                        runtime["applied_version"].as_u64().unwrap_or(0),
                    )
                }
            };
            let challenge = optional_call(
                &context,
                services.challenge.as_ref(),
                "challenge.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let rate = optional_call(
                &context,
                services.rate.as_ref(),
                "rate-limit.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            (
                200,
                json!({"available":true,"persistent":false,"version":0,"updated_at":null,"mode":mode,"challenge_enabled":challenge["enabled"].as_bool().unwrap_or(false),"rate_limit_enabled":rate["enabled"].as_bool().unwrap_or(false),"categories":categories,"applied_version":applied_version}),
            )
        }
        ("GET", "/v1/rate-limit") => {
            let fallback = json!({"enabled":false,"configurable":false,"profiles":[],"skip_paths":[],"backend":"none","fallback":false,"redis_errors":0,"active_bans":[],"ban_scope":"observed_on_this_instance"});
            if let Some(client) = services.rate.as_ref() {
                if let Ok(value) = client
                    .call_with_context_timeout::<_, Box<RawValue>>(
                        &context,
                        "rate-limit.status",
                        json!({}),
                        timeout,
                    )
                    .await
                {
                    return make_raw_response(200, value);
                }
            }
            (200, fallback)
        }
        ("GET", "/v1/ip-share") => match services.ip_share.as_ref() {
            Some(client) => match client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "ipshare.status",
                    json!({}),
                    timeout,
                )
                .await
            {
                Ok(status) => (200, status),
                Err(_) => {
                    return make_response(503, json!({"error":"ip-share modülü yanıt vermiyor"}));
                }
            },
            None => (200, json!({"enabled":false})),
        },
        ("GET", "/v1/bans") => {
            return pass(
                &context,
                services.reputation.as_ref(),
                "reputation.bans.list",
                timeout,
                json!({"error":"reputation kapalı"}),
            )
            .await;
        }
        ("GET", "/v1/challenge") => {
            return pass(
                &context,
                services.challenge.as_ref(),
                "challenge.status",
                timeout,
                json!({"error":"challenge yapılandırılmamış"}),
            )
            .await;
        }
        ("GET", "/v1/maintenance") => {
            return pass(
                &context,
                services.maintenance.as_ref(),
                "maintenance.state",
                timeout,
                json!({"error":"maintenance state unavailable"}),
            )
            .await;
        }
        ("GET", "/v1/migrations") => match services.postgres.as_ref() {
            Some(client) => {
                let status = client
                    .call_with_context_timeout::<_, Box<RawValue>>(
                        &context,
                        "postgres.migrations",
                        json!({}),
                        timeout,
                    )
                    .await;
                let status = match status {
                    Ok(value) => value,
                    Err(_) => {
                        return make_response(503, json!({"error":"migration status unavailable"}));
                    }
                };
                let body = format!(r#"{{"enabled":true,"status":{}}}"#, status.get());
                let body = match RawValue::from_string(body) {
                    Ok(body) => body,
                    Err(_) => return Err(Status::internal("invalid migration status response")),
                };
                return make_raw_response(200, body);
            }
            None => (200, json!({"enabled":false})),
        },
        ("GET", "/v1/top-ips") | ("GET", "/v1/events") | ("GET", "/v1/history") => {
            let (rpc, input) = match url.path() {
                "/v1/top-ips" => {
                    let hours = match query_number(&url, "hours", 24, 1, 8760) {
                        Ok(v) => v,
                        Err(e) => return make_response(400, json!({"error":e})),
                    };
                    let limit = match query_number(&url, "limit", 20, 1, 200) {
                        Ok(v) => v,
                        Err(e) => return make_response(400, json!({"error":e})),
                    };
                    (
                        "postgres.events.top-ips",
                        json!({"hours":hours,"limit":limit}),
                    )
                }
                _ => {
                    let limit = match query_number(&url, "limit", 100, 1, 1000) {
                        Ok(v) => v,
                        Err(e) => return make_response(400, json!({"error":e})),
                    };
                    let before = match query_number(&url, "before_id", 0, 1, i64::MAX) {
                        Ok(v) => v,
                        Err(e) => return make_response(400, json!({"error":e})),
                    };
                    let ray = query_value_str(&url, "ray").trim().to_lowercase();
                    if !ray.is_empty()
                        && (ray.len() != 16 || !ray.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        return make_response(
                            400,
                            json!({"error":"ray must contain 16 hexadecimal characters"}),
                        );
                    }
                    (
                        "postgres.events.history",
                        json!({"site":query_value_str(&url,"site"),"category":query_value_str(&url,"category"),"severity":query_value_str(&url,"severity"),"ip":query_value_str(&url,"ip"),"ray":ray,"before_id":before,"limit":limit}),
                    )
                }
            };
            let Some(client) = services.postgres.as_ref() else {
                return make_response(200, json!([]));
            };
            let data = match client
                .call_with_context_timeout::<_, Box<RawValue>>(&context, rpc, input, timeout)
                .await
            {
                Ok(data) => data,
                Err(_) if url.path() == "/v1/top-ips" => {
                    return make_response(503, json!({"error":"waf data unavailable"}));
                }
                Err(_) => return make_response(503, json!({"error":"event history unavailable"})),
            };
            return make_raw_response(200, data);
        }
        ("POST", "/v1/bans") => {
            let Some(client) = services.reputation.as_ref() else {
                return make_response(503, json!({"error":"reputation kapalı"}));
            };
            let input = match strict_json(&request.body, &["ip", "reason", "hours"], &[]) {
                Ok(v) => v,
                Err(_) => return make_response(400, json!({"error":"ip gerekli"})),
            };
            if input.get("reason").is_some_and(|value| !value.is_string())
                || input
                    .get("hours")
                    .is_some_and(|value| value.as_i64().is_none())
            {
                return make_response(400, json!({"error":"ip gerekli"}));
            }
            let Some(raw_ip) = input.get("ip").and_then(Value::as_str) else {
                return make_response(400, json!({"error":"ip gerekli"}));
            };
            let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
                return make_response(400, json!({"error":"geçerli bir IP adresi gerekli"}));
            };
            let ip = ip.to_string();
            let hours = match input.get("hours") {
                None => 0,
                Some(v) => match v.as_i64() {
                    Some(n) => n,
                    None => {
                        return make_response(
                            400,
                            json!({"error":"süre 0 ile 8760 saat arasında olmalı"}),
                        );
                    }
                },
            };
            if !(0..=8760).contains(&hours) {
                return make_response(400, json!({"error":"süre 0 ile 8760 saat arasında olmalı"}));
            }
            let reason = input
                .get("reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty())
                .unwrap_or("manuel ban");
            if client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "reputation.bans.add",
                    json!({"ip":ip,"reason":reason,"hours":hours}),
                    timeout,
                )
                .await
                .is_err()
            {
                return make_response(503, json!({"error":"waf data unavailable"}));
            }
            (200, json!({"status":"banned","ip":ip}))
        }
        ("DELETE", "/v1/bans") => {
            let Some(client) = services.reputation.as_ref() else {
                return make_response(503, json!({"error":"reputation kapalı"}));
            };
            let Some(raw_ip) = url
                .query_pairs()
                .find(|(key, _)| key == "ip")
                .map(|(_, v)| v.into_owned())
            else {
                return make_response(400, json!({"error":"ip gerekli"}));
            };
            let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
                return make_response(400, json!({"error":"ip gerekli"}));
            };
            let ip = ip.to_string();
            if client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "reputation.bans.remove",
                    json!({"ip":ip}),
                    timeout,
                )
                .await
                .is_err()
            {
                return make_response(503, json!({"error":"waf data unavailable"}));
            }
            (200, json!({"status":"unbanned","ip":ip}))
        }
        ("GET", "/v1/defense") => match services.gear.as_ref() {
            Some(client) => {
                let state = match client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "challenge.status",
                        json!({}),
                        timeout,
                    )
                    .await
                {
                    Ok(state) => state,
                    Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
                };
                let sites = state["sites"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|site| {
                        let mut mapped = json!({
                            "site":site["site"].as_str().unwrap_or(""),
                            "level":site["gear"].as_str().unwrap_or(""),
                            "level_num":site["gear_num"].as_i64().unwrap_or(0),
                            "difficulty_floor":site["difficulty_floor"].as_i64().unwrap_or(0),
                            "window_requests":site["window_requests"].as_u64().unwrap_or(0),
                            "window_blocked":site["window_blocked"].as_u64().unwrap_or(0),
                            "window_offenders":site["window_offenders"].as_i64().unwrap_or(0),
                            "rps":site["rps"].as_f64().unwrap_or(0.0),
                            "baseline_rps":site["baseline_rps"].as_f64().unwrap_or(0.0),
                            "escalations_total":site["escalations_total"].as_u64().unwrap_or(0)
                        });
                        if let Some(value) = site["attack_since_unix"].as_i64().filter(|v| *v != 0)
                        {
                            mapped["attack_since_unix"] = json!(value);
                        }
                        if let Some(value) = site["last_reason"].as_str().filter(|v| !v.is_empty())
                        {
                            mapped["last_reason"] = json!(value);
                        }
                        mapped
                    })
                    .collect::<Vec<_>>();
                (
                    200,
                    json!({"enabled":true,"known_visitors_tracked":state["known_visitors_tracked"].as_i64().unwrap_or(0),"store_enabled":state["store_enabled"].as_bool().unwrap_or(false),"store_errors_total":state["store_errors_total"].as_u64().unwrap_or(0),"sites":sites}),
                )
            }
            None => (
                200,
                json!({"enabled":false,"known_visitors_tracked":0,"store_enabled":false,"store_errors_total":0,"sites":[]}),
            ),
        },
        ("GET", "/metrics") => {
            let requests = match optional_call(
                &context,
                services.postgres.as_ref(),
                "postgres.requests.stats",
                json!({}),
                timeout,
            )
            .await
            {
                Ok(requests) => requests,
                Err(_) => {
                    return make_response(503, json!({"error":"event stats unavailable"}));
                }
            }
            .unwrap_or(json!(0));
            let events = match optional_call(
                &context,
                services.postgres.as_ref(),
                "postgres.events.stats",
                json!({}),
                timeout,
            )
            .await
            {
                Ok(events) => events,
                Err(_) => {
                    return make_response(503, json!({"error":"event stats unavailable"}));
                }
            }
            .unwrap_or(json!({"total_events":0,"by_category":{}}));
            let writes = optional_call(
                &context,
                services.postgres.as_ref(),
                "postgres.write.stats",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let event_log = optional_call(
                &context,
                services.events.as_ref(),
                "events.write.stats",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let rules = optional_call(
                &context,
                services.rules.as_ref(),
                "rules.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let runtime = optional_call(
                &context,
                services.rules.as_ref(),
                "rules.runtime",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let rate = optional_call(
                &context,
                services.rate.as_ref(),
                "rate-limit.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or(json!({}));
            let mut body = format!(
                "# TYPE waf_requests_total counter\nwaf_requests_total {}\n# TYPE waf_events_total counter\nwaf_events_total {}\n# TYPE waf_event_log_dropped_total counter\nwaf_event_log_dropped_total {}\n# TYPE waf_event_log_write_errors_total counter\nwaf_event_log_write_errors_total {}\n# TYPE waf_db_written_total counter\nwaf_db_written_total {}\n# TYPE waf_db_dropped_total counter\nwaf_db_dropped_total {}\n# TYPE waf_db_write_errors_total counter\nwaf_db_write_errors_total {}\n# TYPE waf_db_request_write_errors_total counter\nwaf_db_request_write_errors_total {}\n# TYPE waf_db_request_dropped_total counter\nwaf_db_request_dropped_total {}\n",
                counter_value(&requests),
                counter_value(&events["total_events"]),
                counter_value(&event_log["log_dropped"]),
                counter_value(&event_log["log_write_errors"]),
                counter_value(&writes["db_written"]),
                counter_value(&writes["db_dropped"]),
                counter_value(&writes["db_write_errors"]),
                counter_value(&writes["db_request_write_errors"]),
                counter_value(&writes["db_request_dropped"])
            );
            if let Some(challenge) = optional_call(
                &context,
                services.challenge.as_ref(),
                "challenge.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            {
                body.push_str(&format!("# TYPE waf_challenge_storage_errors_total counter\nwaf_challenge_storage_errors_total {}\n# TYPE waf_challenge_pages_issued_total counter\nwaf_challenge_pages_issued_total {}\n# TYPE waf_challenge_verification_attempts_total counter\nwaf_challenge_verification_attempts_total {}\n# TYPE waf_challenge_verified_total counter\nwaf_challenge_verified_total {}\n# TYPE waf_challenge_rejected_total counter\n",challenge["storage_errors_total"].as_u64().unwrap_or(0),challenge["pages_issued_total"].as_u64().unwrap_or(0),challenge["verification_attempts_total"].as_u64().unwrap_or(0),challenge["verified_total"].as_u64().unwrap_or(0)));
                if let Some(rejected) = challenge["rejected_total"].as_object() {
                    for (reason, count) in rejected {
                        body.push_str(&format!(
                            "waf_challenge_rejected_total{{reason={reason:?}}} {}\n",
                            count.as_u64().unwrap_or(0)
                        ));
                    }
                }
                body.push_str(&format!("# TYPE waf_challenge_replay_entries gauge\nwaf_challenge_replay_entries {}\n# TYPE waf_challenge_replay_capacity gauge\nwaf_challenge_replay_capacity {}\n# TYPE waf_challenge_solve_duration_seconds histogram\n",challenge["replay_entries"].as_i64().unwrap_or(0),challenge["replay_capacity"].as_i64().unwrap_or(0)));
                if let Some(buckets) = challenge["solve_duration_buckets"].as_array() {
                    for bucket in buckets {
                        body.push_str(&format!(
                            "waf_challenge_solve_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                            go_g(bucket["le"].as_f64().unwrap_or(0.0)),
                            bucket["count"].as_u64().unwrap_or(0)
                        ));
                    }
                }
                body.push_str(&format!("waf_challenge_solve_duration_seconds_bucket{{le=\"+Inf\"}} {}\nwaf_challenge_solve_duration_seconds_sum {}\nwaf_challenge_solve_duration_seconds_count {}\n",challenge["solve_duration_count"].as_u64().unwrap_or(0),go_g(challenge["solve_duration_sum_seconds"].as_f64().unwrap_or(0.0)),challenge["solve_duration_count"].as_u64().unwrap_or(0)));
            }
            body.push_str(&format!(
                "# TYPE waf_rule_reload_attempts_total counter\nwaf_rule_reload_attempts_total {}\n# TYPE waf_rule_reload_successes_total counter\nwaf_rule_reload_successes_total {}\n# TYPE waf_rule_reload_failures_total counter\nwaf_rule_reload_failures_total {}\n# TYPE waf_rule_snapshot_version gauge\nwaf_rule_snapshot_version {}\n# TYPE waf_rule_persistent_version gauge\nwaf_rule_persistent_version {}\n# TYPE waf_rule_request_count gauge\nwaf_rule_request_count {}\n# TYPE waf_rule_response_count gauge\nwaf_rule_response_count {}\n# TYPE waf_runtime_applied_version gauge\nwaf_runtime_applied_version {}\n# TYPE waf_rate_limit_enabled gauge\nwaf_rate_limit_enabled {}\n# TYPE waf_rate_limit_configurable gauge\nwaf_rate_limit_configurable {}\n# TYPE waf_rate_limit_fallback gauge\nwaf_rate_limit_fallback {}\n# TYPE waf_rate_limit_redis_errors counter\nwaf_rate_limit_redis_errors {}\n",
                rules["reload_attempts"].as_u64().unwrap_or(0),
                rules["reload_successes"].as_u64().unwrap_or(0),
                rules["reload_failures"].as_u64().unwrap_or(0),
                rules["version"].as_u64().unwrap_or(0),
                rules["persistent_version"].as_u64().unwrap_or(0),
                rules["request_rules"].as_u64().unwrap_or(0),
                rules["response_rules"].as_u64().unwrap_or(0),
                runtime["applied_version"].as_u64().unwrap_or(0),
                i32::from(rate["enabled"].as_bool().unwrap_or(false)),
                i32::from(rate["configurable"].as_bool().unwrap_or(false)),
                i32::from(rate["fallback"].as_bool().unwrap_or(false)),
                rate["redis_errors"].as_u64().unwrap_or(0)
            ));
            if let Some(gear) = optional_call(
                &context,
                services.gear.as_ref(),
                "challenge.status",
                json!({}),
                timeout,
            )
            .await
            .ok()
            .flatten()
            {
                body.push_str(&format!("# TYPE waf_defense_known_visitors gauge\nwaf_defense_known_visitors {}\n# TYPE waf_defense_store_errors_total counter\nwaf_defense_store_errors_total {}\n# TYPE waf_defense_level gauge\n",gear["known_visitors_tracked"].as_i64().unwrap_or(0),gear["store_errors_total"].as_u64().unwrap_or(0)));
                if let Some(sites) = gear["sites"].as_array() {
                    for site in sites {
                        body.push_str(&format!(
                            "waf_defense_level{{site={:?}}} {}\n",
                            site["site"].as_str().unwrap_or(""),
                            site["gear_num"].as_i64().unwrap_or(0)
                        ));
                    }
                    body.push_str("# TYPE waf_defense_escalations_total counter\n");
                    for site in sites {
                        body.push_str(&format!(
                            "waf_defense_escalations_total{{site={:?}}} {}\n",
                            site["site"].as_str().unwrap_or(""),
                            site["escalations_total"].as_u64().unwrap_or(0)
                        ));
                    }
                }
            }
            body.push_str("# TYPE waf_events_by_category counter\n");
            for (category, count) in category_totals(&events["by_category"]) {
                body.push_str(&format!(
                    "waf_events_by_category{{category={category:?}}} {}\n",
                    count
                ));
            }
            return make_text_response(200, body);
        }
        ("GET", "/v1/challenge/sites") => {
            let sites = url
                .query_pairs()
                .filter(|(k, _)| k == "site")
                .map(|(_, v)| v.into_owned())
                .collect::<Vec<_>>();
            if sites.len() > 64 || sites.iter().any(|site| !valid_site(site)) {
                return make_response(400, json!({"error":"invalid site"}));
            }
            let Some(client) = services.challenge.as_ref() else {
                return make_response(503, json!({"error":"challenge yapılandırılmamış"}));
            };
            match client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "challenge.sites",
                    json!({"sites":sites}),
                    timeout,
                )
                .await
            {
                Ok(value) => return make_raw_response(200, value),
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            }
        }
        ("PUT", "/internal/challenge/sites") => {
            let Some(client) = services.challenge.as_ref() else {
                return make_response(503, json!({"error":"challenge yapılandırılmamış"}));
            };
            let input = match strict_json(&request.body, &["site", "enabled"], &["enabled"]) {
                Ok(v) => v,
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"site ve enabled (true, false veya null) gerekli"}),
                    );
                }
            };
            let site = input["site"]
                .as_str()
                .filter(|site| valid_site(site))
                .ok_or_else(|| Status::invalid_argument("invalid site"));
            let site = match site {
                Ok(site) => site,
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"site ve enabled (true, false veya null) gerekli"}),
                    );
                }
            };
            let enabled = input
                .get("enabled")
                .cloned()
                .filter(|value| value.is_null() || value.is_boolean());
            let Some(enabled) = enabled else {
                return make_response(400, json!({"error":"enabled true, false veya null olmalı"}));
            };
            match client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "challenge.site.set",
                    json!({"site":site,"enabled":enabled}),
                    timeout,
                )
                .await
            {
                Ok(value) => return make_raw_response(200, value),
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            }
        }
        ("PUT", "/internal/maintenance") => {
            let Some(client) = services.maintenance.as_ref() else {
                return make_response(503, json!({"error":"maintenance state unavailable"}));
            };
            let input = match strict_json(&request.body, &["enabled", "version"], &["enabled"]) {
                Ok(v) => v,
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"enabled ve pozitif version gerekli"}),
                    );
                }
            };
            if input["enabled"].as_bool().is_none() || input["version"].as_u64().unwrap_or(0) == 0 {
                return make_response(400, json!({"error":"enabled ve pozitif version gerekli"}));
            }
            let state = json!({"enabled":input["enabled"],"version":input["version"]});
            if let Err(error) = client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "maintenance.set",
                    state.clone(),
                    timeout,
                )
                .await
            {
                if error.message().contains("stale maintenance version") {
                    return make_response(409, json!({"error":"stale maintenance version"}));
                }
                return make_response(503, json!({"error":"maintenance state unavailable"}));
            }
            (200, state)
        }
        ("POST", "/internal/identity/link") => {
            if identity_ttl <= 0 {
                return make_response(503, json!({"error":"identity linking is not enabled"}));
            }
            let Some(client) = services.challenge.as_ref() else {
                return make_response(503, json!({"error":"identity linking is not enabled"}));
            };
            let input = match strict_json(&request.body, &["account_ref", "old_ip", "new_ip"], &[])
            {
                Ok(v) => v,
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"account_ref and new_ip are required"}),
                    );
                }
            };
            if ["account_ref", "old_ip", "new_ip"]
                .iter()
                .any(|field| input.get(*field).is_some_and(|value| !value.is_string()))
            {
                return make_response(400, json!({"error":"account_ref and new_ip are required"}));
            }
            let account = input["account_ref"]
                .as_str()
                .filter(|v| valid_account_ref(v))
                .ok_or_else(|| Status::invalid_argument("account_ref and new_ip are required"));
            let account = match account {
                Ok(value) => value,
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"account_ref and new_ip are required"}),
                    );
                }
            };
            let new_ip = input["new_ip"]
                .as_str()
                .filter(|v| is_public_ip(v))
                .ok_or_else(|| Status::invalid_argument("new_ip must be a public IP address"));
            let new_ip = match new_ip {
                Ok(value) => canonical_ip(value.parse().expect("validated public IP")),
                Err(_) => {
                    return make_response(
                        400,
                        json!({"error":"new_ip must be a public IP address"}),
                    );
                }
            };
            let raw_old_ip = input["old_ip"].as_str().unwrap_or("");
            if !raw_old_ip.is_empty() && !is_public_ip(raw_old_ip) {
                return make_response(400, json!({"error":"old_ip must be a public IP address"}));
            }
            let old_ip = if raw_old_ip.is_empty() {
                String::new()
            } else {
                canonical_ip(raw_old_ip.parse().expect("validated public IP"))
            };
            let result = client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "challenge.vouch",
                    json!({"old_ip":old_ip,"new_ip":new_ip,"ttl_seconds":identity_ttl}),
                    timeout,
                )
                .await;
            let result = match result {
                Ok(value) => value,
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            };
            let vouched = result["vouched"].as_bool().unwrap_or(false);
            if let Some(db) = services.postgres.as_ref() {
                if let Err(error) = db
                    .call_with_timeout::<_, Value>(
                        "postgres.identity.link",
                        json!({"account_ref":account,"old_ip":old_ip,"new_ip":new_ip,"vouched":vouched}),
                        Duration::from_secs(2),
                    )
                    .await
                {
                    tracing::warn!(%error, "admin: identity link kaydedilemedi");
                }
            }
            (200, json!({"vouched":vouched}))
        }
        _ => (404, json!({"error":"not found"})),
    };
    make_response(status, body)
}

fn make_response(status: u16, body: Value) -> Result<Response, Status> {
    make_serialized_response(status, &body)
}

fn make_serialized_response(status: u16, body: &impl Serialize) -> Result<Response, Status> {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".into(), vec!["application/json".into()]);
    let mut body = module::go_json_to_vec(body)
        .map_err(|_| Status::internal("admin response serialization failed"))?;
    body.push(b'\n');
    Ok(Response {
        status,
        header: headers,
        body,
    })
}

fn disabled_rate_status() -> Box<RawValue> {
    RawValue::from_string(
        r#"{"active_bans":[],"backend":"none","ban_scope":"observed_on_this_instance","configurable":false,"enabled":false,"fallback":false,"profiles":[],"redis_errors":0,"skip_paths":[]}"#.into(),
    )
    .expect("valid disabled rate-limit JSON")
}

fn counter_value(value: &Value) -> u64 {
    value.as_i64().unwrap_or(0).max(0) as u64
}

fn go_g(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0" } else { "0" }.into();
    }
    if !value.is_finite() {
        if value.is_nan() {
            return "NaN".into();
        }
        return match value.partial_cmp(&0.0) {
            Some(std::cmp::Ordering::Less) => "-Inf".into(),
            _ => "+Inf".into(),
        };
    }
    let scientific = format!("{value:.5e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent = exponent.parse::<i32>().unwrap_or(0);
    if exponent < -4 || exponent >= 6 {
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
    } else {
        let precision = (5 - exponent).max(0) as usize;
        let fixed = format!("{value:.precision$}");
        if fixed.contains('.') {
            fixed.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            fixed
        }
    }
}

fn category_totals(value: &Value) -> BTreeMap<String, u64> {
    value
        .as_object()
        .into_iter()
        .flat_map(|categories| categories.iter())
        .filter_map(|(category, count)| {
            count
                .as_i64()
                .filter(|count| *count >= 0)
                .map(|count| (category.clone(), count as u64))
        })
        .collect()
}

fn make_raw_response(status: u16, body: Box<RawValue>) -> Result<Response, Status> {
    let mut bytes = body.get().as_bytes().to_vec();
    bytes.push(b'\n');
    Ok(Response {
        status,
        header: BTreeMap::from([("Content-Type".into(), vec!["application/json".into()])]),
        body: bytes,
    })
}

fn make_text_response(status: u16, body: String) -> Result<Response, Status> {
    Ok(Response {
        status,
        header: BTreeMap::from([(
            "Content-Type".into(),
            vec!["text/plain; version=0.0.4".into()],
        )]),
        body: body.into_bytes(),
    })
}

async fn pass(
    context: &module::CallContext,
    client: Option<&Client>,
    method: &str,
    timeout: Duration,
    fallback: Value,
) -> Result<Response, Status> {
    let Some(client) = client else {
        if fallback.get("error").is_some() {
            return make_response(503, fallback);
        }
        return make_response(200, fallback);
    };
    match client
        .call_with_context_timeout::<_, Box<RawValue>>(context, method, json!({}), timeout)
        .await
    {
        Ok(value) => make_raw_response(200, value),
        Err(_) => {
            let message = if method == "maintenance.state" {
                "maintenance state unavailable"
            } else {
                "waf data unavailable"
            };
            make_response(503, json!({"error":message}))
        }
    }
}

async fn optional_call(
    context: &module::CallContext,
    client: Option<&Client>,
    method: &str,
    input: Value,
    timeout: Duration,
) -> Result<Option<Value>, Status> {
    let Some(client) = client else {
        return Ok(None);
    };
    client
        .call_with_context_timeout(context, method, input, timeout)
        .await
        .map(Some)
}

#[derive(Default)]
struct RawObject(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for RawObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawObjectVisitor;

        impl<'de> Visitor<'de> for RawObjectVisitor {
            type Value = RawObject;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value::<Box<RawValue>>()?));
                }
                Ok(RawObject(fields))
            }
        }

        deserializer.deserialize_map(RawObjectVisitor)
    }
}

fn strict_json(body: &[u8], fields: &[&str], null_fields: &[&str]) -> Result<Value, ()> {
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let object = RawObject::deserialize(&mut decoder).map_err(|_| ())?;
    decoder.end().map_err(|_| ())?;
    let mut value = serde_json::Map::new();
    for (key, raw) in object.0 {
        let field = fields
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .ok_or(())?;
        if raw.get() == "null" && !null_fields.contains(field) {
            continue;
        }
        value.insert(
            (*field).to_owned(),
            serde_json::from_str(raw.get()).map_err(|_| ())?,
        );
    }
    Ok(Value::Object(value))
}

fn canonical_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |v4| v4.to_string()),
        _ => ip.to_string(),
    }
}

fn valid_site(site: &str) -> bool {
    let Some(first) = site.bytes().next() else {
        return false;
    };
    site.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && site
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_account_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn is_public_ip(value: &str) -> bool {
    value
        .parse::<std::net::IpAddr>()
        .is_ok_and(crate::client_ip::is_globally_routable)
}

fn query_values(url: &url::Url) -> BTreeMap<String, Vec<String>> {
    let Some(query) = url.query() else {
        return BTreeMap::new();
    };
    if query.split('&').count() > 10_000 {
        return BTreeMap::new();
    }
    let mut values = BTreeMap::<String, Vec<String>>::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key.is_empty() {
            continue;
        }
        let (Some(key), Some(value)) = (query_unescape(key), query_unescape(value)) else {
            continue;
        };
        values.entry(key).or_default().push(value);
    }
    values
}

fn query_unescape(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                let digit = |byte| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                decoded.push((digit(high)? << 4) | digit(low)?);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

fn query_number(
    url: &url::Url,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, String> {
    let values = query_values(url);
    let Some(value) = values.get(key).and_then(|values| values.first()) else {
        return Ok(default);
    };
    if value.is_empty() {
        return Ok(default);
    }
    let number = value
        .parse::<i64>()
        .map_err(|_| format!("{key} must be between {min} and {max}"))?;
    if !(min..=max).contains(&number) {
        return Err(format!("{key} must be between {min} and {max}"));
    }
    Ok(number)
}

fn query_value_str(url: &url::Url, key: &str) -> String {
    query_values(url)
        .get(key)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}
