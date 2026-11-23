use std::{collections::HashMap, fmt::Write, net::IpAddr, sync::Arc};

use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{RawQuery, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use ring::digest::{Digest, SHA256, digest};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use waf::redis_state;

use crate::{
    config::{Config, Mode},
    events::{Filter, Store},
    ip_share,
    rate_limit::RateLimiter,
    reputation,
    rule_bank::RuleBank,
};

#[derive(Clone)]
struct AdminState {
    token_digest: Digest,
    limiter: Arc<RateLimiter>,
    events: Arc<Store>,
    mode: Mode,
    rules: Arc<RuleBank>,
    redis_state: Option<redis_state::Store>,
    reputation: Option<Arc<reputation::Store>>,
    shared_ips: Option<Arc<ip_share::Lists>>,
}

pub fn router(
    cfg: &Config,
    limiter: Arc<RateLimiter>,
    events: Arc<Store>,
    rules: Arc<RuleBank>,
    redis_state: Option<redis_state::Store>,
    reputation: Option<Arc<reputation::Store>>,
    shared_ips: Option<Arc<ip_share::Lists>>,
) -> Router {
    let state = AdminState {
        token_digest: digest(&SHA256, cfg.data_api.token.as_bytes()),
        limiter,
        events,
        mode: cfg.mode,
        rules,
        redis_state,
        reputation,
        shared_ips,
    };
    Router::new()
        .route("/api/rate-limit", get(rate_limit))
        .route("/api/events", get(list_events))
        .route("/api/rules", get(rule_categories))
        .route("/api/rules/status", get(rule_status))
        .route("/api/history", get(history))
        .route("/api/top-ips", get(top_ips))
        .route("/api/ip-share", get(ip_share_status))
        .route("/api/bans", get(list_bans).post(add_ban).delete(remove_ban))
        .route("/api/stats", get(stats))
        .route("/metrics", get(metrics))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status": "ok"})) }),
        )
        .route("/readyz", get(ready))
        .with_state(state)
}

async fn authorize(State(state): State<AdminState>, request: Request, next: Next) -> Response {
    let allowed = credential(request.headers()).is_some_and(|supplied| {
        let supplied = digest(&SHA256, supplied);
        bool::from(supplied.as_ref().ct_eq(state.token_digest.as_ref()))
    });
    if allowed {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response()
    }
}

fn credential(headers: &HeaderMap) -> Option<&[u8]> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || headers.get_all("x-waf-token").iter().count() > 1
    {
        return None;
    }
    headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes)
        .map(|value| value.strip_prefix(b"Bearer ").unwrap_or(value))
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(HeaderName::from_static("x-waf-token"))
                .map(HeaderValue::as_bytes)
        })
}

async fn rate_limit(State(state): State<AdminState>) -> Response {
    private_json(state.limiter.status())
}

async fn ip_share_status(State(state): State<AdminState>) -> Response {
    private_json(state.shared_ips.as_ref().map_or_else(
        || serde_json::json!({"enabled": false}),
        |lists| lists.status(),
    ))
}

async fn rule_categories(State(state): State<AdminState>) -> Response {
    private_json(state.rules.status().categories)
}

async fn rule_status(State(state): State<AdminState>) -> Response {
    private_json(state.rules.status())
}

async fn stats(State(state): State<AdminState>) -> Response {
    let database = state.events.database.as_deref();
    let Some(stats) = event_stats(&state).await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "event stats unavailable");
    };
    let (log_dropped, log_write_errors) = state.events.log_stats();
    let mut data = serde_json::json!({
        "stats": stats,
        "mode": state.mode,
        "db": database.is_some(),
        "capabilities": {"database": database.is_some(), "reputation": state.reputation.is_some(), "challenge": false, "maintenance": false},
        "rate_limit": state.limiter.status(),
        "rules": state.rules.status(),
        "log_dropped": log_dropped,
        "log_write_errors": log_write_errors,
    });
    if let Some(database) = database
        && let serde_json::Value::Object(fields) = serde_json::json!(database.write_stats())
    {
        data.as_object_mut()
            .expect("stats JSON object")
            .extend(fields);
    }
    private_json(data)
}

async fn event_stats(state: &AdminState) -> Option<crate::events::Stats> {
    match state.events.database.as_deref() {
        Some(database) => database.stats().await.ok(),
        None => Some(state.events.stats()),
    }
}

async fn ready(State(state): State<AdminState>) -> Response {
    let (rate_ready, database, redis) = tokio::join!(
        state.limiter.ready(),
        async {
            match state.events.database.as_deref() {
                Some(db) if db.ready().await => "ok",
                Some(_) => "degraded",
                None => "disabled",
            }
        },
        async {
            match state.redis_state.as_ref() {
                Some(store) if store.ping().await.is_ok() => "ok",
                Some(_) => "degraded",
                None => "disabled",
            }
        }
    );
    let rate_degraded = state.limiter.status().fallback;
    let rules = state.rules.status();
    let rules_ready = rules.version != 0 && !rules.digest.is_empty();
    let ready = rate_ready && rules_ready;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        private_json(serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready,
            "checks": {
                "rules": if rules_ready { "ok" } else { "not_ready" },
                "database": database,
                "redis": redis,
                "rate_limit": if rate_degraded { "degraded" } else if rate_ready { "ok" } else { "unavailable" },
            },
            "rules": {"version": rules.version, "digest": rules.digest},
        })),
    )
        .into_response()
}

async fn metrics(State(state): State<AdminState>) -> Response {
    fn metric(out: &mut String, name: &str, kind: &str, value: impl std::fmt::Display) {
        let _ = writeln!(out, "# TYPE {name} {kind}\n{name} {value}");
    }

    let Some(stats) = event_stats(&state).await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "event stats unavailable");
    };
    let rules = state.rules.status();
    let rate = state.limiter.status();
    let (dropped, write_errors) = state.events.log_stats();
    let mut out = String::new();
    metric(
        &mut out,
        "waf_requests_total",
        "counter",
        stats.total_requests,
    );
    metric(&mut out, "waf_events_total", "counter", stats.total_events);
    metric(
        &mut out,
        "waf_rule_reload_attempts_total",
        "counter",
        rules.reload_attempts,
    );
    metric(
        &mut out,
        "waf_rule_reload_successes_total",
        "counter",
        rules.reload_successes,
    );
    metric(
        &mut out,
        "waf_rule_reload_failures_total",
        "counter",
        rules.reload_failures,
    );
    metric(
        &mut out,
        "waf_rule_snapshot_version",
        "gauge",
        rules.version,
    );
    metric(
        &mut out,
        "waf_rule_persistent_version",
        "gauge",
        rules.persistent_version,
    );
    metric(
        &mut out,
        "waf_rule_request_count",
        "gauge",
        rules.request_rules,
    );
    metric(
        &mut out,
        "waf_rule_response_count",
        "gauge",
        rules.response_rules,
    );
    metric(
        &mut out,
        "waf_rate_limit_enabled",
        "gauge",
        u8::from(rate.enabled),
    );
    metric(
        &mut out,
        "waf_rate_limit_configurable",
        "gauge",
        u8::from(rate.configurable),
    );
    metric(
        &mut out,
        "waf_rate_limit_fallback",
        "gauge",
        u8::from(rate.fallback),
    );
    metric(
        &mut out,
        "waf_rate_limit_redis_errors",
        "counter",
        rate.redis_errors,
    );
    metric(&mut out, "waf_event_log_dropped_total", "counter", dropped);
    metric(
        &mut out,
        "waf_event_log_write_errors_total",
        "counter",
        write_errors,
    );
    if let Some(database) = state.events.database.as_deref() {
        let db = database.write_stats();
        for (name, count) in [
            ("waf_db_written_total", db.db_written),
            ("waf_db_dropped_total", db.db_dropped),
            ("waf_db_write_errors_total", db.db_write_errors),
            (
                "waf_db_request_write_errors_total",
                db.db_request_write_errors,
            ),
            ("waf_db_request_dropped_total", db.db_request_dropped),
        ] {
            metric(&mut out, name, "counter", count);
        }
    }
    out.push_str("# TYPE waf_events_by_category counter\n");
    for (category, count) in stats.by_category {
        let label = category
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let _ = writeln!(
            out,
            "waf_events_by_category{{category=\"{label}\"}} {count}"
        );
    }
    (
        [
            (header::CONTENT_TYPE, "text/plain; version=0.0.4"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        out,
    )
        .into_response()
}

async fn list_events(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    query_events(&state, query.as_deref(), false).await
}

async fn history(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    query_events(&state, query.as_deref(), true).await
}

async fn query_events(state: &AdminState, query: Option<&str>, history: bool) -> Response {
    let filter = match event_filter(query.unwrap_or_default()) {
        Ok(filter) => filter,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error),
    };
    match state.events.database.as_deref() {
        Some(database) => match database.history(&filter).await {
            Ok(events) => private_json(events),
            Err(_) if history => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "event history query failed",
            ),
            Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "event history unavailable"),
        },
        None => private_json(state.events.recent(&filter)),
    }
}

async fn top_ips(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    let query = query.as_deref().unwrap_or_default().as_bytes();
    let bounded = |key, default, max| {
        url::form_urlencoded::parse(query)
            .find_map(|(name, value)| (name == key).then_some(value))
            .filter(|value| !value.is_empty())
            .map_or(Some(default), |value| {
                value.parse::<i32>().ok().filter(|n| (1..=max).contains(n))
            })
    };
    let Some(hours) = bounded("hours", 24, 8760) else {
        return api_error(StatusCode::BAD_REQUEST, "hours must be between 1 and 8760");
    };
    let Some(limit) = bounded("limit", 20, 200) else {
        return api_error(StatusCode::BAD_REQUEST, "limit must be between 1 and 200");
    };
    let Some(database) = state.events.database.as_deref() else {
        return private_json(Vec::<serde_json::Value>::new());
    };
    match database.top_ips(hours, limit).await {
        Ok(rows) => private_json(rows),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "top ip query failed"),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BanRequest {
    ip: String,
    reason: String,
    hours: i32,
}

async fn list_bans(State(state): State<AdminState>) -> Response {
    let Some(store) = state.reputation.as_deref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    match store.list().await {
        Ok(bans) => private_json(bans),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable"),
    }
}

async fn add_ban(State(state): State<AdminState>, request: Request) -> Response {
    let Some(store) = state.reputation.as_deref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let body: Bytes = match to_bytes(request.into_body(), 64 * 1024).await {
        Ok(body) => body,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "ip gerekli"),
    };
    let Ok(ban) = serde_json::from_slice::<BanRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    };
    if ban.ip.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    }
    let Ok(ip) = ban.ip.trim().parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "geçerli bir IP adresi gerekli");
    };
    if !(0..=8760).contains(&ban.hours) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "süre 0 ile 8760 saat arasında olmalı",
        );
    }
    let reason = if ban.reason.is_empty() {
        "manuel ban"
    } else {
        &ban.reason
    };
    let ip = ip.to_canonical();
    match store.add(ip, reason, ban.hours).await {
        Ok(()) => private_json(serde_json::json!({"status": "banned", "ip": ip})),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable"),
    }
}

async fn remove_ban(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    let Some(store) = state.reputation.as_deref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let ip = url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find_map(|(name, value)| (name == "ip").then_some(value))
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    let Some(ip) = ip else {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    };
    match store.remove(ip).await {
        Ok(()) => private_json(serde_json::json!({"status": "unbanned", "ip": ip})),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable"),
    }
}

fn api_error(status: StatusCode, error: &'static str) -> Response {
    (status, private_json(serde_json::json!({"error": error}))).into_response()
}

fn event_filter(query: &str) -> Result<Filter, &'static str> {
    let mut values = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        values.entry(name).or_insert(value);
    }
    let get = |name| values.get(name).map_or("", |value| value.as_ref());
    let limit = match get("limit") {
        "" => 100,
        value => value
            .parse::<usize>()
            .ok()
            .filter(|value| (1..=1000).contains(value))
            .ok_or("limit must be between 1 and 1000")?,
    };
    let before_id = match get("before_id") {
        "" => None,
        value => Some(
            value
                .parse::<u64>()
                .ok()
                .filter(|value| (1..=i64::MAX as u64).contains(value))
                .ok_or("before_id must be between 1 and 9223372036854775807")?,
        ),
    };
    let ray = get("ray").trim();
    if !ray.is_empty() && (ray.len() != 16 || !ray.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return Err("ray must contain 16 hexadecimal characters");
    }
    Ok(Filter {
        limit,
        before_id,
        site: get("site").into(),
        category: get("category").into(),
        severity: get("severity").into(),
        ip: get("ip").into(),
        ray: ray.to_ascii_lowercase(),
    })
}

fn private_json(payload: impl serde::Serialize) -> Response {
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
