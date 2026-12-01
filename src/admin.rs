use std::{
    collections::HashMap,
    fmt::Write,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{RawQuery, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use ring::digest::{Digest, SHA256, digest};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use waf::redis_state;

use crate::{
    challenge,
    config::{Config, Mode},
    events::{Filter, Store},
    ip_share, maintenance,
    rate_limit::RateLimiter,
    reputation,
    rule_bank::RuleBank,
};

#[derive(Clone)]
struct AdminState {
    token_digest: Digest,
    read_digest: Option<Digest>,
    callback_digest: Option<Digest>,
    request_body_timeout: Duration,
    limiter: Arc<RateLimiter>,
    events: Arc<Store>,
    mode: Mode,
    rules: Arc<RuleBank>,
    redis_state: Option<redis_state::Store>,
    reputation: Option<reputation::Admin>,
    shared_ips: Option<Arc<ip_share::Lists>>,
    ip_share_module: Option<Arc<ip_share::rpc::Peer>>,
    callback: Option<IdentityCallback>,
    maintenance: Option<Arc<maintenance::Maintenance>>,
    challenge: Option<Arc<challenge::Challenge>>,
    proxy_modules: Option<Arc<crate::modular_proxy::Clients>>,
    readiness: Arc<tokio::sync::Mutex<Option<CachedReadiness>>>,
}

const READINESS_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct CachedReadiness {
    checked_at: Instant,
    status: StatusCode,
    public_body: serde_json::Value,
    details_body: serde_json::Value,
}

impl CachedReadiness {
    fn response(&self) -> Response {
        (self.status, private_json(self.public_body.clone())).into_response()
    }

    fn details_response(&self) -> Response {
        (self.status, private_json(self.details_body.clone())).into_response()
    }
}

pub struct Services {
    pub limiter: Arc<RateLimiter>,
    pub events: Arc<Store>,
    pub rules: Arc<RuleBank>,
    pub redis_state: Option<redis_state::Store>,
    pub reputation: Option<reputation::Admin>,
    pub shared_ips: Option<Arc<ip_share::Lists>>,
    pub ip_share_module: Option<Arc<ip_share::rpc::Peer>>,
    pub maintenance: Option<Arc<maintenance::Maintenance>>,
    pub challenge: Option<Arc<challenge::Challenge>>,
    pub proxy_modules: Option<Arc<crate::modular_proxy::Clients>>,
}

#[derive(Clone)]
pub(crate) struct IdentityCallback {
    hours: i32,
}

pub(crate) fn callback_options(cfg: &Config) -> Result<Option<IdentityCallback>, &'static str> {
    if cfg.data_api.enabled {
        let read = std::env::var("WAF_READ_TOKEN")
            .ok()
            .filter(|token| !token.is_empty());
        let callback = std::env::var("WAF_CALLBACK_TOKEN")
            .ok()
            .filter(|token| !token.is_empty());
        if read
            .as_deref()
            .is_some_and(|token| !valid_admin_token(token) || token == cfg.data_api.token)
        {
            return Err("WAF_READ_TOKEN must be a separate token of at least 32 bytes");
        }
        if callback.as_deref().is_some_and(|token| {
            !valid_admin_token(token)
                || token == cfg.data_api.token
                || read.as_deref() == Some(token)
        }) {
            return Err("WAF_CALLBACK_TOKEN must be a separate token of at least 32 bytes");
        }
        if cfg.challenge.enabled() {
            let challenge_write = std::env::var("WAF_CHALLENGE_WRITE_TOKEN")
                .ok()
                .filter(|token| !token.is_empty());
            if challenge_write.as_deref().is_some_and(|token| {
                !valid_admin_token(token)
                    || token == cfg.data_api.token
                    || read.as_deref() == Some(token)
                    || callback.as_deref() == Some(token)
            }) {
                return Err(
                    "WAF_CHALLENGE_WRITE_TOKEN must be a separate token of at least 32 bytes",
                );
            }
        }
    }
    let hours = cfg.identity.link_trust_hours;
    if hours == 0 {
        return Ok(None);
    }
    if !(1..=720).contains(&hours)
        || !cfg.identity.enabled
        || !cfg.data_api.enabled
        || cfg.postgres.url.is_empty()
    {
        return Err(
            "identity.link_trust_hours requires identity, data_api, postgres and a duration of 1..720 hours",
        );
    }
    let token = std::env::var("WAF_CALLBACK_TOKEN").unwrap_or_default();
    if !valid_admin_token(&token) || token == cfg.data_api.token {
        return Err(
            "identity callback requires a separate WAF_CALLBACK_TOKEN of at least 32 bytes",
        );
    }
    Ok(Some(IdentityCallback { hours }))
}

fn valid_admin_token(token: &str) -> bool {
    token.len() >= 32
        && token.trim() == token
        && !token.bytes().any(|byte| byte.is_ascii_whitespace())
        && HeaderValue::from_str(token).is_ok()
}

pub fn router(cfg: &Config, services: Services) -> Router {
    let state = AdminState {
        token_digest: digest(&SHA256, cfg.data_api.token.as_bytes()),
        read_digest: std::env::var("WAF_READ_TOKEN")
            .ok()
            .filter(|token| !token.is_empty())
            .map(|token| digest(&SHA256, token.as_bytes())),
        callback_digest: std::env::var("WAF_CALLBACK_TOKEN")
            .ok()
            .filter(|token| !token.is_empty() && token != &cfg.data_api.token)
            .map(|token| digest(&SHA256, token.as_bytes())),
        request_body_timeout: Duration::from_secs(cfg.timeouts.request_body_seconds.max(1)),
        limiter: services.limiter,
        events: services.events,
        mode: cfg.mode,
        rules: services.rules,
        redis_state: services.redis_state,
        reputation: services.reputation,
        shared_ips: services.shared_ips,
        ip_share_module: services.ip_share_module,
        callback: cfg.identity_callback.clone(),
        maintenance: services.maintenance,
        challenge: services.challenge,
        proxy_modules: services.proxy_modules,
        readiness: Arc::new(tokio::sync::Mutex::new(None)),
    };
    Router::new()
        .route("/api/rate-limit", get(rate_limit))
        .route("/api/events", get(list_events))
        .route("/api/rules", get(rule_categories))
        .route("/api/rules/status", get(rule_status))
        .route("/api/runtime/status", get(runtime_status))
        .route("/api/migrations", get(migrations))
        .route("/api/history", get(history))
        .route("/api/top-ips", get(top_ips))
        .route("/api/ip-share", get(ip_share_status))
        .route("/api/bans", get(list_bans).post(add_ban).delete(remove_ban))
        .route("/api/stats", get(stats))
        .route("/api/maintenance", get(maintenance_state))
        .route("/api/challenge", get(challenge_status))
        .route("/api/challenge/sites", get(challenge_sites))
        .route("/api/defense", get(defense_status))
        .route("/api/readyz", get(readiness_details))
        .route("/metrics", get(metrics))
        .route("/internal/identity/link", post(link_identity))
        .route("/internal/maintenance", put(set_maintenance))
        .route("/internal/challenge/sites", put(set_challenge_site))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status": "ok"})) }),
        )
        .route("/readyz", get(ready))
        .method_not_allowed_fallback(|| async {
            api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        })
        .fallback(|| async { api_error(StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn(validate_path))
        .with_state(state)
}

async fn bounded_body(request: Request, limit: usize, timeout: Duration) -> Result<Bytes, ()> {
    tokio::time::timeout(timeout, to_bytes(request.into_body(), limit))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn validate_path(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if path.contains('%')
        || path.contains("//")
        || (path != "/" && path.ends_with('/'))
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid path");
    }
    next.run(request).await
}

async fn challenge_status(State(state): State<AdminState>) -> Response {
    match state.challenge.as_ref() {
        Some(challenge) => private_json(challenge.stats()),
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        ),
    }
}

async fn defense_status(State(state): State<AdminState>) -> Response {
    match state
        .challenge
        .as_ref()
        .and_then(|challenge| challenge.adaptive_status(state.events.database.as_deref()))
    {
        Some(status) => private_json(status),
        None => private_json(
            serde_json::json!({"enabled": false, "known_visitors_tracked": 0, "store_enabled": false, "store_errors_total": 0, "sites": []}),
        ),
    }
}

async fn challenge_sites(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    let Some(challenge) = &state.challenge else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        );
    };
    let sites: Vec<_> = url::form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes())
        .filter(|(name, _)| name == "site")
        .map(|(_, site)| site.into_owned())
        .take(65)
        .collect();
    if sites.len() > 64 || sites.iter().any(|site| !challenge::valid_site_id(site)) {
        return api_error(StatusCode::BAD_REQUEST, "invalid challenge sites");
    }
    match challenge.site_states(&sites).await {
        Ok(sites) => private_json(serde_json::json!({"sites":sites})),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge sites unavailable",
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeSiteUpdate {
    site: String,
    enabled: serde_json::Value,
}

async fn set_challenge_site(State(state): State<AdminState>, request: Request) -> Response {
    let Some(challenge) = &state.challenge else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "site ve enabled (true, false veya null) gerekli",
        )
    };
    let Ok(body) = bounded_body(request, 4096, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(update) = serde_json::from_slice::<ChallengeSiteUpdate>(&body) else {
        return invalid();
    };
    let enabled = update.enabled.as_bool();
    if !challenge::valid_site_id(&update.site) || (enabled.is_none() && !update.enabled.is_null()) {
        return invalid();
    }
    match challenge.set_site(&update.site, enabled).await {
        Ok(Some(site)) => private_json(serde_json::json!({"sites":{(update.site):site}})),
        Ok(None) | Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge site update unavailable",
        ),
    }
}

async fn maintenance_state(State(state): State<AdminState>) -> Response {
    match state.maintenance.as_ref().and_then(|store| store.state()) {
        Some(current) => private_json(current),
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        ),
    }
}

async fn set_maintenance(State(state): State<AdminState>, request: Request) -> Response {
    let Some(store) = state.maintenance.as_ref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "enabled ve pozitif version gerekli",
        )
    };
    let Ok(body) = bounded_body(request, 64 * 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(next) = serde_json::from_slice::<maintenance::State>(&body) else {
        return invalid();
    };
    if next.version == 0 {
        return invalid();
    }
    match store.set(next, None).await {
        Ok(()) => private_json(next),
        Err(maintenance::SetError::Stale) => {
            api_error(StatusCode::CONFLICT, "stale maintenance version")
        }
        Err(maintenance::SetError::Unavailable) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityLink {
    account_ref: String,
    #[serde(default)]
    old_ip: String,
    new_ip: String,
}

async fn link_identity(State(state): State<AdminState>, request: Request) -> Response {
    let Some(callback) = state.callback.as_ref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity linking is not enabled",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "account_ref and new_ip are required",
        )
    };
    let Ok(body) = bounded_body(request, 64 * 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(link) = serde_json::from_slice::<IdentityLink>(&body) else {
        return invalid();
    };
    if !(1..=128).contains(&link.account_ref.len())
        || !link
            .account_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return invalid();
    }
    let Some(new_ip) = public_address(&link.new_ip) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "new_ip must be a public IP address",
        );
    };
    let old_ip = public_address(&link.old_ip);
    if !link.old_ip.is_empty() && old_ip.is_none() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "old_ip must be a public IP address",
        );
    }
    let Some(database) = state.events.database.as_deref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity linking is not enabled",
        );
    };
    match database
        .vouch_for(&link.account_ref, old_ip, new_ip, callback.hours)
        .await
    {
        Ok(vouched) => private_json(serde_json::json!({"vouched": vouched})),
        Err(error) => {
            tracing::debug!(%error, "identity link write failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
        }
    }
}

fn public_address(text: &str) -> Option<IpAddr> {
    let ip = text.parse::<IpAddr>().ok()?.to_canonical();
    crate::client_ip::is_globally_routable(ip).then_some(ip)
}

async fn authorize(State(state): State<AdminState>, request: Request, next: Next) -> Response {
    let Some((supplied, legacy)) = credential(request.headers()) else {
        return api_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let supplied = digest(&SHA256, supplied);
    let data = bool::from(supplied.as_ref().ct_eq(state.token_digest.as_ref()));
    let read = !legacy
        && state
            .read_digest
            .as_ref()
            .is_some_and(|expected| bool::from(supplied.as_ref().ct_eq(expected.as_ref())));
    let callback = !legacy
        && state
            .callback_digest
            .as_ref()
            .is_some_and(|expected| bool::from(supplied.as_ref().ct_eq(expected.as_ref())));
    let challenge_write = !legacy
        && state
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.authorizes_write(&supplied));
    let allowed = match request.uri().path() {
        "/internal/challenge/sites" => {
            challenge_write
                || (callback
                    && !state
                        .challenge
                        .as_ref()
                        .is_some_and(|challenge| challenge.has_write_token()))
        }
        "/internal/maintenance" | "/internal/identity/link" => callback,
        "/api/bans" if matches!(*request.method(), Method::POST | Method::DELETE) => data,
        _ => data || read,
    };
    if allowed {
        next.run(request).await
    } else if data || read || callback || challenge_write {
        api_error(StatusCode::FORBIDDEN, "forbidden")
    } else {
        api_error(StatusCode::UNAUTHORIZED, "unauthorized")
    }
}

fn credential(headers: &HeaderMap) -> Option<(&[u8], bool)> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || headers.get_all("x-waf-token").iter().count() > 1
    {
        return None;
    }
    let (token, legacy) = if let Some(value) = headers.get(header::AUTHORIZATION) {
        let value = value.as_bytes();
        let token = if value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"Bearer "))
        {
            &value[7..]
        } else {
            value
        };
        (token, false)
    } else {
        (
            headers
                .get(HeaderName::from_static("x-waf-token"))?
                .as_bytes(),
            true,
        )
    };
    (!token.is_empty() && token.len() <= 4096 && !token.iter().any(u8::is_ascii_whitespace))
        .then_some((token, legacy))
}

async fn rate_limit(State(state): State<AdminState>) -> Response {
    private_json(state.limiter.status())
}

async fn ip_share_status(State(state): State<AdminState>) -> Response {
    if let Some(module) = &state.ip_share_module {
        return match module.status().await {
            Ok(status) => private_json(status),
            Err(_) => api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "ip-share modülü yanıt vermiyor",
            ),
        };
    }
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

async fn runtime_status(State(state): State<AdminState>) -> Response {
    private_json(serde_json::json!({
        "available": true, "persistent": false, "version": 0, "updated_at": null,
        "mode": state.mode, "challenge_enabled": state.challenge.is_some(),
        "rate_limit_enabled": state.limiter.status().enabled,
        "categories": state.rules.status().categories, "applied_version": 0,
    }))
}

async fn migrations(State(state): State<AdminState>) -> Response {
    let Some(database) = state.events.database.as_deref() else {
        return private_json(serde_json::json!({"enabled": false}));
    };
    match database.migration_summary().await {
        Ok(status) => private_json(serde_json::json!({"enabled": true, "status": status})),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "migration status unavailable",
        ),
    }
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
        "capabilities": {"database": database.is_some(), "reputation": state.reputation.is_some(), "challenge": state.challenge.is_some(), "maintenance": state.maintenance.is_some()},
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

async fn readiness_snapshot(state: &AdminState) -> Result<CachedReadiness, Response> {
    let Ok(mut readiness) = state.readiness.try_lock() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness check in progress",
        ));
    };
    if let Some(cached) = readiness
        .as_ref()
        .filter(|cached| cached.checked_at.elapsed() < READINESS_CACHE_TTL)
    {
        return Ok(cached.clone());
    }
    let (
        rate_ready,
        database,
        redis,
        reputation_ready,
        challenge_ready,
        shared_ips_ready,
        proxy_modules_ready,
    ) = tokio::join!(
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
        },
        async {
            match state.reputation.as_ref() {
                Some(reputation) if reputation.ready().await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        },
        async {
            match state.challenge.as_ref() {
                Some(challenge) if challenge.ready(None).await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        },
        async {
            if let Some(module) = &state.ip_share_module {
                match module.status().await {
                    Ok(status)
                        if state.mode != Mode::Block
                            || status["healthy"].as_bool() == Some(true) =>
                    {
                        "ok"
                    }
                    Ok(_) | Err(_) => "unavailable",
                }
            } else {
                match state.shared_ips.as_ref() {
                    Some(lists) if state.mode != Mode::Block || lists.healthy() => "ok",
                    Some(_) => "unavailable",
                    None => "disabled",
                }
            }
        },
        async {
            match state.proxy_modules.as_ref() {
                Some(modules) if modules.ready(state.mode).await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        }
    );
    let rate_degraded = state.limiter.status().fallback;
    let rules = state.rules.status();
    let rules_ready = rules.version != 0 && !rules.digest.is_empty();
    let maintenance = state
        .maintenance
        .as_ref()
        .map_or("disabled", |store| store.status());
    let ready = rate_ready
        && rules_ready
        && maintenance != "unavailable"
        && reputation_ready != "unavailable"
        && challenge_ready != "unavailable"
        && shared_ips_ready != "unavailable"
        && proxy_modules_ready != "unavailable";
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let cached = CachedReadiness {
        checked_at: Instant::now(),
        status,
        public_body: serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready,
        }),
        details_body: serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready,
            "checks": {
                "rules": if rules_ready { "ok" } else { "not_ready" },
                "database": database,
                "redis": redis,
                "maintenance": maintenance,
                "rate_limit": if rate_degraded { "degraded" } else if rate_ready { "ok" } else { "unavailable" },
                "reputation": reputation_ready,
                "challenge": challenge_ready,
                "ip_share": shared_ips_ready,
                "protection_modules": proxy_modules_ready,
            },
            "rules": {"version": rules.version, "digest": rules.digest},
        }),
    };
    *readiness = Some(cached.clone());
    Ok(cached)
}

async fn ready(State(state): State<AdminState>) -> Response {
    match readiness_snapshot(&state).await {
        Ok(snapshot) => snapshot.response(),
        Err(response) => response,
    }
}

async fn readiness_details(State(state): State<AdminState>) -> Response {
    match readiness_snapshot(&state).await {
        Ok(snapshot) => snapshot.details_response(),
        Err(response) => response,
    }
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
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    match store.list().await {
        Some(bans) => private_json(bans),
        None => api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable"),
    }
}

async fn add_ban(State(state): State<AdminState>, request: Request) -> Response {
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let body: Bytes = match bounded_body(request, 64 * 1024, state.request_body_timeout).await {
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
    if store.add(ip, reason, ban.hours).await {
        private_json(serde_json::json!({"status": "banned", "ip": ip}))
    } else {
        api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
    }
}

async fn remove_ban(State(state): State<AdminState>, RawQuery(query): RawQuery) -> Response {
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let ip = url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find_map(|(name, value)| (name == "ip").then_some(value))
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    let Some(ip) = ip else {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    };
    if store.remove(ip).await {
        private_json(serde_json::json!({"status": "unbanned", "ip": ip}))
    } else {
        api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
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
                .parse::<i64>()
                .ok()
                .filter(|value| *value >= 1)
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
