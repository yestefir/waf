use std::{
    collections::HashMap,
    fmt::Write,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{RawQuery, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use ring::{
    digest::{SHA256, digest},
    hmac,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use waf::redis_state;

use crate::{
    challenge,
    config::{Config, Mode},
    events::{Filter, Store},
    maintenance,
    rate_limit::RateLimiter,
    reputation,
    rule_bank::RuleBank,
};

mod auth;
pub(crate) use auth::callback_options;
use auth::*;
mod status;
use status::*;
mod queries;
use queries::*;
mod controls;
use controls::*;
mod config;
use config::*;

/// Nonces of signed requests already seen, kept across settings changes.
pub type ReplayNonces = Arc<Mutex<HashMap<String, Instant>>>;

#[derive(Clone)]
struct AdminState {
    access_key: String,
    signing_key: Arc<hmac::Key>,
    replay_nonces: ReplayNonces,
    signed_body_limit: usize,
    request_body_timeout: Duration,
    limiter: Arc<RateLimiter>,
    events: Arc<Store>,
    mode: Mode,
    rules: Arc<RuleBank>,
    redis_state: Option<redis_state::Store>,
    reputation: Option<reputation::Admin>,
    callback: Option<IdentityCallback>,
    maintenance: Option<Arc<maintenance::Maintenance>>,
    challenge: Option<Arc<challenge::Challenge>>,
    proxy_modules: Option<Arc<crate::modular_proxy::Clients>>,
    managed: Option<Arc<crate::managed::Manager>>,
    site_tls: Arc<crate::site_tls::Runtime>,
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

pub struct Services {
    pub limiter: Arc<RateLimiter>,
    pub events: Arc<Store>,
    pub rules: Arc<RuleBank>,
    pub redis_state: Option<redis_state::Store>,
    pub reputation: Option<reputation::Admin>,
    pub maintenance: Option<Arc<maintenance::Maintenance>>,
    pub challenge: Option<Arc<challenge::Challenge>>,
    pub proxy_modules: Option<Arc<crate::modular_proxy::Clients>>,
    pub managed: Option<Arc<crate::managed::Manager>>,
    pub replay_nonces: ReplayNonces,
    pub site_tls: Arc<crate::site_tls::Runtime>,
}

#[derive(Clone)]
pub(crate) struct IdentityCallback {
    hours: i32,
}

pub fn router(cfg: &Config, services: Services) -> Router {
    let state = AdminState {
        access_key: cfg.data_api.access_key.clone(),
        signing_key: Arc::new(hmac::Key::new(
            hmac::HMAC_SHA256,
            cfg.data_api.secret_key.as_bytes(),
        )),
        replay_nonces: services.replay_nonces,
        signed_body_limit: cfg.limits.max_body_bytes.min(usize::MAX as u64) as usize,
        request_body_timeout: Duration::from_secs(cfg.timeouts.request_body_seconds.max(1)),
        limiter: services.limiter,
        events: services.events,
        mode: cfg.mode,
        rules: services.rules,
        redis_state: services.redis_state,
        reputation: services.reputation,
        callback: cfg.identity_callback.clone(),
        maintenance: services.maintenance,
        challenge: services.challenge,
        proxy_modules: services.proxy_modules,
        managed: services.managed,
        site_tls: services.site_tls,
        readiness: Arc::new(tokio::sync::Mutex::new(None)),
    };
    Router::new()
        .route("/v1/auth/verify", get(auth_verify))
        .route("/v1/rate-limit", get(rate_limit))
        .route("/v1/events", get(list_events))
        .route("/v1/rules", get(rule_categories))
        .route("/v1/rules/status", get(rule_status))
        .route("/v1/runtime/status", get(runtime_status))
        .route("/v1/migrations", get(migrations))
        .route("/v1/history", get(history))
        .route("/v1/top-ips", get(top_ips))
        .route("/v1/bans", get(list_bans).post(add_ban).delete(remove_ban))
        .route("/v1/stats", get(stats))
        .route("/v1/maintenance", get(maintenance_state))
        .route("/v1/challenge", get(challenge_status))
        .route("/v1/challenge/sites", get(challenge_sites))
        .route("/v1/defense", get(defense_status))
        .route("/v1/readyz", get(readiness_details))
        .route("/metrics", get(metrics))
        .route("/internal/identity/link", post(link_identity))
        .route("/internal/maintenance", put(set_maintenance))
        .route("/internal/challenge/sites", put(set_challenge_site))
        .route("/v1/config", get(get_config))
        .route("/v1/config/tls", get(get_tls_status))
        .route("/v1/config/revisions", get(get_revisions))
        .route("/v1/config/revision", get(get_revision))
        .route("/v1/config/pages", get(get_pages))
        .route("/v1/config/page", get(get_page))
        .route(
            "/internal/config/page",
            put(put_page).delete(delete_page),
        )
        .route("/internal/config/validate", post(check_config))
        .route(
            "/internal/config/draft",
            put(put_draft).delete(delete_draft),
        )
        .route("/internal/config/publish", post(publish_draft))
        .route("/internal/config/rollback", post(rollback))
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status": "ok"})) }),
        )
        .route("/readyz", get(ready))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeSiteUpdate {
    site: String,
    enabled: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct MaintenanceUpdate {
    site: Option<String>,
    enabled: bool,
    version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityLink {
    account_ref: String,
    #[serde(default)]
    old_ip: String,
    new_ip: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BanRequest {
    ip: String,
    reason: String,
    hours: i32,
}

fn api_error(status: StatusCode, error: &'static str) -> Response {
    (status, private_json(serde_json::json!({"error": error}))).into_response()
}

fn private_json(payload: impl serde::Serialize) -> Response {
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
