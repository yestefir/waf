use std::{
    collections::HashMap,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicUsize},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version, header},
    response::{IntoResponse, Response},
};
use bytes::BytesMut;
use futures_util::{Stream, StreamExt, stream};
use ipnet::IpNet;
use reqwest::Url;
use tokio::{sync::Semaphore, time::timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::warn;
use waf::identity;

use crate::{
    body_inspect, challenge,
    client_ip::{Resolver, contains},
    config::{Config, Limits, Mode, Site, normalize_host},
    crawler,
    events::{Audit, Store},
    ingress::Peer,
    inspection_memory::InspectionMemory,
    ip_share, maintenance,
    modular_proxy::{self, Admission, Clients, Inspection, SamplePhase},
    nextjs,
    path_policy::{InspectionPaths, ShieldViolation},
    rate_limit::{Limit, RateDecision, RateLimiter},
    reputation,
    request_spool::Budget as RequestSpoolBudget,
    rule_bank::RuleBank,
    rules::{Exclusion, Rule, RuleSet, Scope},
    upstream::{self, SendError, Upstreams},
    visitors,
    websocket::{self, Handshake},
};

struct SiteRuntime {
    site: Site,
    permits: Arc<Semaphore>,
    modular_active: Arc<AtomicUsize>,
}

pub struct AppState {
    sites: Vec<SiteRuntime>,
    client_ips: Resolver,
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
    block_empty_user_agent: bool,
    limits: Limits,
    inspection_timeout: Duration,
    inspection_memory: InspectionMemory,
    request_spool: RequestSpoolBudget,
    upstream_timeout: Duration,
    read_seconds: Option<u64>,
    ingress_tls: bool,
    upstreams: Arc<Upstreams>,
    limiter: Arc<RateLimiter>,
    rules: Arc<RuleBank>,
    mode: Mode,
    categories: HashMap<String, bool>,
    exclusions: Vec<Exclusion>,
    paths: InspectionPaths,
    trusted_domains: Vec<String>,
    tunnels: TaskTracker,
    events: Arc<Store>,
    reputation: Option<Arc<reputation::Store>>,
    shared_ips: Option<Arc<ip_share::Lists>>,
    crawler: Option<Arc<crawler::Verifier>>,
    identity: Option<Arc<identity::Service>>,
    visitor_history: Option<Arc<visitors::History>>,
    maintenance: Option<Arc<maintenance::Maintenance>>,
    challenge: Option<Arc<challenge::Challenge>>,
    modules: Option<Arc<Clients>>,
}

impl AppState {
    pub fn new(
        cfg: &Config,
        sites: Vec<Site>,
        rules: Arc<RuleBank>,
        limiter: Arc<RateLimiter>,
        tunnels: TaskTracker,
        upstreams: Arc<Upstreams>,
        events: Arc<Store>,
    ) -> Self {
        let sites = sites
            .into_iter()
            .map(|site| SiteRuntime {
                permits: Arc::new(Semaphore::new(
                    site.max_concurrent_requests
                        .unwrap_or(cfg.limits.max_concurrent_requests),
                )),
                modular_active: Arc::default(),
                site,
            })
            .collect();
        Self {
            sites,
            client_ips: Resolver::new(&cfg.trusted_proxies, &cfg.cloudflare_proxies),
            allow: cfg.ip_filter.allow.clone(),
            block: cfg.ip_filter.block.clone(),
            block_empty_user_agent: cfg.ip_filter.block_empty_user_agent,
            limits: cfg.limits.clone(),
            inspection_timeout: Duration::from_secs(cfg.timeouts.request_body_seconds.max(1)),
            inspection_memory: InspectionMemory::new(cfg.limits.max_inspection_memory_bytes),
            request_spool: RequestSpoolBudget::new(cfg.limits.max_request_spool_bytes),
            upstream_timeout: Duration::from_secs(cfg.timeouts.upstream_seconds.max(1)),
            read_seconds: cfg.timeouts.read_seconds,
            ingress_tls: cfg.tls.enabled,
            upstreams,
            limiter,
            rules,
            mode: cfg.mode,
            categories: cfg.rules.clone(),
            exclusions: cfg.exclusions.clone(),
            paths: cfg.paths.clone(),
            trusted_domains: cfg
                .trusted_domains
                .iter()
                .map(|value| value.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|value| !value.is_empty())
                .collect(),
            tunnels,
            events,
            reputation: None,
            shared_ips: None,
            crawler: None,
            identity: None,
            visitor_history: None,
            maintenance: None,
            challenge: None,
            modules: None,
        }
    }

    pub fn with_modules(mut self, clients: Option<Arc<Clients>>) -> Self {
        self.modules = clients;
        self
    }

    pub fn with_identity(
        mut self,
        identity: Option<Arc<identity::Service>>,
        history: Option<Arc<visitors::History>>,
    ) -> Self {
        self.identity = identity;
        self.visitor_history = history;
        self
    }

    pub fn with_maintenance(mut self, maintenance: Option<Arc<maintenance::Maintenance>>) -> Self {
        self.maintenance = maintenance;
        self
    }

    pub fn with_challenge(mut self, challenge: Option<Arc<challenge::Challenge>>) -> Self {
        self.challenge = challenge;
        self
    }

    async fn verified_seo_bot(&self, headers: &HeaderMap, ip: IpAddr) -> bool {
        let Some(verifier) = self.crawler.as_ref() else {
            return false;
        };
        verifier.verified_seo(user_agent(headers), ip).await
    }

    async fn local_maintenance(
        &self,
        method: &Method,
        headers: &HeaderMap,
        path: &str,
        bypass: impl std::future::Future<Output = bool>,
    ) -> Option<Response<Body>> {
        let store = self.maintenance.as_ref()?;
        let Some(current) = store.current_state(None).await else {
            return Some(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CACHE_CONTROL, "no-store")],
                    axum::Json(serde_json::json!({"error": "maintenance state unavailable"})),
                )
                    .into_response(),
            );
        };
        if current.enabled
            && !store.exempt(method.as_str(), path)
            && let Some(response) = store.gate(method, headers, current.version).await
            && !bypass.await
        {
            return Some(response);
        }
        None
    }

    pub fn with_ip_policy(
        mut self,
        reputation: Option<Arc<reputation::Store>>,
        shared_ips: Option<Arc<ip_share::Lists>>,
        crawler: Option<Arc<crawler::Verifier>>,
    ) -> Self {
        self.reputation = reputation;
        self.shared_ips = shared_ips;
        self.crawler = crawler;
        self
    }

    async fn check_crawler(
        &self,
        ua: &str,
        ip: IpAddr,
        public_read: bool,
        path: &str,
        audit: &Audit<'_>,
    ) -> Option<Response<Body>> {
        let verifier = self.crawler.as_deref()?;
        if self.categories.get(crawler::FAKE).copied().unwrap_or(true) {
            match verifier.check(ua, ip).await {
                crawler::Claim::Verified { name, fresh: true } => {
                    audit.record("verified_crawler", &name, "medium", "allowed", "");
                }
                crawler::Claim::Mismatch { .. } => {
                    if let Some(response) = self
                        .crawler_denial(
                            audit,
                            crawler::FAKE,
                            "fake-search-bot-spoof",
                            "impersonation: IP failed reverse DNS verification",
                            "fake search crawler rejected",
                        )
                        .await
                    {
                        return Some(response);
                    }
                }
                _ => {}
            }
        }
        if !self.categories.get(crawler::AI).copied().unwrap_or(true) {
            return None;
        }
        if let Some(bot) = crawler::ai_crawler(ua) {
            let impostor = verifier.published.impostor(ua, ip);
            let verified = verifier.verified_seo(ua, ip).await;
            if verifier.allow_ai_crawlers
                && crawler::search_crawler(ua)
                && public_read
                && verified
                && !impostor
            {
                return None;
            }
            let detail = if impostor {
                format!("bot={bot}; address is outside the operator's published ranges")
            } else {
                format!("bot={bot}")
            };
            return self
                .crawler_denial(
                    audit,
                    crawler::AI,
                    "ai-crawler-blocked",
                    &detail,
                    "ai crawlers are not permitted",
                )
                .await;
        }
        if path != "/health"
            && let Some(scraper) = crawler::scraper(ua)
        {
            return self
                .crawler_denial(
                    audit,
                    crawler::AI,
                    "automated-scraper-blocked",
                    &format!("scraper={scraper}"),
                    "automated scrapers are not permitted",
                )
                .await;
        }
        None
    }

    async fn crawler_denial(
        &self,
        audit: &Audit<'_>,
        category: &str,
        rule: &str,
        detail: &str,
        message: &str,
    ) -> Option<Response<Body>> {
        let blocking = self.mode == Mode::Block;
        let action = if blocking { "blocked" } else { "monitored" };
        let ray = if blocking {
            audit
                .record_and_persist(category, rule, "medium", action, detail)
                .await
        } else {
            audit.record(category, rule, "medium", action, detail)
        };
        blocking.then(|| {
            with_ray(
                (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({"error": message, "reason": category})),
                )
                    .into_response(),
                ray,
            )
        })
    }

    async fn shield_response(
        &self,
        audit: &Audit<'_>,
        target: &axum::http::Uri,
        method: &Method,
        headers: &HeaderMap,
        authority: Option<&HeaderValue>,
        scheme: &str,
    ) -> Option<Response<Body>> {
        if let Some(violation) = self.shield_violation(target, method, headers, authority, scheme) {
            Detection::Shield(violation)
                .apply(audit, self.mode, false)
                .await
        } else {
            None
        }
    }

    fn shield_violation(
        &self,
        target: &axum::http::Uri,
        method: &Method,
        headers: &HeaderMap,
        authority: Option<&HeaderValue>,
        scheme: &str,
    ) -> Option<ShieldViolation> {
        let authority = authority.and_then(|value| {
            value
                .to_str()
                .ok()?
                .parse::<axum::http::uri::Authority>()
                .ok()
        });
        let host = authority.as_ref().map_or("", |authority| authority.host());
        let port = authority
            .as_ref()
            .and_then(|authority| authority.port_u16());
        self.paths.shield(
            target,
            method,
            headers,
            scheme,
            host,
            port,
            &self.trusted_domains,
        )
    }

    fn site(&self, request: &Request<Body>) -> Option<&SiteRuntime> {
        let host = request.uri().host().map(normalize_host).or_else(|| {
            request
                .headers()
                .get(header::HOST)?
                .to_str()
                .ok()?
                .parse::<http::uri::Authority>()
                .ok()
                .map(|authority| normalize_host(authority.host()))
        });
        self.sites
            .iter()
            .find(|site| {
                host.as_ref()
                    .is_some_and(|host| site.site.hosts.contains(host))
            })
            .or_else(|| self.sites.iter().find(|site| site.site.hosts.is_empty()))
    }
}

pub async fn health(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response<Body> {
    let Some(site) = state.site(&request) else {
        return unknown_host();
    };
    let body = serde_json::to_string(&serde_json::json!({
        "status": "ok",
        "site": site.site.name,
    }))
    .unwrap_or_default()
    .replace('&', "\\u0026")
    .replace('<', "\\u003c")
    .replace('>', "\\u003e")
    .replace('\u{2028}', "\\u2028")
    .replace('\u{2029}', "\\u2029");
    let mut response = Response::new(Body::from(format!("{body}\n")));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

pub async fn modules_status(
    state: &AppState,
    request: Request<Body>,
    host: waf::module::Host,
    token: Option<String>,
    timeout: Duration,
) -> Response<Body> {
    let Some(site) = state.site(&request) else {
        return unknown_host();
    };
    if !site.site.allowed_paths.permits(request.uri().path()) {
        crate::proxy_metrics::block("request-limits");
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"not found"}"#,
        )
            .into_response();
    }
    modular_proxy::status_response(host, token, request.headers().clone(), timeout).await
}

pub async fn ready(State(state): State<Arc<AppState>>) -> (StatusCode, &'static str) {
    if let Some(modules) = &state.modules
        && !modules.ready(state.mode).await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "protection module unavailable\n",
        );
    }
    if state.mode == Mode::Block
        && state
            .shared_ips
            .as_ref()
            .is_some_and(|lists| !lists.healthy())
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "shared IP protection unavailable\n",
        );
    }
    if let Some(reputation) = &state.reputation
        && !reputation.ready().await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "reputation service unavailable\n",
        );
    }
    if let Some(challenge) = &state.challenge
        && !challenge.ready(None).await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge service unavailable\n",
        );
    }
    if let Some(identity) = &state.identity
        && identity.requires_dependencies()
    {
        let history_ready = match &state.visitor_history {
            Some(history) => history.ready().await,
            None => true,
        };
        if !identity.ready().await || !history_ready {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity dependency unavailable\n",
            );
        }
    }
    if state
        .maintenance
        .as_ref()
        .is_some_and(|store| store.state().is_none())
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable\n",
        );
    }
    if state.limiter.ready().await {
        (StatusCode::OK, "ready\n")
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "rate limiter unavailable\n",
        )
    }
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    mut request: Request<Body>,
) -> Response<Body> {
    let read_seconds = state.read_seconds.unwrap_or(60);
    let mut read_deadline =
        (read_seconds > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(read_seconds));
    let Some(site) = state.site(&request) else {
        return unknown_host();
    };
    let modules = state.modules.as_deref();
    let (client_ip, trusted_peer) = match modules {
        Some(clients) => match clients.resolve(request.headers(), peer).await {
            Ok(value) => (value.ip, value.trusted_peer),
            Err(error) => return module_unavailable("client-ip", error),
        },
        None => match state.client_ips.resolve(request.headers(), peer.ip()) {
            Ok(ip) => (ip, state.client_ips.trusts(peer.ip())),
            Err(_) => {
                return error(StatusCode::BAD_REQUEST, "invalid forwarding metadata");
            }
        },
    };
    let audit = state
        .events
        .audit(&site.site.name, client_ip, &request)
        .with_challenge(state.challenge.as_deref());
    if (request.method() == Method::CONNECT
        || matches!(request.method().as_str(), "TRACE" | "TRACK")
        || !method_allowed(&site.site, request.method()))
        && let Some(response) = Detection::UnsupportedMethod
            .apply(&audit, state.mode, false)
            .await
    {
        return response;
    }
    if has_request_target_override(request.headers())
        && let Some(response) = Detection::RequestTargetOverride
            .apply(&audit, state.mode, false)
            .await
    {
        return response;
    }
    if modules.is_none() && request.uri().to_string().len() > state.limits.max_url_length {
        return blocked(
            &audit,
            "limit",
            "url-too-long",
            error(
                StatusCode::URI_TOO_LONG,
                "request URL exceeds configured limit",
            ),
        )
        .await;
    }
    let header_size: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if modules.is_none() && header_size > state.limits.max_header_bytes {
        return blocked(
            &audit,
            "limit",
            "headers-too-large",
            error(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "request headers exceed configured limit",
            ),
        )
        .await;
    }
    let (upstream, target_uri) = match websocket::route(&site.site, request.uri()) {
        Ok(route) => route,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let challenge_verify = request.uri().path() == challenge::VERIFY_PATH
        && (state.challenge.is_some()
            || modules.is_some_and(|clients| clients.challenge_enabled()));
    if crate::path_policy::canonical_path(request.uri().path()).is_none()
        || crate::path_policy::canonical_path(target_uri.path()).is_none()
    {
        return error(StatusCode::BAD_REQUEST, "non-canonical request path");
    }
    if !challenge_verify && !site.site.allowed_paths.permits(target_uri.path()) {
        if modules.is_some() {
            crate::proxy_metrics::block("request-limits");
        }
        return blocked(
            &audit,
            "site_path",
            "site-path-not-allowed",
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"error":"not found"}"#,
            )
                .into_response(),
        )
        .await;
    }
    if let Some(clients) = modules {
        clients.record_request().await;
    }
    let remote_crawler = modules.filter(|clients| clients.crawler_enabled());
    let public_crawler_read = (state.crawler.is_some() || remote_crawler.is_some())
        && state
            .paths
            .seo_readable(target_uri.path(), request.method())
        && (request.uri().path() == target_uri.path()
            || state
                .paths
                .seo_readable(request.uri().path(), request.method()));
    let request_headers = request.headers();
    if remote_crawler.is_none()
        && let Some(response) = state
            .local_maintenance(
                request.method(),
                request_headers,
                target_uri.path(),
                async {
                    public_crawler_read && state.verified_seo_bot(request_headers, client_ip).await
                },
            )
            .await
    {
        return response;
    }
    let handshake = match Handshake::read(&mut request) {
        Ok(handshake) => handshake,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let forwarded_proto = match forwarded_proto(request.headers(), trusted_peer, state.ingress_tls)
    {
        Ok(protocol) => protocol,
        Err(()) => {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid forwarded protocol metadata",
            );
        }
    };
    let media = media_type(request.headers());
    if !request_host_supported(request.headers(), request.version())
        || !request_authority_supported(request.uri(), request.headers(), request.version())
    {
        return error(StatusCode::BAD_REQUEST, "invalid request authority");
    }
    if !request_framing_supported(request.headers(), request.version()) {
        return error(
            StatusCode::BAD_REQUEST,
            "unsupported request message framing",
        );
    }
    let content_length = match request_content_length(request.headers()) {
        Ok(length) => length,
        Err(()) => return error(StatusCode::BAD_REQUEST, "invalid request message framing"),
    };
    let policy = if let Some(clients) = modules {
        let input = match Clients::limit_input(&site.site.name, &request, content_length) {
            Ok(input) => input,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid content length"),
        };
        let policy = match clients.limits(input).await {
            Ok(policy) => policy,
            Err(error) => return module_unavailable("request-limits", error),
        };
        if !policy.decision.allowed {
            return module_rejection(&audit, "request-limits", &policy.decision, false, modules)
                .await;
        }
        if policy.max_body_bytes == 0 {
            return module_unavailable(
                "request-limits",
                tonic::Status::failed_precondition("invalid body limit"),
            );
        }
        Some(policy)
    } else {
        None
    };
    let multipart_body_route = state.paths.is_multipart_body(target_uri.path());
    let (body_limit, upload_body) = match &policy {
        Some(policy) => (policy.max_body_bytes, policy.upload),
        None => body_limit(
            &site.site,
            &state.limits,
            request.headers(),
            target_uri.path(),
            &media,
            multipart_body_route,
        ),
    };
    let xml_body_route = state.paths.is_xml_body(target_uri.path());
    let inspection_media = if xml_body_route {
        "application/xml"
    } else {
        media.as_str()
    };
    let upload = upload_body || is_upload_operation(request.method(), target_uri.path());
    let upload_deadline = if upload {
        state
            .upstreams
            .header_timeout(true)
            .map(|limit| tokio::time::Instant::now() + limit)
    } else {
        None
    };
    if upload {
        read_deadline = match (state.read_seconds, upload_deadline) {
            (None, deadline) => deadline,
            (Some(_), Some(deadline)) => {
                Some(read_deadline.map_or(deadline, |current| current.min(deadline)))
            }
            (Some(_), None) => read_deadline,
        };
    }
    if content_length.is_some_and(|length| length > body_limit) {
        return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
    }
    let admission = match &policy {
        Some(policy) => Admission::acquire(&site.modular_active, policy.max_concurrent_requests)
            .map(|permit| (None, Some(permit))),
        None => site
            .permits
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| (Some(permit), None)),
    };
    let Some(permit) = admission else {
        let mut response = error(
            StatusCode::SERVICE_UNAVAILABLE,
            "site concurrency limit reached",
        );
        if modules.is_some() {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
        }
        return blocked(&audit, "limit", "concurrency-limit", response).await;
    };
    let _request_head_memory = match state
        .inspection_memory
        .reserve(request_head_inspection_bytes(&request, &target_uri))
    {
        Ok(permit) => permit,
        Err(()) => return inspection_memory_unavailable(&audit).await,
    };
    let mut allowed_ip = modules.is_none() && contains(&state.allow, client_ip);
    let modular_inspection = modules.map(|_| {
        let mut inspection = Inspection::new(&site.site.name, client_ip, &request, &target_uri);
        inspection.set_nextjs_image_hosts(&site.site.nextjs_image_hosts);
        inspection
    });
    let mut module_rule_settings: Option<(Option<usize>, Option<usize>, Option<u64>, bool)> = None;
    if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref()) {
        let filter = clients.filter(inspection).await;
        let allowlisted = matches!(
            &filter,
            Ok(decision)
                if decision.allowed && decision.reason.as_deref() == Some("allowlist")
        );
        if let Some(response) = module_gate(
            clients,
            &audit,
            "ip-filter",
            state.mode,
            filter,
            false,
            false,
        )
        .await
        {
            return response;
        }
        allowed_ip = allowlisted;
        if !allowed_ip {
            let rate = clients.rate(inspection).await;
            if let Some(response) = module_gate(
                clients,
                &audit,
                "rate-limit",
                state.mode,
                rate,
                false,
                false,
            )
            .await
            {
                return response;
            }
        }
        if !allowed_ip && let Some(reputation) = &clients.reputation {
            let started = Instant::now();
            let result = reputation.score(client_ip).await;
            crate::proxy_metrics::observe("reputation", started.elapsed(), result.is_err());
            match result {
                Ok(true) => {
                    if state.mode == Mode::Monitor {
                        audit.record("reputation", "ip-ban", "medium", "monitored", "");
                        warn!(site = %audit.site, rule = "ip-ban", category = "reputation", action = "monitored", "WAF policy matched");
                        record_module_monitored(
                            clients,
                            &audit,
                            "reputation",
                            "reputation",
                            "reputation-ban",
                            "reputation:ip-ban",
                        )
                        .await;
                    } else {
                        if let Err(error) = clients
                            .observe_challenge(&site.site.name, client_ip, "blocked")
                            .await
                        {
                            warn!(code = %error.code(), "challenge observation failed");
                        }
                        return module_rejection(
                            &audit,
                            "reputation",
                            &modular_proxy::Decision {
                                allowed: false,
                                status: Some(StatusCode::FORBIDDEN.as_u16()),
                                reason: Some("reputation:ip-ban".into()),
                                retry_after: None,
                            },
                            false,
                            Some(clients),
                        )
                        .await;
                    }
                }
                Ok(false) => {}
                Err(error) => return module_unavailable("reputation", error),
            }
        }
        if !allowed_ip && let Some(shared) = &clients.ip_share {
            let started = Instant::now();
            let result = shared.inspect(&site.site.name, client_ip).await;
            crate::proxy_metrics::observe("ip-share", started.elapsed(), result.is_err());
            match result {
                Ok(verdict) if !verdict.allowed && verdict.status == Some(403) => {
                    if state.mode == Mode::Monitor {
                        audit.record("ip-share", "attacker", "medium", "monitored", "");
                        warn!(site = %audit.site, rule = "attacker", category = "ip-share", action = "monitored", "WAF policy matched");
                        record_module_monitored(
                            clients,
                            &audit,
                            "ip-share",
                            "ip-share",
                            "attacker",
                            "ip-share:attacker",
                        )
                        .await;
                    } else {
                        if let Err(error) = clients
                            .observe_challenge(&site.site.name, client_ip, "blocked")
                            .await
                        {
                            warn!(code = %error.code(), "challenge observation failed");
                        }
                        return module_rejection(
                            &audit,
                            "ip-share",
                            &modular_proxy::Decision {
                                allowed: false,
                                status: Some(StatusCode::FORBIDDEN.as_u16()),
                                reason: Some("ip-share:attacker".into()),
                                retry_after: None,
                            },
                            false,
                            Some(clients),
                        )
                        .await;
                    }
                }
                Ok(_) => {}
                Err(error) => return module_unavailable("ip-share", error),
            }
        }
        let rule_settings = match clients.rule_scan_settings().await {
            Ok(settings) => settings,
            Err(status) => return module_unavailable("rule-engine", status),
        };
        let mut request_inspection = inspection.clone();
        request_inspection.set_rules_version(rule_settings.2);
        if &target_uri != request.uri() {
            let mut original = Inspection::new(&site.site.name, client_ip, &request, request.uri());
            original.set_nextjs_image_hosts(&site.site.nextjs_image_hosts);
            original.set_rules_version(rule_settings.2);
            if let Some(response) = module_gate(
                clients,
                &audit,
                "rule-engine",
                state.mode,
                clients.inspect(&original, &[], None).await,
                false,
                false,
            )
            .await
            {
                return response;
            }
        }
        if let Some(response) = module_gate(
            clients,
            &audit,
            "rule-engine",
            state.mode,
            clients.inspect(&request_inspection, &[], None).await,
            false,
            false,
        )
        .await
        {
            return response;
        }
        module_rule_settings = Some(rule_settings);
    }
    let snapshot = state.rules.snapshot();
    let rules = snapshot.for_site(&site.site.name);
    let method = request.method().clone();
    let scope = Scope::new(
        &state.categories,
        &state.exclusions,
        &method,
        target_uri.path(),
    );
    let detection = 'checks: {
        let ua = request
            .headers()
            .get(header::USER_AGENT)
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .unwrap_or_default();
        if !allowed_ip {
            if modules.is_none() && contains(&state.block, client_ip) {
                break 'checks Some(Detection::Ip);
            }
            if let Some(store) = &state.reputation
                && store.is_banned(client_ip).await
            {
                break 'checks Some(Detection::Reputation);
            }
            if let Some(response) = state
                .check_crawler(
                    &ua,
                    client_ip,
                    public_crawler_read,
                    target_uri.path(),
                    &audit,
                )
                .await
            {
                return response;
            }
        }
        if modules.is_some() {
            if !allowed_ip
                && let Some(shared_mode) = state
                    .shared_ips
                    .as_ref()
                    .and_then(|lists| lists.attacker(client_ip, state.mode))
            {
                if shared_mode == Mode::Block {
                    break 'checks Some(Detection::SharedIp);
                }
                Detection::SharedIp.apply(&audit, shared_mode, false).await;
            }
            break 'checks None;
        }
        if !allowed_ip && ua.is_empty() && state.block_empty_user_agent {
            break 'checks Some(Detection::MissingUserAgent);
        }
        if let Some(rule) = rules.user_agent(&ua, &scope) {
            break 'checks Some(Detection::Rule(rule));
        }
        if scope.category_enabled(nextjs::CATEGORY) {
            let path = nextjs::path(&target_uri);
            let normalized_scope = (path != target_uri.path()).then(|| {
                Scope::decoded(&state.categories, &state.exclusions, method.as_str(), &path)
            });
            let nextjs_scope = normalized_scope.as_ref().unwrap_or(&scope);
            if path == "/_next/image"
                && nextjs_scope.permits_check(nextjs::CATEGORY, "nextjs-image-private-target")
                && nextjs::image_target_dns_denied(
                    target_uri.query().unwrap_or_default(),
                    &site.site.nextjs_image_hosts,
                    Duration::from_millis(500),
                )
                .await
            {
                break 'checks Some(Detection::NextJs("nextjs-image-private-target"));
            }
            if let Some(name) = nextjs::inspect(
                &target_uri,
                &path,
                &method,
                request.headers(),
                content_length.unwrap_or(0),
                site.site
                    .max_action_bytes
                    .unwrap_or(state.limits.max_action_bytes),
                nextjs_scope,
            ) {
                break 'checks Some(Detection::NextJs(name));
            }
        }
        if !allowed_ip {
            match state
                .limiter
                .decide(
                    &site.site.name,
                    crate::client_ip::rate_limit_key(client_ip),
                    target_uri.path(),
                    &method,
                    request.headers(),
                )
                .await
            {
                RateDecision::Allow => {}
                RateDecision::Limited(violation) => {
                    break 'checks Some(Detection::Rate(violation));
                }
                RateDecision::Unavailable => {
                    return error(StatusCode::SERVICE_UNAVAILABLE, "rate limiter unavailable");
                }
            }
        }
        if !allowed_ip {
            if let Some(mode) = state
                .shared_ips
                .as_ref()
                .and_then(|lists| lists.attacker(client_ip, state.mode))
            {
                if mode == Mode::Block {
                    break 'checks Some(Detection::SharedIp);
                }
                Detection::SharedIp.apply(&audit, mode, false).await;
            }
        }
        let original_scope = (&target_uri != request.uri()).then(|| {
            Scope::new(
                &state.categories,
                &state.exclusions,
                &method,
                request.uri().path(),
            )
        });
        original_scope
            .as_ref()
            .and_then(|scope| rules.request_head(request.uri(), request.headers(), scope))
            .or_else(|| rules.request_head(&target_uri, request.headers(), &scope))
            .map(Detection::Rule)
    };
    let inspect_requests = detection.is_none() || state.mode == Mode::Monitor;
    let has_detection = detection.is_some();
    if let Some(detection) = detection
        && let Some(response) = detection.apply(&audit, state.mode, false).await
    {
        return response;
    }
    drop(_request_head_memory);

    let crawler_verdict = if !allowed_ip && let Some(clients) = remote_crawler {
        let verdict = match clients
            .crawler(
                client_ip,
                user_agent(request.headers()),
                public_crawler_read,
                target_uri.path(),
            )
            .await
        {
            Ok(verdict) => verdict,
            Err(status) => return module_unavailable("crawler", status),
        };
        if let Some(denial) = &verdict.denial
            && let Some(response) = state
                .crawler_denial(&audit, denial.category, denial.rule, "", denial.message)
                .await
        {
            crate::proxy_metrics::block("crawler");
            record_module_blocked(
                clients,
                &audit,
                "crawler",
                denial.category,
                denial.rule,
                &format!("{}:{}", denial.category, denial.rule),
                false,
            )
            .await;
            return response;
        }
        Some(verdict)
    } else {
        None
    };

    if let Some(clients) = modules
        && scope.category_enabled("path_shield")
        && let Some(violation) = state.shield_violation(
            &target_uri,
            &method,
            request.headers(),
            original_authority(request.uri(), request.headers()).as_ref(),
            forwarded_proto.to_str().unwrap_or("http"),
        )
    {
        let (rule, _) = violation.decision();
        if let Some(response) = Detection::Shield(violation)
            .apply(&audit, state.mode, false)
            .await
        {
            crate::proxy_metrics::block("rule-engine");
            record_module_blocked(
                clients,
                &audit,
                "rule-engine",
                "path_shield",
                rule,
                &format!("path_shield:{rule}"),
                false,
            )
            .await;
            return response;
        }
    }

    if let Some(verdict) = &crawler_verdict
        && let Some(response) = state
            .local_maintenance(
                request.method(),
                request.headers(),
                target_uri.path(),
                std::future::ready(verdict.search_crawler),
            )
            .await
    {
        return response;
    }

    if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref())
        && clients.maintenance_enabled()
    {
        let suspend_maintenance = match &crawler_verdict {
            Some(verdict) => verdict.search_crawler,
            None => {
                public_crawler_read && state.verified_seo_bot(request.headers(), client_ip).await
            }
        };
        if !suspend_maintenance {
            match clients.maintenance(inspection).await {
                Ok(Some(response)) => return response,
                Ok(None) => {}
                Err(error) => return module_unavailable("maintenance", error),
            }
        }
    }

    if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref())
        && clients.challenge_enabled()
        && !allowed_ip
    {
        let verified = if let Some(verdict) = &crawler_verdict {
            verdict.verified
        } else if public_crawler_read && let Some(crawler) = &state.crawler {
            match crawler
                .challenge_exempt(user_agent(request.headers()), client_ip, &site.site.name)
                .await
            {
                Ok(verified) => verified,
                Err(_) => {
                    return error(StatusCode::SERVICE_UNAVAILABLE, "crawler quota unavailable");
                }
            }
        } else {
            false
        };
        match clients
            .challenge(inspection, &mut request, &forwarded_proto, verified)
            .await
        {
            Ok(Some(response)) => return response,
            Ok(None) => {}
            Err(error) => return module_unavailable("challenge", error),
        }
    }

    if let Some(challenge) = &state.challenge {
        let is_verify = request.uri().path() == challenge::VERIFY_PATH;
        let shielded =
            scope.category_enabled("path_shield") && state.paths.is_shielded(target_uri.path());
        let requires_page = method == Method::GET
            && !challenge.exempt(
                &site.site.name,
                target_uri.path(),
                state.paths.is_static(target_uri.path()),
            );
        let eligible = state.mode == Mode::Block && !allowed_ip && (shielded || requires_page);
        if (is_verify || eligible) && challenge.enabled_for(&site.site.name).await {
            let decision = challenge.decision(&site.site.name);
            let authority = request
                .uri()
                .authority()
                .map(|value| value.as_str())
                .or_else(|| {
                    request
                        .headers()
                        .get(header::HOST)
                        .and_then(|host| host.to_str().ok())
                })
                .unwrap_or_default();
            let binding = challenge::Scope::new(
                &site.site.name,
                forwarded_proto.to_str().expect("proxy scheme"),
                authority,
                request.headers(),
                client_ip,
                &client_ip.to_string(),
            );
            let database = state.events.database.as_deref();
            if is_verify {
                let response = challenge
                    .verify(&binding, request, database, &decision)
                    .await;
                let reason = response
                    .headers()
                    .get("x-waf-challenge-failure")
                    .and_then(|v| v.to_str().ok());
                if let Some(reason @ ("automation" | "interaction" | "solution")) = reason {
                    audit
                        .record_and_persist(
                            "js_challenge",
                            "proof-rejected",
                            "medium",
                            "blocked",
                            reason,
                        )
                        .await;
                } else {
                    audit.observe(challenge::Observation::Challenged);
                }
                return response;
            }
            let crawler_exempt = if let Some(verdict) = &crawler_verdict {
                verdict.verified
            } else if decision.required
                && public_crawler_read
                && let Some(crawler) = &state.crawler
            {
                match crawler
                    .challenge_exempt(user_agent(request.headers()), client_ip, &site.site.name)
                    .await
                {
                    Ok(exempt) => exempt,
                    Err(err) => {
                        tracing::debug!(%err, "crawler quota unavailable");
                        return error(StatusCode::SERVICE_UNAVAILABLE, "crawler quota unavailable");
                    }
                }
            } else {
                false
            };
            if decision.required && !crawler_exempt {
                let Ok(assessment) = challenge
                    .assess(client_ip, &client_ip.to_string(), database, &decision)
                    .await
                else {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "challenge state unavailable",
                    );
                };
                let cleared = challenge.can_pass(&binding, request.headers(), &assessment)
                    || (!shielded
                        && challenge
                            .known(client_ip, &decision, database, &assessment)
                            .await);
                if !cleared {
                    if shielded {
                        let ray = audit.record(
                            "path_shield",
                            "shield-clearance-required",
                            "medium",
                            "blocked",
                            "",
                        );
                        return with_ray((StatusCode::FORBIDDEN, axum::Json(serde_json::json!({
                        "error": "access requires browser verification", "reason": "path_shield",
                    }))).into_response(), ray);
                    }
                    let ray = crate::events::ray_id();
                    audit.record(
                        "js_challenge",
                        "challenge-issued",
                        "medium",
                        "challenged",
                        &format!("ray={ray}"),
                    );
                    return challenge.page(&binding, &ray, &assessment);
                }
            }
        } else if is_verify {
            return error(StatusCode::NOT_FOUND, "not found");
        }
    }

    let body_present = request.body().size_hint().exact() != Some(0);
    let (mut parts, incoming_body) = request.into_parts();
    let (mut incoming_body, body_limit_exceeded) =
        upstream::limit_request_body(incoming_body, body_limit);
    let path_and_query = target_uri
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let Ok(target) = Url::parse(&format!("{upstream}{path_and_query}")) else {
        return error(StatusCode::BAD_REQUEST, "invalid request target");
    };
    // Forward the same path/query that was evaluated by the rule engine.
    let raw_base = upstream.split_once("://").unwrap().1;
    let base_path = raw_base.find('/').map_or("", |idx| &raw_base[idx..]);
    if target.path() != format!("{base_path}{}", target_uri.path())
        || target.query() != target_uri.query()
    {
        return error(
            StatusCode::BAD_REQUEST,
            "request target requires normalization",
        );
    }

    let inspect_body = inspect_requests
        && body_present
        && (modules.is_some()
            || rules.has_request_body_rules(&scope)
            || media.contains("xml")
            || xml_body_route
            || multipart_body_route);
    let mut boundary = None;
    let mut content_encoding = None;
    let archive_body = matches!(
        media.as_str(),
        "application/zip" | "application/x-zip-compressed"
    );
    if inspect_requests && body_present {
        if parts.headers.get_all(header::CONTENT_TYPE).iter().count() > 1
            || parts
                .headers
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .count()
                > 1
        {
            return error(StatusCode::BAD_REQUEST, "ambiguous request body metadata");
        }
        let content_type = if let Some(value) = parts.headers.get(header::CONTENT_TYPE) {
            let Some(value) = value
                .to_str()
                .ok()
                .filter(|value| value.parse::<mime::Mime>().is_ok())
            else {
                return error(StatusCode::BAD_REQUEST, "invalid content type");
            };
            Some(value)
        } else {
            None
        };
        let encoding = parts
            .headers
            .get(header::CONTENT_ENCODING)
            .map(|value| String::from_utf8_lossy(value.as_bytes()).trim().to_owned())
            .unwrap_or_default();
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
            content_encoding = crate::request_spool::ContentEncoding::parse(&encoding);
            if content_encoding.is_none() {
                return error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "encoded request bodies are not supported",
                );
            }
        }
        if media.starts_with("multipart/") {
            boundary = content_type.and_then(body_inspect::multipart_boundary);
            if boundary.is_none() && !multipart_body_route {
                return error(StatusCode::BAD_REQUEST, "multipart boundary required");
            }
        }
    }
    if xml_body_route && (boundary.is_some() || archive_body) {
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "XML body route does not accept multipart or archive content",
        );
    }
    let limit = state.limits.request_inspection_bytes;
    let declared_structured = inspection_media.contains("json")
        || inspection_media.contains("xml")
        || inspection_media == "application/x-www-form-urlencoded";
    let mut json_candidate = false;
    if inspect_body
        && !declared_structured
        && boundary.is_none()
        && !archive_body
        && !multipart_body_route
    {
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        match tokio::time::timeout_at(deadline, upstream::buffer_body_prefix(incoming_body, 4096))
            .await
        {
            Ok(Ok((prefix, replay, _))) => {
                incoming_body = replay;
                json_candidate = crate::rules::json_candidate(&prefix)
                    || (!prefix.is_empty() && prefix.iter().all(|byte| byte.is_ascii_whitespace()));
            }
            Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
            }
            Ok(Err(_)) | Err(_) => {
                return error(StatusCode::BAD_REQUEST, "could not read request body");
            }
        }
    }
    let structured = declared_structured || json_candidate;
    let requires_full_body_scan = if inspect_body {
        if let Some(clients) = modules {
            let stream_threshold = limit.min(clients.sample_bytes) as u64;
            if content_length.is_none_or(|length| length > stream_threshold) {
                let (width, _, version, _) = module_rule_settings.unwrap_or_default();
                let overlap =
                    crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(clients.sample_bytes / 2);
                version.is_none()
                    || width.is_none_or(|width| {
                        width.saturating_mul(crate::body_inspect::REQUEST_BODY_DECODE_EXPANSION)
                            > overlap
                    })
            } else {
                false
            }
        } else {
            let overlap = crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(128 * 1024);
            rules.request_body_requires_full_buffer(&scope)
                || rules.max_request_body_match_bytes().is_none_or(|width| {
                    width.saturating_mul(crate::body_inspect::REQUEST_BODY_DECODE_EXPANSION)
                        > overlap
                })
        }
    } else {
        false
    };
    let requires_full_body_scan = requires_full_body_scan
        || (inspect_body
            && (boundary.is_some() || archive_body || xml_body_route || multipart_body_route));
    let body_scan_limit = if requires_full_body_scan {
        modules.map_or(limit, |clients| limit.min(clients.sample_bytes))
    } else {
        limit
    };
    if inspect_body && structured && content_length.is_some_and(|length| length > limit as u64) {
        return blocked(
            &audit,
            "limit",
            "inspection-body-too-large",
            error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "structured body exceeds inspection limit",
            ),
        )
        .await;
    }
    if inspect_body
        && requires_full_body_scan
        && content_length.is_some_and(|length| length > body_scan_limit as u64)
    {
        return blocked(
            &audit,
            "limit",
            "inspection-body-too-large",
            error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body exceeds complete inspection limit",
            ),
        )
        .await;
    }
    let request_inspection_memory = if inspect_body {
        let buffers_body = boundary.is_some()
            || archive_body
            || content_encoding.is_some()
            || requires_full_body_scan
            || content_length.is_some_and(|length| length <= body_scan_limit as u64)
            || (content_length.is_none() && structured);
        let bytes = if content_encoding.is_some() {
            body_scan_limit
        } else if buffers_body {
            content_length
                .and_then(|length| usize::try_from(length).ok())
                .unwrap_or(body_scan_limit)
                .min(body_scan_limit)
        } else {
            modules.map_or(256 * 1024, |clients| clients.sample_bytes)
        };
        let bytes = if boundary.is_some() || multipart_body_route {
            bytes.saturating_mul(body_inspect::MULTIPART_MEMORY_FACTOR)
        } else {
            bytes
        };
        match state.inspection_memory.reserve(bytes) {
            Ok(permit) => Some(permit),
            Err(()) => return inspection_memory_unavailable(&audit).await,
        }
    } else {
        None
    };
    let response_inspection_possible = state.limits.response_inspection_bytes > 0
        && parts.method != Method::HEAD
        && !state.paths.skip_response(target_uri.path())
        && (modules.is_some() || rules.has_response_body_rules(599, &scope));
    let response_inspection_memory = if response_inspection_possible {
        match state
            .inspection_memory
            .reserve(state.limits.response_inspection_bytes)
        {
            Ok(permit) => Some(permit),
            Err(()) => return inspection_memory_unavailable(&audit).await,
        }
    } else {
        None
    };
    let mut multipart_buffered = false;
    let mut complete_body_buffered = false;
    if inspect_body && content_length.is_none() && (boundary.is_some() || requires_full_body_scan) {
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        match tokio::time::timeout_at(
            deadline,
            upstream::buffer_body_prefix(incoming_body, body_scan_limit),
        )
        .await
        {
            Ok(Ok((bytes, replay, exceeded))) => {
                if exceeded {
                    if requires_full_body_scan {
                        return blocked(
                            &audit,
                            "limit",
                            "inspection-body-too-large",
                            error(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "body exceeds complete inspection limit",
                            ),
                        )
                        .await;
                    }
                    incoming_body = replay;
                } else {
                    incoming_body = Body::from(bytes);
                    multipart_buffered = boundary.is_some();
                    complete_body_buffered = requires_full_body_scan;
                }
            }
            Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
            }
            Ok(Err(_)) | Err(_) => {
                return error(StatusCode::BAD_REQUEST, "could not read request body");
            }
        }
    }
    let mut buffer_body = inspect_body
        && content_encoding.is_none()
        && (complete_body_buffered
            || archive_body
            || content_length.map_or(structured, |length| length <= limit as u64)
            || multipart_buffered);
    let mut stream_body = inspect_body && (content_encoding.is_some() || !buffer_body);
    let mut _archive_probe_memory = None;
    if stream_body && boundary.is_none() && !archive_body {
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        let (prefix, replay, _) =
            match tokio::time::timeout_at(deadline, upstream::buffer_body_prefix(incoming_body, 4))
                .await
            {
                Ok(Ok(result)) => result,
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                }
                Ok(Err(_)) | Err(_) => {
                    return error(StatusCode::BAD_REQUEST, "could not read request body");
                }
            };
        incoming_body = replay;
        if body_inspect::is_zip_candidate(&prefix) {
            if xml_body_route {
                return error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "XML body route does not accept archive content",
                );
            }
            let archive_limit = body_scan_limit.min(body_inspect::MAX_ARCHIVE_INPUT_BYTES);
            if content_length.is_some_and(|length| length > archive_limit as u64) {
                return blocked(
                    &audit,
                    "limit",
                    "inspection-body-too-large",
                    error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "ZIP archive exceeds inspection limit",
                    ),
                )
                .await;
            }
            _archive_probe_memory = match state
                .inspection_memory
                .reserve_buffer(body_inspect::MAX_ARCHIVE_INPUT_BYTES)
            {
                Ok(permit) => Some(permit),
                Err(()) => return inspection_memory_unavailable(&audit).await,
            };
            match tokio::time::timeout_at(
                deadline,
                upstream::buffer_body_prefix(incoming_body, archive_limit),
            )
            .await
            {
                Ok(Ok((_, _, true))) => {
                    if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                        return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                    }
                    return blocked(
                        &audit,
                        "limit",
                        "inspection-body-too-large",
                        error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "ZIP archive exceeds inspection limit",
                        ),
                    )
                    .await;
                }
                Ok(Ok((bytes, _, false))) => {
                    incoming_body = Body::from(bytes);
                    buffer_body = true;
                    stream_body = false;
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                }
                Ok(Err(_)) | Err(_) => {
                    return error(StatusCode::BAD_REQUEST, "could not read request body");
                }
            }
        }
    }
    let mut body_inspection = modular_inspection.clone();
    if let Some(inspection) = body_inspection.as_mut() {
        inspection.set_rules_version(module_rule_settings.and_then(|(_, _, version, _)| version));
    }
    let mut observed = false;
    let mut body_window_count = 0usize;
    let inspect = body_inspection.as_ref();
    let mode = state.mode;
    let audit_ref = &audit;
    let mut inspect_window = |bytes: Bytes| {
        let local_rule = if modules.is_none()
            && !observed
            && let Some(rule) = if body_window_count == 0 {
                rules.request_body(&bytes, "text/plain", &scope)
            } else {
                rules.request_body_window(&bytes, "text/plain", &scope)
            } {
            observed = true;
            Some(rule)
        } else {
            None
        };
        body_window_count += 1;
        async move {
            let mut local = Ok(());
            if let Some(rule) = local_rule
                && let Some(response) = Detection::Rule(rule).apply(audit_ref, mode, false).await
            {
                local = Err(Box::new(response));
            }
            if let (Some(clients), Some(inspection)) = (modules, inspect) {
                let result = clients.windows(inspection, SamplePhase::Body, &bytes).await;
                if let Some(response) =
                    module_gate(clients, audit_ref, "rule-engine", mode, result, false, true).await
                {
                    return Err(Box::new(response));
                }
            }
            local
        }
    };
    let mut archive_count = 0usize;
    let scope_ref = &scope;
    let mut inspect_archive = |bytes: Bytes| {
        archive_count += 1;
        let archive_limit_exceeded = archive_count > 8;
        let archive_memory = state.inspection_memory.reserve_buffer(4 * 1024 * 1024).ok();
        async move {
            if archive_limit_exceeded {
                return Err(Box::new(error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too many ZIP archives in request",
                )));
            }
            let Some(_archive_memory) = archive_memory else {
                return Err(Box::new(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "archive inspection capacity unavailable",
                )));
            };
            let archive_bytes = bytes.clone();
            let members =
                tokio::task::spawn_blocking(move || body_inspect::zip_members(&archive_bytes))
                    .await
                    .map_err(|_| {
                        Box::new(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "archive inspection worker unavailable",
                        ))
                    })?
                    .map_err(|failure| {
                        let (status, message) = match failure {
                            body_inspect::ArchiveError::Invalid => {
                                (StatusCode::BAD_REQUEST, "invalid ZIP archive")
                            }
                            body_inspect::ArchiveError::Unsupported => (
                                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                                "unsupported ZIP archive feature",
                            ),
                            body_inspect::ArchiveError::Limit => (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "ZIP archive inspection limit exceeded",
                            ),
                        };
                        Box::new(error(status, message))
                    })?;
            for member in members {
                if member.unsafe_entry
                    && let Some(response) = Detection::ArchiveExtractionRisk
                        .apply(audit_ref, mode, false)
                        .await
                {
                    return Err(Box::new(response));
                }
                for data in [
                    Bytes::copy_from_slice(member.name.as_bytes()),
                    member.content,
                ] {
                    if let Some(rule) = rules.request_body(&data, "text/plain", scope_ref)
                        && let Some(response) =
                            Detection::Rule(rule).apply(audit_ref, mode, false).await
                    {
                        return Err(Box::new(response));
                    }
                    if let (Some(clients), Some(inspection)) = (modules, inspect) {
                        let result = clients.windows(inspection, SamplePhase::Body, &data).await;
                        if let Some(response) = module_gate(
                            clients,
                            audit_ref,
                            "rule-engine",
                            mode,
                            result,
                            false,
                            true,
                        )
                        .await
                        {
                            return Err(Box::new(response));
                        }
                    }
                }
            }
            Ok(())
        }
    };
    let mut outgoing_body = if buffer_body {
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        let bytes =
            match tokio::time::timeout_at(deadline, to_bytes(incoming_body, body_scan_limit)).await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                }
                Ok(Err(_)) if content_length.is_none() && structured => {
                    return blocked(
                        &audit,
                        "limit",
                        "inspection-body-too-large",
                        error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "structured body exceeds inspection limit",
                        ),
                    )
                    .await;
                }
                Ok(Err(_)) | Err(_) => {
                    return error(StatusCode::BAD_REQUEST, "could not read request body");
                }
            };
        if multipart_body_route && boundary.is_none() {
            boundary = body_inspect::sniff_multipart_boundary(&bytes);
            if boundary.is_none() {
                return error(StatusCode::BAD_REQUEST, "invalid multipart request body");
            }
        }
        if (xml_body_route || media.contains("xml"))
            && (crate::rules::xml_contains_unsupported_entities(&bytes)
                || crate::rules::xml_contains_xinclude(&bytes))
        {
            if let Some(response) = Detection::UnsafeXml.apply(&audit, state.mode, false).await {
                return response;
            }
        }
        let zip_body =
            archive_body || (boundary.is_none() && body_inspect::is_zip_candidate(&bytes));
        if xml_body_route && zip_body {
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "XML body route does not accept archive content",
            );
        }
        if zip_body && let Err(response) = inspect_archive(bytes.clone()).await {
            return *response;
        }
        if boundary.is_some() {
            let inspection = if requires_full_body_scan {
                body_inspect::inspect_buffered_multipart(
                    bytes.clone(),
                    boundary.as_deref().unwrap_or_default(),
                    &mut inspect_window,
                    &mut inspect_archive,
                )
                .await
            } else {
                body_inspect::inspect_stream_async(
                    Body::from(bytes.clone()),
                    bytes.len() as u64,
                    boundary.as_deref(),
                    None,
                    &mut inspect_window,
                )
                .await
            };
            match inspection {
                Ok(()) => {}
                Err(body_inspect::Failure::UnsafeXml) => {
                    if let Some(response) =
                        Detection::UnsafeXml.apply(&audit, state.mode, false).await
                    {
                        return response;
                    }
                }
                Err(failure) => return inspection_failure(failure),
            }
        } else if let (Some(clients), Some(inspection)) = (modules, inspect) {
            let result = if structured && bytes.len() <= clients.sample_bytes {
                let content_type = if inspection_media.contains("json") {
                    Some("application/json")
                } else if inspection_media.contains("xml") {
                    Some("application/xml")
                } else {
                    None
                };
                clients.inspect(inspection, &bytes, content_type).await
            } else {
                let text = crate::rules::inspectable_text(&bytes, inspection_media);
                clients
                    .windows(inspection, SamplePhase::Body, text.as_bytes())
                    .await
            };
            if let Some(response) =
                module_gate(clients, &audit, "rule-engine", mode, result, false, true).await
            {
                return response;
            }
        } else if let Some(rule) = rules.request_body(&bytes, inspection_media, &scope)
            && let Some(response) = Detection::Rule(rule).apply(&audit, state.mode, false).await
        {
            return response;
        }
        Body::from(bytes)
    } else {
        incoming_body
    };
    if stream_body {
        let (scan_body, spool, quota_exceeded) =
            match crate::request_spool::writer(outgoing_body, &state.request_spool) {
                Ok(spool) => spool,
                Err(_) => return request_spool_unavailable(&audit).await,
            };
        let sample_limit = modules.map_or(256 * 1024, |clients| clients.sample_bytes);
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        if let Some(encoding) = content_encoding {
            let drain = async {
                let mut input = scan_body.into_data_stream();
                let mut received = 0u64;
                while let Some(item) = input.next().await {
                    let chunk = item.map_err(std::io::Error::other)?;
                    received = received
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
                    if content_length.is_some_and(|length| received > length) {
                        return Err(std::io::Error::other("request body exceeds content length"));
                    }
                }
                if content_length.is_some_and(|length| received != length) {
                    return Err(std::io::Error::other("request body length mismatch"));
                }
                Ok::<_, std::io::Error>(())
            };
            match tokio::time::timeout_at(deadline, drain).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return request_spool_unavailable(&audit).await;
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                }
                Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "could not read request body"),
                Err(_) if upload => {
                    return error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                }
                Err(_) => {
                    return error(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
                }
            }
            if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                return request_spool_unavailable(&audit).await;
            }
            if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
            }
            let compressed = match crate::request_spool::reader(spool.clone()).await {
                Ok(body) => body,
                Err(_) => return request_spool_unavailable(&audit).await,
            };
            let decoder_memory = match state
                .inspection_memory
                .reserve_buffer(encoding.decoder_memory_bytes())
            {
                Ok(permit) => permit,
                Err(()) => return inspection_memory_unavailable(&audit).await,
            };
            let decoded_result = tokio::time::timeout_at(
                deadline,
                crate::request_spool::decode_body(compressed, encoding, body_scan_limit),
            )
            .await;
            drop(decoder_memory);
            let decoded = match decoded_result {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(io_error)) if io_error.kind() == std::io::ErrorKind::FileTooLarge => {
                    return blocked(
                        &audit,
                        "limit",
                        "inspection-body-too-large",
                        error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "decoded body exceeds inspection limit",
                        ),
                    )
                    .await;
                }
                Ok(Err(_)) => {
                    return error(StatusCode::BAD_REQUEST, "invalid compressed request body");
                }
                Err(_) if upload => {
                    return error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                }
                Err(_) => {
                    return error(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
                }
            };
            if multipart_body_route && boundary.is_none() {
                boundary = body_inspect::sniff_multipart_boundary(&decoded);
                if boundary.is_none() {
                    return error(StatusCode::BAD_REQUEST, "invalid multipart request body");
                }
            }
            if let Some(boundary) = boundary.as_deref() {
                match body_inspect::inspect_buffered_multipart(
                    decoded.clone(),
                    boundary,
                    &mut inspect_window,
                    &mut inspect_archive,
                )
                .await
                {
                    Ok(()) => {}
                    Err(body_inspect::Failure::UnsafeXml) => {
                        if let Some(response) =
                            Detection::UnsafeXml.apply(&audit, state.mode, false).await
                        {
                            return response;
                        }
                    }
                    Err(failure) => return inspection_failure(failure),
                }
            } else {
                if (xml_body_route || media.contains("xml"))
                    && (crate::rules::xml_contains_unsupported_entities(&decoded)
                        || crate::rules::xml_contains_xinclude(&decoded))
                    && let Some(response) =
                        Detection::UnsafeXml.apply(&audit, state.mode, false).await
                {
                    return response;
                }
                let zip_body = archive_body || body_inspect::is_zip_candidate(&decoded);
                if xml_body_route && zip_body {
                    return error(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "XML body route does not accept archive content",
                    );
                }
                if zip_body {
                    match tokio::time::timeout_at(
                        deadline,
                        inspect_archive(Bytes::copy_from_slice(&decoded)),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(response)) => return *response,
                        Err(_) => {
                            return error(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body inspection timed out",
                            );
                        }
                    }
                }
                if let (Some(clients), Some(inspection)) = (modules, inspect) {
                    let result = if structured && decoded.len() <= clients.sample_bytes {
                        let content_type = if inspection_media.contains("json") {
                            Some("application/json")
                        } else if inspection_media.contains("xml") {
                            Some("application/xml")
                        } else {
                            None
                        };
                        match tokio::time::timeout_at(
                            deadline,
                            clients.inspect(inspection, &decoded, content_type),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => {
                                return error(
                                    StatusCode::REQUEST_TIMEOUT,
                                    "request body inspection timed out",
                                );
                            }
                        }
                    } else {
                        let text = crate::rules::inspectable_text(&decoded, inspection_media);
                        match tokio::time::timeout_at(
                            deadline,
                            clients.windows(inspection, SamplePhase::Body, text.as_bytes()),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => {
                                return error(
                                    StatusCode::REQUEST_TIMEOUT,
                                    "request body inspection timed out",
                                );
                            }
                        }
                    };
                    match tokio::time::timeout_at(
                        deadline,
                        module_gate(clients, &audit, "rule-engine", mode, result, false, true),
                    )
                    .await
                    {
                        Ok(Some(response)) => return response,
                        Ok(None) => {}
                        Err(_) => {
                            return error(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body inspection timed out",
                            );
                        }
                    }
                } else if let Some(rule) = rules.request_body(&decoded, inspection_media, &scope)
                    && let Some(response) =
                        Detection::Rule(rule).apply(&audit, state.mode, false).await
                {
                    return response;
                }
            }
            outgoing_body = match crate::request_spool::reader(spool).await {
                Ok(body) => body,
                Err(_) => return request_spool_unavailable(&audit).await,
            };
            stream_body = false;
            read_deadline = None;
        } else {
            let scan = body_inspect::inspect_stream_async_with_length_and_sample_limit(
                scan_body,
                content_length,
                None,
                None,
                sample_limit,
                &mut inspect_window,
            );
            match tokio::time::timeout_at(deadline, scan).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return request_spool_unavailable(&audit).await;
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
                }
                Ok(Err(body_inspect::Failure::Blocked(response))) => return *response,
                Ok(Err(failure)) => return inspection_failure(failure),
                Err(_) if upload => {
                    return error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                }
                Err(_) => {
                    return error(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
                }
            }
            outgoing_body = match crate::request_spool::reader(spool).await {
                Ok(body) => body,
                Err(_) => return request_spool_unavailable(&audit).await,
            };
            stream_body = false;
            read_deadline = None;
        }
    }
    let original_host = original_authority(&parts.uri, &parts.headers);
    if modules.is_none()
        && scope.category_enabled("path_shield")
        && let Some(response) = state
            .shield_response(
                &audit,
                &target_uri,
                &method,
                &parts.headers,
                original_host.as_ref(),
                forwarded_proto.to_str().unwrap_or("http"),
            )
            .await
    {
        return response;
    }
    if let Some(clients) = modules
        && let Err(status) = clients
            .observe_challenge(&site.site.name, client_ip, "clean")
            .await
    {
        return module_unavailable("challenge", status);
    }
    let assertion = if modules.is_some() || site.site.identity != Some(false) {
        let value = if let Some(clients) = modules {
            match clients.identity_assertion(client_ip).await {
                Ok(value) => value,
                Err(status) => {
                    tracing::debug!(code = %status.code(), "WAF identity unavailable");
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "client identity unavailable",
                    );
                }
            }
        } else if let Some(identity) = &state.identity {
            let history = match &state.visitor_history {
                Some(store) => store.touch(client_ip).await.map(Some),
                None => Ok(None),
            };
            match identity.assertion_with_history(client_ip, history).await {
                Ok(value) => Some(value),
                Err(reason) => {
                    tracing::debug!(reason, "WAF identity unavailable");
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "client identity unavailable",
                    );
                }
            }
        } else {
            None
        };
        value.map(|value| HeaderValue::from_str(&value).expect("base64 identity assertion"))
    } else {
        None
    };
    let websocket_inspection_enabled =
        modules.is_some() || !has_detection || state.mode == Mode::Monitor;
    let websocket_memory = if handshake.is_some() && websocket_inspection_enabled {
        let max_message =
            modules.map_or(websocket::MAX_MESSAGE_SIZE, |clients| clients.sample_bytes);
        match state.inspection_memory.reserve_buffer(max_message) {
            Ok(permit) => Some(permit),
            Err(()) => return inspection_memory_unavailable(&audit).await,
        }
    } else {
        None
    };
    let Ok(upstream_permit) = state.upstreams.acquire(&target) else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream concurrency limit reached",
        );
    };
    let mut permits = (
        permit,
        upstream_permit,
        request_inspection_memory,
        response_inspection_memory,
        websocket_memory,
    );
    let (upstream_input, inspection) = if stream_body {
        let (sender, checked) = body_inspect::channel();
        let skip = CancellationToken::new();
        (checked, Some((outgoing_body, sender, skip)))
    } else {
        (outgoing_body, None)
    };
    let upstream_length = if body_present {
        content_length
    } else {
        Some(0)
    };
    let (upstream_body, complete) = upstream::request_body(upstream_input, upstream_length);
    strip_hop_headers(&mut parts.headers);
    if let Some(length) = content_length {
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    for name in [
        "forwarded",
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        identity::HEADER,
        "cf-connecting-ip",
    ] {
        parts.headers.remove(name);
    }
    if let Some(host) = original_host {
        parts.headers.insert(header::HOST, host.clone());
        parts.headers.insert("x-forwarded-host", host);
    }
    let forwarded_ip = HeaderValue::from_str(&format!("{client_ip}, {}", peer.ip())).unwrap();
    parts
        .headers
        .insert("x-forwarded-for", forwarded_ip.clone());
    parts.headers.insert("x-real-ip", forwarded_ip);
    parts.headers.insert("x-forwarded-proto", forwarded_proto);
    if let Some(assertion) = assertion {
        parts.headers.insert(identity::HEADER, assertion);
    }
    if handshake.is_some() {
        parts.headers.remove("sec-websocket-extensions");
        websocket::set_upgrade_headers(&mut parts.headers);
    }

    let is_head = parts.method == Method::HEAD;
    let request_user_agent = user_agent(&parts.headers).to_owned();
    let mut request = state
        .upstreams
        .client
        .request(parts.method, target)
        .headers(parts.headers)
        .body(upstream_body);
    if handshake.is_some() {
        request = request.version(Version::HTTP_11);
    }
    let started = tokio::time::Instant::now();
    let header_timeout = state.upstreams.header_timeout(upload);
    let result = if let Some((body, sender, skip)) = inspection {
        let complete_scan = |result| async {
            match result {
                Err(_) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await)
                }
                Err(body_inspect::Failure::UnsafeXml) => Detection::UnsafeXml
                    .apply(&audit, state.mode, false)
                    .await
                    .map_or(Ok(()), Err),
                Err(body_inspect::Failure::Invalid) => {
                    Err(error(StatusCode::BAD_GATEWAY, "upstream unavailable"))
                }
                Err(failure) => Err(inspection_failure(failure)),
                Ok(()) => Ok(()),
            }
        };
        let scanning = async {
            let sample_limit = modules.map_or(256 * 1024, |clients| clients.sample_bytes);
            let scan = body_inspect::inspect_stream_async_with_length_and_sample_limit(
                body,
                content_length,
                boundary.as_deref(),
                Some((sender, skip.clone())),
                sample_limit,
                inspect_window,
            );
            match read_deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, scan).await {
                    Ok(result) => complete_scan(result).await,
                    Err(_) if upload => {
                        Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"))
                    }
                    Err(_) => Err(error(
                        StatusCode::REQUEST_TIMEOUT,
                        "request body read timed out",
                    )),
                },
                None => complete_scan(scan.await).await,
            }
        };
        let sending = upstream::send(request, complete, None, header_timeout);
        tokio::pin!(scanning, sending);
        tokio::select! {
            biased;
            scan_result = &mut scanning => {
                if let Err(response) = scan_result {
                    return response;
                }
                sending.await
            }
            result = &mut sending => {
                match result {
                    Ok(sent) if sent.body_complete => {
                        if let Err(response) = scanning.await {
                            return response;
                        }
                        Ok(sent)
                    }
                    result => {
                        skip.cancel();
                        result
                    }
                }
            }
        }
    } else {
        let read_deadline = if buffer_body && !upload {
            None
        } else {
            read_deadline
        };
        upstream::send(request, complete, read_deadline, header_timeout).await
    };
    let response = match result {
        Ok(response) => response.response,
        Err(SendError::Upstream(_))
            if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) =>
        {
            return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
        }
        Err(SendError::Upstream(err)) => {
            let timed_out = err.is_timeout();
            warn!(site = %site.site.name, error = %err.without_url(), "upstream request failed");
            if timed_out {
                return error(StatusCode::GATEWAY_TIMEOUT, "upstream connection timed out");
            }
            return error(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
        Err(SendError::HeaderTimeout) => {
            return error(StatusCode::GATEWAY_TIMEOUT, "upstream timeout");
        }
        Err(SendError::ClientTimeout) if upload => {
            return error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
        }
        Err(SendError::ClientTimeout) => {
            return error(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
        }
        Err(SendError::Body) => {
            if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                return blocked(&audit, "limit", "body-too-large", body_too_large()).await;
            }
            return error(StatusCode::BAD_REQUEST, "request body could not be read");
        }
    };
    drop(permits.2.take());

    let status = response.status();
    let mut headers = response.headers().clone();
    if status != StatusCode::SWITCHING_PROTOCOLS && !state.paths.skip_response(target_uri.path()) {
        if let Some(clients) = modules {
            if module_rule_settings.is_some_and(|(_, _, _, enabled)| enabled) {
                let result = clients
                    .inspect_response_headers(
                        &site.site.name,
                        client_ip,
                        method.as_str(),
                        &target_uri,
                        status,
                        &headers,
                        None,
                    )
                    .await;
                if let Some(blocked_response) = module_gate(
                    clients,
                    &audit,
                    "rule-engine",
                    state.mode,
                    result,
                    true,
                    false,
                )
                .await
                {
                    return blocked_response;
                }
            }
        } else if rules.has_response_header_rules(status.as_u16(), &scope)
            && let Some(rule) = rules.response_headers(status.as_u16(), &headers, &scope)
            && let Some(blocked_response) =
                Detection::Rule(rule).apply(&audit, state.mode, true).await
        {
            crate::proxy_metrics::block("rule-engine");
            return blocked_response;
        }
    }
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let Some(handshake) = handshake.filter(|handshake| handshake.accepts(&headers)) else {
            return error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket handshake",
            );
        };
        strip_hop_headers(&mut headers);
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("sec-websocket-extensions");
        websocket::set_upgrade_headers(&mut headers);
        if !handshake.accepts(&headers) {
            return error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket handshake",
            );
        }
        let remaining = header_timeout.map_or(state.upstream_timeout, |budget| {
            budget.saturating_sub(started.elapsed())
        });
        let upstream = match timeout(remaining, response.upgrade()).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(_)) => {
                return error(StatusCode::BAD_GATEWAY, "upstream WebSocket upgrade failed");
            }
            Err(_) => {
                return error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream WebSocket upgrade timed out",
                );
            }
        };
        headers.insert("x-waf-site", site_header(site));
        let stop = state.modules.as_ref().map(|modules| modules.stop_token());
        drop(permits.3.take());
        let inspector = if let Some(clients) = &state.modules {
            Some(websocket::Inspector::modular(
                clients.clone(),
                site.site.name.clone(),
                client_ip,
                method.clone(),
                target_uri.path().to_owned(),
                target_uri.clone(),
                state.mode,
                state.events.clone(),
                state.inspection_memory.clone(),
            ))
        } else if !has_detection || state.mode == Mode::Monitor {
            Some(websocket::Inspector::new(
                rules.clone(),
                state.categories.clone(),
                state.exclusions.clone(),
                method.clone(),
                target_uri.path().to_owned(),
                site.site.name.clone(),
                client_ip,
                state.mode,
                state.events.clone(),
                state.inspection_memory.clone(),
            ))
        } else {
            None
        };
        handshake.tunnel(
            upstream,
            permits,
            &state.tunnels,
            state.upstream_timeout,
            stop,
            inspector,
        );
        let mut out = Response::new(Body::empty());
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        audit.observe(challenge::Observation::Clean);
        return out;
    }
    let response_inspection_enabled = !is_head
        && state.limits.response_inspection_bytes > 0
        && !state.paths.skip_response(target_uri.path())
        && (modules.is_some() || rules.has_response_body_rules(status.as_u16(), &scope));
    let response_has_body = response.content_length() != Some(0);
    if response_inspection_enabled && response_has_body && status == StatusCode::PARTIAL_CONTENT {
        if state.mode == Mode::Block {
            return blocked(
                &audit,
                "rule-engine",
                "partial-response-uninspectable",
                error(
                    StatusCode::BAD_GATEWAY,
                    "partial upstream response cannot be inspected safely",
                ),
            )
            .await;
        }
        audit.record(
            "rule-engine",
            "partial-response-uninspectable",
            "high",
            "monitored",
            "partial response was scanned independently from other ranges",
        );
    }
    let response_media = media_type(&headers);
    let encoded_response = response_has_content_encoding(&headers);
    let ambiguous_response_content_type = headers.get_all(header::CONTENT_TYPE).iter().count() > 1;
    if response_inspection_enabled && response_has_body && ambiguous_response_content_type {
        if state.mode == Mode::Block {
            return blocked(
                &audit,
                "rule-engine",
                "ambiguous-response-content-type",
                error(
                    StatusCode::BAD_GATEWAY,
                    "upstream response has ambiguous content type",
                ),
            )
            .await;
        }
        audit.record(
            "rule-engine",
            "ambiguous-response-content-type",
            "high",
            "monitored",
            "upstream response has ambiguous content type",
        );
    }
    let response_type_inspectable =
        !ambiguous_response_content_type && response_content_type_inspectable(&headers);
    let stream_kind = response_record_kind(&headers);
    if response_inspection_enabled
        && response_has_body
        && !ambiguous_response_content_type
        && response_streaming_content_type(&headers)
        && (stream_kind.is_none() || encoded_response)
    {
        if state.mode == Mode::Block {
            return blocked(
                &audit,
                "rule-engine",
                "streaming-response-uninspectable",
                error(
                    StatusCode::BAD_GATEWAY,
                    "streaming upstream response cannot be inspected",
                ),
            )
            .await;
        }
        audit.record(
            "rule-engine",
            "streaming-response-uninspectable",
            "high",
            "monitored",
            "streaming upstream response body was not inspected",
        );
    }
    if response_inspection_enabled
        && response_has_body
        && response_type_inspectable
        && encoded_response
    {
        if state.mode == Mode::Block {
            return blocked(
                &audit,
                "rule-engine",
                "encoded-response-uninspectable",
                error(
                    StatusCode::BAD_GATEWAY,
                    "upstream response encoding cannot be inspected",
                ),
            )
            .await;
        }
        audit.record(
            "rule-engine",
            "encoded-response-uninspectable",
            "high",
            "monitored",
            "upstream response encoding cannot be inspected",
        );
    }
    let inspect_response = response_inspection_enabled
        && response_has_body
        && !encoded_response
        && response_inspectable(&headers);
    let inspect_stream_response = response_inspection_enabled
        && response_has_body
        && !ambiguous_response_content_type
        && !encoded_response
        && stream_kind.is_some();
    let response_carry_bytes = if inspect_stream_response {
        let (width, unknown_version) = if modules.is_some() {
            let (_, width, version, _) = module_rule_settings.unwrap_or_default();
            (width, version.is_none())
        } else {
            (
                rules.max_response_body_match_bytes_for(status.as_u16(), &scope),
                false,
            )
        };
        let unsupported_width = unknown_version
            || width.is_none_or(|width| width > crate::rules::MAX_RULE_PATTERN_BYTES);
        if unsupported_width {
            if state.mode == Mode::Block {
                return blocked(
                    &audit,
                    "rule-engine",
                    "stream-response-rule-width-unknown",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "response stream rules cannot be inspected safely",
                    ),
                )
                .await;
            }
            audit.record(
                "rule-engine",
                "stream-response-rule-width-unknown",
                "high",
                "monitored",
                "response stream rule width is unknown; bounded overlap used",
            );
        }
        width
            .unwrap_or(crate::rules::MAX_RULE_PATTERN_BYTES)
            .saturating_sub(1)
            .min(crate::rules::MAX_RULE_PATTERN_BYTES.saturating_sub(1))
    } else {
        0
    };
    let response_inspection_limit = state.limits.response_inspection_bytes;
    if inspect_response
        && response
            .content_length()
            .is_some_and(|length| length > response_inspection_limit as u64)
    {
        return blocked(
            &audit,
            "limit",
            "response-inspection-limit",
            error(
                StatusCode::BAD_GATEWAY,
                "upstream response exceeds inspection limit",
            ),
        )
        .await;
    }
    if !inspect_response && !inspect_stream_response {
        drop(permits.3.take());
    }
    let response_body_timeout = state
        .upstreams
        .header_timeout(false)
        .unwrap_or(state.upstream_timeout);
    let mut upstream_stream = response.bytes_stream();
    let (prefix, remainder) = if inspect_response {
        let prefix_read = read_prefix(&mut upstream_stream, response_inspection_limit);
        let deadline =
            upload_deadline.unwrap_or_else(|| tokio::time::Instant::now() + response_body_timeout);
        match tokio::time::timeout_at(deadline, prefix_read).await {
            Err(_) => {
                return error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream response body timed out",
                );
            }
            Ok(Ok((prefix, remainder))) => {
                if !remainder.is_empty() {
                    return blocked(
                        &audit,
                        "limit",
                        "response-inspection-limit",
                        error(
                            StatusCode::BAD_GATEWAY,
                            "upstream response exceeds inspection limit",
                        ),
                    )
                    .await;
                }
                if body_inspect::is_zip_candidate(&prefix) {
                    let Some(_archive_memory) = state
                        .inspection_memory
                        .reserve_buffer(body_inspect::MAX_ARCHIVE_EXPANDED_BYTES)
                        .ok()
                    else {
                        return inspection_memory_unavailable(&audit).await;
                    };
                    let archive = prefix.clone();
                    let archive_result =
                        tokio::task::spawn_blocking(move || body_inspect::zip_members(&archive))
                            .await;
                    let members = match archive_result {
                        Ok(Ok(members)) => members,
                        _ if state.mode == Mode::Block => {
                            return blocked(
                                &audit,
                                "limit",
                                "response-archive-uninspectable",
                                error(
                                    StatusCode::BAD_GATEWAY,
                                    "upstream response archive cannot be inspected",
                                ),
                            )
                            .await;
                        }
                        _ => {
                            audit.record(
                                "limit",
                                "response-archive-uninspectable",
                                "high",
                                "monitored",
                                "upstream response archive cannot be inspected",
                            );
                            Vec::new()
                        }
                    };
                    for member in members {
                        if member.unsafe_entry
                            && let Some(response) = Detection::ArchiveExtractionRisk
                                .apply(&audit, state.mode, true)
                                .await
                        {
                            return response;
                        }
                        let name = Bytes::copy_from_slice(member.name.as_bytes());
                        if let Some(clients) = modules {
                            let Some(mut inspection) = modular_inspection.clone() else {
                                return module_unavailable(
                                    "rule-engine",
                                    tonic::Status::failed_precondition(
                                        "missing inspection context",
                                    ),
                                );
                            };
                            inspection.set_rules_version(None);
                            let result = clients
                                .windows(
                                    &inspection,
                                    SamplePhase::Response(status, &target_uri, "text/plain"),
                                    &name,
                                )
                                .await;
                            if let Some(response) = module_gate(
                                clients,
                                &audit,
                                "rule-engine",
                                state.mode,
                                result,
                                true,
                                false,
                            )
                            .await
                            {
                                return response;
                            }
                        } else if let Some(rule) = rules.response_body_media(
                            i64::from(status.as_u16()),
                            &name,
                            "text/plain",
                            &scope,
                        ) && let Some(response) =
                            Detection::Rule(rule).apply(&audit, state.mode, true).await
                        {
                            crate::proxy_metrics::block("rule-engine");
                            return response;
                        }
                        if body_inspect::is_zip_candidate(&member.content) {
                            continue;
                        }
                        let member = member.content;
                        if let Some(clients) = modules {
                            let Some(mut inspection) = modular_inspection.clone() else {
                                return module_unavailable(
                                    "rule-engine",
                                    tonic::Status::failed_precondition(
                                        "missing inspection context",
                                    ),
                                );
                            };
                            inspection.set_rules_version(None);
                            let result = clients
                                .windows(
                                    &inspection,
                                    SamplePhase::Response(status, &target_uri, "text/plain"),
                                    &member,
                                )
                                .await;
                            if let Some(response) = module_gate(
                                clients,
                                &audit,
                                "rule-engine",
                                state.mode,
                                result,
                                true,
                                false,
                            )
                            .await
                            {
                                return response;
                            }
                        } else if let Some(rule) = rules.response_body_media(
                            i64::from(status.as_u16()),
                            &member,
                            "text/plain",
                            &scope,
                        ) && let Some(response) =
                            Detection::Rule(rule).apply(&audit, state.mode, true).await
                        {
                            crate::proxy_metrics::block("rule-engine");
                            return response;
                        }
                    }
                }
                if let Some(clients) = modules {
                    let Some(mut response_inspection) = modular_inspection.clone() else {
                        return module_unavailable(
                            "rule-engine",
                            tonic::Status::failed_precondition("missing inspection context"),
                        );
                    };
                    let (_, response_width, _, _) = module_rule_settings.unwrap_or_default();
                    response_inspection.set_rules_version(None);
                    if prefix.len() > clients.sample_bytes {
                        let window = clients.sample_bytes.max(4097);
                        let overlap = crate::rules::MAX_BASE64_RULE_OVERLAP_BYTES.min(window - 1);
                        if response_width.is_none_or(|width| width > overlap.saturating_add(1)) {
                            return blocked(
                                &audit,
                                "limit",
                                "response-inspection-limit",
                                error(
                                    StatusCode::BAD_GATEWAY,
                                    "response cannot be fully inspected within module limits",
                                ),
                            )
                            .await;
                        }
                    }
                    let result = clients
                        .windows(
                            &response_inspection,
                            SamplePhase::Response(status, &target_uri, &response_media),
                            &prefix,
                        )
                        .await;
                    if let Some(response) =
                        module_gate(clients, &audit, "rule-engine", mode, result, true, false).await
                    {
                        return response;
                    }
                } else {
                    if let Some(rule) = rules.response_body_media(
                        i64::from(status.as_u16()),
                        &prefix,
                        &response_media,
                        &scope,
                    ) && let Some(response) =
                        Detection::Rule(rule).apply(&audit, state.mode, true).await
                    {
                        crate::proxy_metrics::block("rule-engine");
                        return response;
                    }
                }
                (prefix, remainder)
            }
            Ok(Err(_)) => {
                return error(
                    StatusCode::BAD_GATEWAY,
                    "upstream body could not be inspected",
                );
            }
        }
    } else {
        (Bytes::new(), Bytes::new())
    };

    let response_stream: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + '_>> =
        if inspect_stream_response {
            let scanner = ResponseRecordScanner {
                input: Box::pin(stream::empty::<Result<Bytes, std::io::Error>>()),
                kind: stream_kind.expect("stream response kind"),
                media: response_media,
                first_record: true,
                chunk: Bytes::new(),
                pending: BytesMut::new(),
                carry: BytesMut::new(),
                max_record_bytes: response_inspection_limit,
                carry_bytes: response_carry_bytes,
                finished: false,
                matched: false,
                rules: rules.clone(),
                categories: state.categories.clone(),
                exclusions: state.exclusions.clone(),
                method: method.clone(),
                uri: target_uri.clone(),
                status,
                site: site.site.name.clone(),
                client_ip,
                user_agent: request_user_agent,
                mode: state.mode,
                events: state.events.clone(),
                challenge: state.challenge.clone(),
                database: state.events.database.clone(),
                modules: state.modules.clone(),
                rules_version: module_rule_settings.and_then(|(_, _, version, _)| version),
            };
            let upstream_stream = timeout_response_chunks(upstream_stream, response_body_timeout);
            let scanned = inspect_response_records(upstream_stream, scanner);
            Box::pin(scanned.map(move |chunk| {
                let _permits = &permits;
                chunk
            }))
        } else {
            let forwarded = stream::iter(
                [prefix, remainder]
                    .into_iter()
                    .filter(|bytes| !bytes.is_empty())
                    .map(Ok),
            )
            .chain(upstream_stream)
            .map(move |chunk| {
                let _permits = &permits;
                chunk
            });
            Box::pin(forwarded.map(|item| item.map_err(std::io::Error::other)))
        };
    let response_stream = if let Some(deadline) = upload_deadline {
        let input = Box::pin(response_stream.map(|item| item.map_err(std::io::Error::other)));
        Box::pin(stream::unfold(
            (input, deadline, false),
            |(mut input, deadline, stopped)| async move {
                if stopped {
                    return None;
                }
                let (item, stopped) = tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(deadline) => (
                        Some(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upload timed out",
                        ))),
                        true,
                    ),
                    item = input.next() => (item, false),
                };
                item.map(|item| (item, (input, deadline, stopped)))
            },
        )) as Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
    } else if inspect_stream_response {
        response_stream
    } else {
        Box::pin(stream::unfold(
            (response_stream, false),
            move |(mut input, stopped)| async move {
                if stopped {
                    return None;
                }
                match timeout(response_body_timeout, input.next()).await {
                    Ok(Some(item)) => Some((item, (input, false))),
                    Ok(None) => None,
                    Err(_) => Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream response body timed out",
                        )),
                        (input, true),
                    )),
                }
            },
        )) as Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
    };
    let mut out = Response::new(Body::from_stream(response_stream));
    *out.status_mut() = status;
    strip_hop_headers(&mut headers);
    headers.insert("x-waf-site", site_header(site));
    *out.headers_mut() = headers;
    if !inspect_stream_response {
        audit.observe(challenge::Observation::Clean);
    }
    out
}

fn inspection_failure(failure: body_inspect::Failure<Box<Response<Body>>>) -> Response<Body> {
    match failure {
        body_inspect::Failure::Blocked(response) => *response,
        body_inspect::Failure::Invalid => error(StatusCode::BAD_REQUEST, "invalid request body"),
        body_inspect::Failure::UnsafeXml => {
            error(StatusCode::BAD_REQUEST, "unsupported XML entity syntax")
        }
    }
}

async fn module_gate(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    mode: Mode,
    result: Result<modular_proxy::Decision, tonic::Status>,
    response_body: bool,
    body_inspection: bool,
) -> Option<Response<Body>> {
    match result {
        Ok(decision) if decision.allowed => None,
        Ok(decision) => {
            if mode == Mode::Monitor && matches!(stage, "rate-limit" | "ip-filter" | "rule-engine")
            {
                let reason = decision.reason.as_deref().unwrap_or("rejected");
                let (category, rule) = reason.split_once(':').unwrap_or((stage, reason));
                audit.record(category, rule, "medium", "monitored", "");
                record_module_monitored(clients, audit, stage, category, rule, reason).await;
                return None;
            }
            if matches!(
                decision.status(),
                StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
            ) && let Err(status) = clients
                .observe_challenge(audit.site, audit.client_ip(), "blocked")
                .await
            {
                warn!(code = %status.code(), "challenge observation failed");
            }
            if stage == "rule-engine"
                && !response_body
                && decision.status() == StatusCode::FORBIDDEN
                && let Some((category, rule)) = decision
                    .reason
                    .as_deref()
                    .and_then(|reason| reason.split_once(':'))
                && let Some(reputation) = &clients.reputation
                && let Err(status) = reputation
                    .strike(audit.client_ip(), audit.site, category, rule)
                    .await
            {
                warn!(code = %status.code(), "reputation strike failed");
            }
            Some(module_rejection(audit, stage, &decision, response_body, Some(clients)).await)
        }
        Err(_status) if response_body => Some(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "response protection unavailable",
        )),
        Err(_status) if body_inspection => Some(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "body protection unavailable",
        )),
        Err(error) => Some(module_unavailable(stage, error)),
    }
}

async fn module_rejection(
    audit: &Audit<'_>,
    stage: &str,
    decision: &modular_proxy::Decision,
    response_body: bool,
    clients: Option<&Clients>,
) -> Response<Body> {
    crate::proxy_metrics::block(stage);
    let reason = decision.reason.as_deref().unwrap_or("rejected");
    let (category, rule) = reason.split_once(':').unwrap_or((stage, reason));
    let ray = audit
        .record_and_persist(category, rule, "medium", "blocked", "")
        .await;
    if let Some(clients) = clients {
        let emit = !response_body;
        record_module_blocked(clients, audit, stage, category, rule, reason, emit).await;
    }
    if response_body {
        return withheld_response();
    }
    let status = decision.status();
    let body = if matches!(
        status,
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    ) {
        let response_category = reason.split(':').next().unwrap_or(reason);
        serde_json::json!({"error":"request blocked by waf", "reason":response_category})
    } else {
        serde_json::json!({"error":reason})
    };
    let mut response = (status, axum::Json(body)).into_response();
    if let Some(retry) = decision.retry_after.filter(|retry| *retry != 0) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry));
    }
    with_ray(response, ray)
}

async fn record_module_blocked(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    category: &str,
    rule: &str,
    reason: &str,
    emit: bool,
) {
    let event = audit.module_event(stage, category, rule, "blocked");
    clients
        .record_blocked(event, audit.site, audit.client_ip(), reason, stage, emit)
        .await;
}

async fn record_module_monitored(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    category: &str,
    rule: &str,
    reason: &str,
) {
    let event = audit.module_event(stage, category, rule, "monitored");
    clients
        .record_blocked(event, audit.site, audit.client_ip(), reason, stage, false)
        .await;
}

fn module_unavailable(stage: &str, status: tonic::Status) -> Response<Body> {
    warn!(stage, code = %status.code(), "WAF protection module unavailable");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "protection module unavailable",
    )
}

fn site_header(site: &SiteRuntime) -> HeaderValue {
    HeaderValue::from_str(&site.site.name).unwrap_or(HeaderValue::from_static("unknown"))
}

fn original_authority(uri: &axum::http::Uri, headers: &HeaderMap) -> Option<HeaderValue> {
    uri.authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        .or_else(|| headers.get(header::HOST).cloned())
}

async fn read_prefix(
    stream: &mut (impl futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin),
    limit: usize,
) -> reqwest::Result<(Bytes, Bytes)> {
    let mut prefix = bytes::BytesMut::new();
    loop {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let mut chunk = chunk?;
        let take = chunk.len().min(limit.saturating_sub(prefix.len()));
        prefix.extend_from_slice(&chunk.split_to(take));
        if !chunk.is_empty() {
            return Ok((prefix.freeze(), chunk));
        }
    }
    Ok((prefix.freeze(), Bytes::new()))
}

fn request_content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let value = values.next();
    if values.next().is_some()
        || (value.is_some() && headers.contains_key(header::TRANSFER_ENCODING))
    {
        return Err(());
    }
    value
        .map(|value| {
            std::str::from_utf8(value.as_bytes())
                .map_err(|_| ())?
                .trim_ascii()
                .parse::<u64>()
                .map_err(|_| ())
        })
        .transpose()
}

fn forwarded_proto(
    headers: &HeaderMap,
    trusted_peer: bool,
    ingress_tls: bool,
) -> Result<HeaderValue, ()> {
    if trusted_peer {
        let mut values = headers.get_all("x-forwarded-proto").iter();
        match (values.next(), values.next()) {
            (None, None) => {}
            (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"http") => {
                return Ok(HeaderValue::from_static("http"));
            }
            (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"https") => {
                return Ok(HeaderValue::from_static("https"));
            }
            _ => return Err(()),
        }
    }
    Ok(if ingress_tls {
        HeaderValue::from_static("https")
    } else {
        HeaderValue::from_static("http")
    })
}

fn request_framing_supported(headers: &HeaderMap, version: Version) -> bool {
    if !request_connection_supported(headers) {
        return false;
    }
    let mut transfer_encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(encoding) = transfer_encodings.next() {
        if version != Version::HTTP_11
            || transfer_encodings.next().is_some()
            || headers.contains_key(header::CONTENT_LENGTH)
            || !encoding
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"chunked")
        {
            return false;
        }
    }
    let mut te_values = headers.get_all("te").iter();
    if let Some(value) = te_values.next() {
        if !matches!(version, Version::HTTP_11 | Version::HTTP_2)
            || te_values.next().is_some()
            || !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"trailers")
        {
            return false;
        }
    }
    !headers.contains_key("trailer")
}

fn method_allowed(site: &Site, method: &Method) -> bool {
    site.allowed_methods
        .iter()
        .any(|allowed| allowed == method.as_str())
}

fn request_connection_supported(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .all(|token| {
            let token = token.trim_ascii();
            !token.is_empty() && HeaderName::from_bytes(token).is_ok()
        })
}

fn request_host_supported(headers: &HeaderMap, version: Version) -> bool {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(value) = values.next() else {
        return version != Version::HTTP_11;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    value.is_empty() || parse_host_authority(value).is_some()
}

fn parse_host_authority(value: &str) -> Option<http::uri::Authority> {
    let authority = value.parse::<http::uri::Authority>().ok()?;
    let host = authority.host();
    let suffix = authority.as_str().get(host.len()..)?;
    if authority.as_str().contains('@')
        || (suffix.starts_with(':') && authority.port_u16().is_none())
    {
        return None;
    }
    Some(authority)
}

fn request_authority_supported(uri: &Uri, headers: &HeaderMap, version: Version) -> bool {
    if version != Version::HTTP_2 {
        return true;
    }
    let (Some(authority), Some(value)) = (uri.authority(), headers.get(header::HOST)) else {
        return true;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let Some(host) = parse_host_authority(value) else {
        return false;
    };
    let default_port = match uri.scheme_str() {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    };
    authority.host().eq_ignore_ascii_case(host.host())
        && authority.port_u16().or(default_port) == host.port_u16().or(default_port)
}

async fn inspection_memory_unavailable(audit: &Audit<'_>) -> Response<Body> {
    let mut response = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "WAF inspection capacity exhausted",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    blocked(audit, "limit", "inspection-memory-limit", response).await
}

async fn request_spool_unavailable(audit: &Audit<'_>) -> Response<Body> {
    let mut response = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "WAF request inspection storage exhausted",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    blocked(audit, "limit", "request-spool-limit", response).await
}

fn body_limit(
    site: &Site,
    limits: &Limits,
    headers: &HeaderMap,
    path: &str,
    media: &str,
    multipart_route: bool,
) -> (u64, bool) {
    let mut limit = site.max_body_bytes.unwrap_or(limits.max_body_bytes);
    if headers.contains_key("next-action") {
        limit = site.max_action_bytes.unwrap_or(limits.max_action_bytes);
    }
    let multipart = media.starts_with("multipart/") || multipart_route;
    let upload = site.max_upload_bytes.unwrap_or(limits.max_upload_bytes);
    let is_multipart_upload = multipart && upload > 0;
    if is_multipart_upload {
        limit = upload;
    }
    let markers = site.chunk_paths.as_deref().unwrap_or(&limits.chunk_paths);
    let chunk = site.max_chunk_bytes.unwrap_or(limits.max_chunk_bytes);
    if chunk > 0 && (multipart || media == "application/octet-stream") {
        let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
        if markers
            .iter()
            .any(|marker| !marker.is_empty() && path.contains(marker))
        {
            return (chunk, true);
        }
    }
    (limit, is_multipart_upload)
}

fn request_head_inspection_bytes(request: &Request<Body>, target: &Uri) -> usize {
    let headers = request
        .headers()
        .iter()
        .fold(0usize, |bytes, (name, value)| {
            bytes
                .saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
                .saturating_add(4)
        });
    let uri_bytes = |uri: &Uri| {
        uri.scheme_str()
            .map_or(0, str::len)
            .saturating_add(
                uri.authority()
                    .map_or(0, |authority| authority.as_str().len()),
            )
            .saturating_add(
                uri.path_and_query()
                    .map_or(0, |path_and_query| path_and_query.as_str().len()),
            )
            .saturating_add(8)
    };
    headers
        .saturating_add(uri_bytes(request.uri()).max(uri_bytes(target)))
        .saturating_add(request.method().as_str().len())
        .saturating_add(64)
}

fn is_upload_operation(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let path = path.strip_suffix('/').unwrap_or(&path);
    [
        "/upload",
        "/upload/chunk/initiate",
        "/upload/chunk/upload",
        "/upload/chunk/complete",
        "/upload/chunk/abort",
        "/chunked/chunk",
        "/chunked/complete",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}
fn media_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn has_request_target_override(headers: &HeaderMap) -> bool {
    [
        "x-original-url",
        "x-original-uri",
        "x-rewrite-url",
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
        "x-original-method",
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

fn response_inspectable(headers: &HeaderMap) -> bool {
    !response_has_content_encoding(headers) && response_content_type_inspectable(headers)
}

fn response_content_type_inspectable(headers: &HeaderMap) -> bool {
    let media = media_type(headers);
    if matches!(
        media.as_str(),
        "application/x-ndjson" | "application/ndjson" | "application/json-seq"
    ) {
        return false;
    }
    if ["text/event-stream", "x-mixed-replace"]
        .into_iter()
        .any(|needle| header_contains_ascii(headers, &header::CONTENT_TYPE, needle))
    {
        return false;
    }
    media != "multipart/x-mixed-replace"
}

fn response_streaming_content_type(headers: &HeaderMap) -> bool {
    matches!(
        media_type(headers).as_str(),
        "text/event-stream"
            | "application/x-ndjson"
            | "application/ndjson"
            | "application/json-seq"
            | "multipart/x-mixed-replace"
    )
}

fn response_has_content_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return false;
    };
    !first.as_bytes().is_empty() || values.next().is_some()
}

#[derive(Clone, Copy)]
enum ResponseRecordKind {
    Sse,
    Ndjson,
    JsonSeq,
}

fn response_record_kind(headers: &HeaderMap) -> Option<ResponseRecordKind> {
    match media_type(headers).as_str() {
        "text/event-stream" => Some(ResponseRecordKind::Sse),
        "application/x-ndjson" | "application/ndjson" => Some(ResponseRecordKind::Ndjson),
        "application/json-seq" => Some(ResponseRecordKind::JsonSeq),
        _ => None,
    }
}

struct ResponseRecordScanner {
    input: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>,
    kind: ResponseRecordKind,
    media: String,
    first_record: bool,
    chunk: Bytes,
    pending: BytesMut,
    carry: BytesMut,
    max_record_bytes: usize,
    carry_bytes: usize,
    finished: bool,
    matched: bool,
    rules: RuleSet,
    categories: HashMap<String, bool>,
    exclusions: Vec<Exclusion>,
    method: Method,
    uri: http::Uri,
    status: StatusCode,
    site: String,
    client_ip: IpAddr,
    user_agent: String,
    mode: Mode,
    events: Arc<Store>,
    challenge: Option<Arc<challenge::Challenge>>,
    database: Option<Arc<crate::postgres::Database>>,
    modules: Option<Arc<Clients>>,
    rules_version: Option<u64>,
}

impl ResponseRecordScanner {
    async fn event(&mut self, category: &str, rule: &str, severity: &str, action: &str) {
        self.events.record_response_stream_rule(
            &self.site,
            self.client_ip,
            self.method.as_str(),
            self.uri.path(),
            category,
            rule,
            severity,
            action,
            &self.user_agent,
        );
        if action == "blocked"
            && let Some(challenge) = &self.challenge
        {
            challenge.observe(
                &self.site,
                self.client_ip,
                challenge::Observation::Blocked,
                self.database.as_deref(),
            );
            challenge.persist_blocked_risk(self.client_ip).await;
        }
        self.matched = true;
    }

    async fn inspect_record(&mut self, record: &Bytes) -> Result<(), std::io::Error> {
        let mut sample = BytesMut::with_capacity(self.carry.len() + record.len());
        sample.extend_from_slice(&self.carry);
        sample.extend_from_slice(record);
        let sample = sample.freeze();
        let event_data = matches!(self.kind, ResponseRecordKind::Sse)
            .then(|| sse_event_data(record, self.first_record))
            .flatten();
        let local_match = {
            let scope = Scope::new(
                &self.categories,
                &self.exclusions,
                &self.method,
                self.uri.path(),
            );
            self.rules
                .response_body_media(i64::from(self.status.as_u16()), record, &self.media, &scope)
                .or_else(|| {
                    (!self.carry.is_empty())
                        .then(|| {
                            self.rules.response_body_media(
                                i64::from(self.status.as_u16()),
                                &sample,
                                &self.media,
                                &scope,
                            )
                        })
                        .flatten()
                })
                .or_else(|| {
                    event_data.as_deref().and_then(|data| {
                        self.rules.response_body_media(
                            i64::from(self.status.as_u16()),
                            data,
                            &self.media,
                            &scope,
                        )
                    })
                })
                .map(|rule| {
                    (
                        rule.name.clone(),
                        rule.category.clone(),
                        rule.severity.clone(),
                    )
                })
        };
        if let Some((name, category, severity)) = local_match {
            let action = if self.mode == Mode::Block {
                "blocked"
            } else {
                "monitored"
            };
            self.event(&category, &name, &severity, action).await;
            if self.mode == Mode::Block {
                return Err(std::io::Error::other("response stream rule matched"));
            }
        }
        if let Some(clients) = self.modules.clone() {
            let inspection = Inspection::response(
                &self.site,
                self.client_ip,
                self.method.as_str(),
                &self.uri,
                self.rules_version,
            );
            let result = clients
                .windows(
                    &inspection,
                    SamplePhase::Response(self.status, &self.uri, &self.media),
                    record,
                )
                .await;
            let result =
                if matches!(&result, Ok(decision) if decision.allowed) && !self.carry.is_empty() {
                    clients
                        .windows(
                            &inspection,
                            SamplePhase::Response(self.status, &self.uri, &self.media),
                            &sample,
                        )
                        .await
                } else {
                    result
                };
            let result = if matches!(&result, Ok(decision) if decision.allowed)
                && let Some(data) = event_data.as_deref()
            {
                clients
                    .windows(
                        &inspection,
                        SamplePhase::Response(self.status, &self.uri, &self.media),
                        data,
                    )
                    .await
            } else {
                result
            };
            match result {
                Ok(decision) if decision.allowed => {}
                Ok(decision) => {
                    let reason = decision
                        .reason
                        .as_deref()
                        .unwrap_or("response-rule-matched");
                    let (category, rule) =
                        reason.split_once(':').unwrap_or(("rule-engine", reason));
                    let action = if self.mode == Mode::Block {
                        "blocked"
                    } else {
                        "monitored"
                    };
                    self.event(category, rule, "high", action).await;
                    if self.mode == Mode::Block {
                        return Err(std::io::Error::other("response stream rule matched"));
                    }
                }
                Err(status) => {
                    let action = if self.mode == Mode::Block {
                        "blocked"
                    } else {
                        "monitored"
                    };
                    self.event(
                        "rule-engine",
                        "stream-inspection-unavailable",
                        "high",
                        action,
                    )
                    .await;
                    if self.mode == Mode::Block {
                        return Err(std::io::Error::other(status));
                    }
                }
            }
        }
        let keep = self.carry_bytes.min(sample.len());
        self.carry.clear();
        self.carry
            .extend_from_slice(&sample[sample.len().saturating_sub(keep)..]);
        self.first_record = false;
        Ok(())
    }
}

fn sse_event_data(record: &[u8], first_record: bool) -> Option<Vec<u8>> {
    let mut bytes = if first_record {
        record.strip_prefix(b"\xef\xbb\xbf").unwrap_or(record)
    } else {
        record
    };
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let line_end = bytes
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(bytes.len());
        let line = &bytes[..line_end];
        bytes = &bytes[line_end..];
        if bytes.starts_with(b"\r\n") {
            bytes = &bytes[2..];
        } else if !bytes.is_empty() {
            bytes = &bytes[1..];
        }
        let Some(value) = line.strip_prefix(b"data") else {
            continue;
        };
        let value = if let Some(value) = value.strip_prefix(b":") {
            value.strip_prefix(b" ").unwrap_or(value)
        } else if value.is_empty() {
            b""
        } else {
            continue;
        };
        fields.push(value);
    }
    if fields.is_empty() {
        return None;
    }
    let length = fields.iter().map(|field| field.len()).sum::<usize>() + fields.len() - 1;
    let mut data = Vec::with_capacity(length);
    for (index, field) in fields.into_iter().enumerate() {
        if index != 0 {
            data.push(b'\n');
        }
        data.extend_from_slice(field);
    }
    Some(data)
}

fn response_record_end(kind: ResponseRecordKind, bytes: &[u8]) -> Option<usize> {
    match kind {
        ResponseRecordKind::Ndjson | ResponseRecordKind::JsonSeq => {
            memchr::memchr(b'\n', bytes).map(|index| index + 1)
        }
        ResponseRecordKind::Sse => {
            let mut start = 0;
            while start < bytes.len() {
                let offset = bytes[start..]
                    .iter()
                    .position(|byte| matches!(byte, b'\r' | b'\n'))?;
                let end = start + offset;
                let delimiter_end = if bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n') {
                    end + 2
                } else {
                    end + 1
                };
                if start == end {
                    return Some(delimiter_end);
                }
                start = delimiter_end;
            }
            None
        }
    }
}

fn timeout_response_chunks<S>(
    input: S,
    timeout: Duration,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
{
    Box::pin(stream::unfold(
        (Box::pin(input), timeout, false),
        |(mut input, timeout, stopped)| async move {
            if stopped {
                return None;
            }
            match tokio::time::timeout(timeout, input.next()).await {
                Ok(Some(Ok(chunk))) => Some((Ok(chunk), (input, timeout, false))),
                Ok(Some(Err(error))) => {
                    Some((Err(std::io::Error::other(error)), (input, timeout, true)))
                }
                Ok(None) => None,
                Err(_) => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response body timed out",
                    )),
                    (input, timeout, true),
                )),
            }
        },
    ))
}

fn inspect_response_records(
    input: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>,
    mut scanner: ResponseRecordScanner,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>> {
    scanner.input = input;
    Box::pin(stream::unfold(scanner, |mut scanner| async move {
        if scanner.finished {
            return None;
        }
        loop {
            if let Some(end) = response_record_end(scanner.kind, &scanner.pending) {
                if end > scanner.max_record_bytes {
                    scanner
                        .event("limit", "response-record-too-large", "high", "blocked")
                        .await;
                    scanner.finished = true;
                    return Some((
                        Err(std::io::Error::other(
                            "response stream record exceeds inspection limit",
                        )),
                        scanner,
                    ));
                }
                let record = scanner.pending.split_to(end).freeze();
                if let Err(error) = scanner.inspect_record(&record).await {
                    scanner.finished = true;
                    return Some((Err(error), scanner));
                }
                return Some((Ok(record), scanner));
            }
            if scanner.pending.len() > scanner.max_record_bytes {
                scanner
                    .event("limit", "response-record-too-large", "high", "blocked")
                    .await;
                scanner.finished = true;
                return Some((
                    Err(std::io::Error::other(
                        "response stream record exceeds inspection limit",
                    )),
                    scanner,
                ));
            }
            if !scanner.chunk.is_empty() {
                let room = scanner
                    .max_record_bytes
                    .saturating_add(1)
                    .saturating_sub(scanner.pending.len());
                let count = scanner.chunk.len().min(room);
                scanner.pending.extend_from_slice(&scanner.chunk[..count]);
                scanner.chunk = scanner.chunk.slice(count..);
                continue;
            }
            match scanner.input.next().await {
                Some(Ok(chunk)) => scanner.chunk = chunk,
                Some(Err(error)) => {
                    scanner.finished = true;
                    return Some((Err(std::io::Error::other(error)), scanner));
                }
                None if !scanner.pending.is_empty() => {
                    let record = scanner.pending.split().freeze();
                    scanner.finished = true;
                    if let Err(error) = scanner.inspect_record(&record).await {
                        return Some((Err(error), scanner));
                    }
                    return Some((Ok(record), scanner));
                }
                None => {
                    scanner.finished = true;
                    if !scanner.matched
                        && let Some(challenge) = &scanner.challenge
                    {
                        challenge.observe(
                            &scanner.site,
                            scanner.client_ip,
                            challenge::Observation::Clean,
                            scanner.database.as_deref(),
                        );
                    }
                    return None;
                }
            }
        }
    }))
}

fn header_contains_ascii(headers: &HeaderMap, name: &HeaderName, needle: &str) -> bool {
    headers.get(name).is_some_and(|value| {
        value
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
    })
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

enum Detection<'a> {
    Rule(&'a Rule),
    NextJs(&'static str),
    Shield(ShieldViolation),
    Ip,
    Reputation,
    SharedIp,
    MissingUserAgent,
    UnsupportedMethod,
    RequestTargetOverride,
    ArchiveExtractionRisk,
    UnsafeXml,
    Rate(Limit<'a>),
}

impl Detection<'_> {
    async fn apply(self, audit: &Audit<'_>, mode: Mode, response: bool) -> Option<Response<Body>> {
        let (rule, category, severity) = match &self {
            Self::Rule(rule) => (
                rule.name.as_str(),
                rule.category.as_str(),
                rule.severity.as_str(),
            ),
            Self::Ip => ("ip-blocklist", "ip_block", "medium"),
            Self::Reputation => ("reputation-ban", "reputation", "medium"),
            Self::SharedIp => ("ip-share:attacker", "ip_share", "medium"),
            Self::NextJs(name) => (*name, nextjs::CATEGORY, "high"),
            Self::Shield(violation) => (violation.decision().0, "path_shield", "medium"),
            Self::MissingUserAgent => ("empty-user-agent", "bad_user_agent", "medium"),
            Self::UnsupportedMethod => ("unsupported-http-method", "protocol", "medium"),
            Self::RequestTargetOverride => ("request-target-override", "protocol", "medium"),
            Self::ArchiveExtractionRisk => ("archive-extraction-risk", "path_traversal", "high"),
            Self::UnsafeXml => ("xml-entity-not-supported", "protocol", "high"),
            Self::Rate(violation) => (
                if violation.banned {
                    "rate-limit-ban"
                } else {
                    "rate-limit-exceeded"
                },
                "rate_limit",
                "medium",
            ),
        };
        let action = if mode == Mode::Block {
            "blocked"
        } else {
            "monitored"
        };
        let detail = match &self {
            Self::Rate(violation) => {
                format!("profile={} level={}", violation.profile, violation.level)
            }
            Self::Shield(violation) => violation.decision().1.into(),
            Self::ArchiveExtractionRisk => {
                "archive entry path or link may escape its extraction root".into()
            }
            _ if response => "response rule matched".into(),
            _ => String::new(),
        };
        let ray = if action == "blocked" {
            audit
                .record_and_persist(category, rule, severity, action, &detail)
                .await
        } else {
            audit.record(category, rule, severity, action, &detail)
        };
        if let Self::Rate(violation) = &self {
            warn!(site = %audit.site, rule, category, action, ?ray, profile = %violation.profile, level = violation.level, "WAF rate limit matched");
        } else {
            warn!(site = %audit.site, rule, category, severity, response, action, ?ray, "WAF policy matched");
        }
        if mode == Mode::Monitor {
            return None;
        }
        let response = match self {
            Self::Ip | Self::Reputation | Self::SharedIp => {
                error(StatusCode::FORBIDDEN, "client IP blocked")
            }
            Self::MissingUserAgent => error(StatusCode::FORBIDDEN, "user-agent required"),
            Self::UnsupportedMethod => error(StatusCode::FORBIDDEN, "HTTP method is not permitted"),
            Self::RequestTargetOverride => error(
                StatusCode::FORBIDDEN,
                "request target override is not permitted",
            ),
            Self::ArchiveExtractionRisk if response => withheld_response(),
            Self::ArchiveExtractionRisk => error(
                StatusCode::FORBIDDEN,
                "archive path escapes extraction root",
            ),
            Self::Rate(violation) => {
                let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    HeaderValue::from(violation.retry_after),
                );
                response
            }
            Self::Rule(_) if response => withheld_response(),
            Self::Rule(_) | Self::NextJs(_) | Self::UnsafeXml => {
                error(StatusCode::FORBIDDEN, "request blocked by waf")
            }
            Self::Shield(violation) => (
                StatusCode::FORBIDDEN,
                axum::Json(
                    serde_json::json!({"error": violation.decision().1, "reason": "path_shield"}),
                ),
            )
                .into_response(),
        };
        Some(with_ray(response, ray))
    }
}

async fn blocked(
    audit: &Audit<'_>,
    category: &str,
    rule: &str,
    response: Response<Body>,
) -> Response<Body> {
    with_ray(
        response,
        audit
            .record_and_persist(category, rule, "medium", "blocked", "")
            .await,
    )
}

fn with_ray(mut response: Response<Body>, ray: Option<String>) -> Response<Body> {
    if let Some(ray) = ray.and_then(|ray| HeaderValue::from_str(&ray).ok()) {
        response.headers_mut().insert("x-waf-ray", ray);
    }
    response
}

fn withheld_response() -> Response<Body> {
    let mut out = (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(serde_json::json!({"error": "response withheld by waf"})),
    )
        .into_response();
    out.headers_mut()
        .insert("x-waf-response-blocked", HeaderValue::from_static("1"));
    out
}

fn body_too_large() -> Response<Body> {
    error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "request body exceeds configured limit",
    )
}

fn error(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{message}\n")));
    *response.status_mut() = status;
    response
}

fn unknown_host() -> Response<Body> {
    let mut response = error(StatusCode::MISDIRECTED_REQUEST, "unknown host");
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn host_field_cardinality_and_http11_requirement_are_enforced() {
        let mut headers = HeaderMap::new();
        assert!(!request_host_supported(&headers, Version::HTTP_11));
        headers.insert(header::HOST, HeaderValue::from_static("one.example"));
        assert!(request_host_supported(&headers, Version::HTTP_11));
        headers.insert(header::HOST, HeaderValue::from_static("user@one.example"));
        assert!(!request_host_supported(&headers, Version::HTTP_11));
        headers.insert(header::HOST, HeaderValue::from_static("one.example:99999"));
        assert!(!request_host_supported(&headers, Version::HTTP_11));
        headers.insert(header::HOST, HeaderValue::from_static("one.example"));
        headers.append(header::HOST, HeaderValue::from_static("two.example"));
        assert!(!request_host_supported(&headers, Version::HTTP_11));
    }

    #[test]
    fn site_method_policy_defaults_to_common_methods_and_allows_configured_extensions() {
        let site: Site = serde_yaml::from_str(
            "name: test\nlisten: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        )
        .unwrap();
        assert!(method_allowed(&site, &Method::GET));
        assert!(method_allowed(&site, &Method::PATCH));
        assert!(!method_allowed(
            &site,
            &Method::from_bytes(b"PROPFIND").unwrap()
        ));
        let site: Site = serde_yaml::from_str(
            "name: test\nlisten: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nallowed_methods: [GET, PROPFIND]\n",
        )
        .unwrap();
        assert!(method_allowed(
            &site,
            &Method::from_bytes(b"PROPFIND").unwrap()
        ));
    }

    #[test]
    fn http2_host_must_match_authority_after_scheme_normalization() {
        let uri = "https://example.com/path".parse::<Uri>().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("EXAMPLE.COM:443"));
        assert!(request_authority_supported(&uri, &headers, Version::HTTP_2));
        headers.insert(header::HOST, HeaderValue::from_static("other.example"));
        assert!(!request_authority_supported(
            &uri,
            &headers,
            Version::HTTP_2
        ));
    }
}
