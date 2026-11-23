use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use reqwest::Url;
use tokio::{sync::Semaphore, time::timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::warn;

use crate::{
    body_inspect,
    client_ip::{Resolver, contains},
    config::{Config, Limits, Mode, Site, normalize_host},
    events::{Audit, Store},
    ingress::Peer,
    ip_share, nextjs,
    path_policy::{InspectionPaths, ShieldViolation},
    rate_limit::{Limit, RateDecision, RateLimiter},
    reputation,
    rule_bank::RuleBank,
    rules::{Exclusion, Rule, Scope},
    upstream::{self, SendError, Upstreams, duration},
    websocket::{self, Handshake},
};

struct SiteRuntime {
    site: Site,
    permits: Arc<Semaphore>,
}

pub struct AppState {
    sites: Vec<SiteRuntime>,
    client_ips: Resolver,
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
    block_empty_user_agent: bool,
    limits: Limits,
    inspection_timeout: Duration,
    upstream_timeout: Duration,
    read_timeout: Option<Duration>,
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
            upstream_timeout: Duration::from_secs(cfg.timeouts.upstream_seconds.max(1)),
            read_timeout: duration(cfg.timeouts.read_seconds),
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
        }
    }

    pub fn with_ip_policy(
        mut self,
        reputation: Option<Arc<reputation::Store>>,
        shared_ips: Option<Arc<ip_share::Lists>>,
    ) -> Self {
        self.reputation = reputation;
        self.shared_ips = shared_ips;
        self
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

pub async fn ready(State(state): State<Arc<AppState>>) -> (StatusCode, &'static str) {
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
    let read_deadline = state
        .read_timeout
        .map(|limit| tokio::time::Instant::now() + limit);
    let Some(site) = state.site(&request) else {
        return error(StatusCode::MISDIRECTED_REQUEST, "unknown host");
    };
    let client_ip = state.client_ips.resolve(request.headers(), peer.ip());
    let audit = state.events.audit(&site.site.name, client_ip, &request);
    if request.method() == Method::CONNECT {
        return error(StatusCode::NOT_IMPLEMENTED, "protocol upgrade unavailable");
    }
    if request.uri().to_string().len() > state.limits.max_url_length {
        return blocked(
            &audit,
            "limit",
            "url-too-long",
            error(
                StatusCode::URI_TOO_LONG,
                "request URL exceeds configured limit",
            ),
        );
    }
    let header_size: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if header_size > state.limits.max_header_bytes {
        return blocked(
            &audit,
            "limit",
            "headers-too-large",
            error(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "request headers exceed configured limit",
            ),
        );
    }
    let (upstream, target_uri) = match websocket::route(&site.site, request.uri()) {
        Ok(route) => route,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    if !site.site.allowed_paths.permits(target_uri.path()) {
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
        );
    }
    let handshake = match Handshake::read(&mut request) {
        Ok(handshake) => handshake,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let forwarded_proto = if state.ingress_tls
        || (state.client_ips.trusts(peer.ip())
            && request
                .headers()
                .get("x-forwarded-proto")
                .is_some_and(|proto| proto == "https"))
    {
        HeaderValue::from_static("https")
    } else {
        HeaderValue::from_static("http")
    };
    let media = media_type(request.headers());
    let (body_limit, upload_body) = body_limit(
        &site.site,
        &state.limits,
        request.headers(),
        target_uri.path(),
        &media,
    );
    let upload = upload_body || is_upload_operation(request.method(), target_uri.path());
    let content_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    if content_length.is_some_and(|length| length > body_limit) {
        return blocked(&audit, "limit", "body-too-large", body_too_large());
    }
    if content_length.is_none()
        && (request.headers().contains_key(header::TRANSFER_ENCODING)
            || request.body().size_hint().exact() != Some(0))
    {
        // axum/hyper knows whether the incoming body can contain data.
        return blocked(
            &audit,
            "limit",
            "content-length-required",
            error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body must declare content-length",
            ),
        );
    }

    let Ok(permit) = site.permits.clone().try_acquire_owned() else {
        return blocked(
            &audit,
            "limit",
            "concurrency-limit",
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "site concurrency limit reached",
            ),
        );
    };
    let allowed_ip = contains(&state.allow, client_ip);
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
        if allowed_ip {
            break 'checks None;
        }
        if contains(&state.block, client_ip) {
            break 'checks Some(Detection::Ip);
        }
        if state
            .reputation
            .as_ref()
            .is_some_and(|store| store.is_banned(client_ip))
        {
            break 'checks Some(Detection::Reputation);
        }
        let ua = request
            .headers()
            .get(header::USER_AGENT)
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .unwrap_or_default();
        if ua.is_empty() && state.block_empty_user_agent {
            break 'checks Some(Detection::MissingUserAgent);
        }
        if let Some(rule) = rules.user_agent(&ua, &scope) {
            break 'checks Some(Detection::Rule(rule));
        }
        if scope.category_enabled(nextjs::CATEGORY) {
            let path = nextjs::path(&target_uri);
            let normalized_scope = (path != target_uri.path())
                .then(|| Scope::decoded(&state.categories, &state.exclusions, &method, &path));
            if let Some(name) = nextjs::inspect(
                &target_uri,
                &path,
                &method,
                request.headers(),
                content_length.unwrap_or(0),
                site.site
                    .max_action_bytes
                    .unwrap_or(state.limits.max_action_bytes),
                normalized_scope.as_ref().unwrap_or(&scope),
            ) {
                break 'checks Some(Detection::NextJs(name));
            }
        }
        match state
            .limiter
            .decide(
                &site.site.name,
                rate_key(client_ip),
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
        if let Some(mode) = state
            .shared_ips
            .as_ref()
            .and_then(|lists| lists.attacker(client_ip, state.mode))
        {
            if mode == Mode::Block {
                break 'checks Some(Detection::SharedIp);
            }
            Detection::SharedIp.apply(&audit, mode, false);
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
    let inspect_requests = !allowed_ip && detection.is_none();
    if let Some(detection) = detection
        && let Some(response) = detection.apply(&audit, state.mode, false)
    {
        return response;
    }

    let (mut parts, incoming_body) = request.into_parts();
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

    let length = content_length.unwrap_or(0);
    let binary = media == "application/octet-stream"
        || ["image/", "audio/", "video/"]
            .iter()
            .any(|prefix| media.starts_with(prefix));
    let inspect_body =
        inspect_requests && length > 0 && rules.has_request_body_rules(&scope) && !binary;
    let mut boundary = None;
    if inspect_body {
        if parts
            .headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return blocked(
                &audit,
                "limit",
                "unsupported-body-encoding",
                error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "encoded request body cannot be inspected",
                ),
            );
        }
        if let Some(content_type) = parts.headers.get(header::CONTENT_TYPE) {
            let Some(content_type) = content_type
                .to_str()
                .ok()
                .filter(|value| value.parse::<mime::Mime>().is_ok())
            else {
                return error(StatusCode::BAD_REQUEST, "invalid request content type");
            };
            if media == "multipart/form-data" {
                let Some(value) = body_inspect::multipart_boundary(content_type) else {
                    return error(StatusCode::BAD_REQUEST, "invalid multipart boundary");
                };
                boundary = Some(value);
            }
        }
    }
    let limit = state.limits.request_inspection_bytes;
    let structured = media.contains("json")
        || media.contains("xml")
        || media == "application/x-www-form-urlencoded";
    if inspect_body && structured && length > limit as u64 {
        return blocked(
            &audit,
            "limit",
            "inspection-body-too-large",
            error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "structured body exceeds inspection limit",
            ),
        );
    }
    let buffer_body = inspect_body && length <= limit as u64;
    let stream_body = inspect_body && !buffer_body;
    let mut observed = false;
    let mut inspect_window = |bytes: &[u8]| {
        if !observed && let Some(rule) = rules.request_body(bytes, "text/plain", &scope) {
            observed = true;
            if let Some(response) = Detection::Rule(rule).apply(&audit, state.mode, false) {
                return Err(Box::new(response));
            }
        }
        Ok(())
    };
    let outgoing_body = if buffer_body {
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        let bytes = match tokio::time::timeout_at(deadline, to_bytes(incoming_body, limit)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "request body could not be read"),
            Err(_) => {
                return error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body inspection timed out",
                );
            }
        };
        if boundary.is_some() {
            if let Err(failure) = body_inspect::inspect_stream(
                Body::from(bytes.clone()),
                length,
                boundary.as_deref(),
                None,
                &mut inspect_window,
            )
            .await
            {
                return inspection_failure(failure);
            }
        } else if let Some(rule) = rules.request_body(&bytes, &media, &scope)
            && let Some(response) = Detection::Rule(rule).apply(&audit, state.mode, false)
        {
            return response;
        }
        Body::from(bytes)
    } else {
        incoming_body
    };
    let original_host = parts
        .uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        .or_else(|| parts.headers.get(header::HOST).cloned());
    if scope.category_enabled("path_shield") {
        let authority = original_host
            .as_ref()
            .and_then(|value| value.to_str().ok()?.parse::<http::uri::Authority>().ok());
        let host = authority.as_ref().map_or("", |authority| authority.host());
        if let Some(violation) = state.paths.shield(
            &target_uri,
            &method,
            &parts.headers,
            host,
            &state.trusted_domains,
        ) && let Some(response) = Detection::Shield(violation).apply(&audit, state.mode, false)
        {
            return response;
        }
    }
    let Ok(upstream_permit) = state.upstreams.acquire(&target) else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream concurrency limit reached",
        );
    };
    let permits = (permit, upstream_permit);
    let (upstream_input, inspection) = if stream_body {
        let (sender, checked) = body_inspect::channel();
        let skip = CancellationToken::new();
        (checked, Some((outgoing_body, sender, skip)))
    } else {
        (outgoing_body, None)
    };
    let (upstream_body, complete) = upstream::request_body(upstream_input, length);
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
        "x-forwarded-port",
        "x-waf-client",
        "cf-connecting-ip",
        "true-client-ip",
    ] {
        parts.headers.remove(name);
    }
    if let Some(host) = original_host {
        parts.headers.insert(header::HOST, host.clone());
        parts.headers.insert("x-forwarded-host", host);
    }
    let forwarded_ip = HeaderValue::from_str(&client_ip.to_string()).unwrap();
    parts
        .headers
        .insert("x-forwarded-for", forwarded_ip.clone());
    parts.headers.insert("x-real-ip", forwarded_ip);
    parts.headers.insert("x-forwarded-proto", forwarded_proto);
    parts.headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    if handshake.is_some() {
        websocket::set_upgrade_headers(&mut parts.headers);
    }

    let is_head = parts.method == Method::HEAD;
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
        let scanning = async {
            let scan = body_inspect::inspect_stream(
                body,
                length,
                boundary.as_deref(),
                Some((sender, skip.clone())),
                inspect_window,
            );
            match read_deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, scan).await {
                    Ok(result) => result.map_err(inspection_failure),
                    Err(_) => Err(error(
                        StatusCode::REQUEST_TIMEOUT,
                        "request body read timed out",
                    )),
                },
                None => scan.await.map_err(inspection_failure),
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
                if !matches!(&result, Err(SendError::Upstream(err)) if err.is_connect()) {
                    skip.cancel();
                    if let Err(response) = scanning.await {
                        return response;
                    }
                }
                result
            }
        }
    } else {
        let read_deadline = if buffer_body { None } else { read_deadline };
        upstream::send(request, complete, read_deadline, header_timeout).await
    };
    let response = match result {
        Ok(response) => response,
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
        Err(SendError::ClientTimeout) => {
            return error(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
        }
        Err(SendError::Body) => {
            return error(StatusCode::BAD_REQUEST, "request body could not be read");
        }
    };

    let status = response.status();
    let mut headers = response.headers().clone();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let Some(handshake) = handshake.filter(|handshake| handshake.accepts(&headers)) else {
            return error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket handshake",
            );
        };
        strip_hop_headers(&mut headers);
        headers.remove(header::CONTENT_LENGTH);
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
        handshake.tunnel(upstream, permits, &state.tunnels, state.upstream_timeout);
        let mut out = Response::new(Body::empty());
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        return out;
    }
    let inspect_response = !is_head
        && state.limits.response_inspection_bytes > 0
        && !state.paths.skip_response(target_uri.path())
        && rules.has_response_rules(status.as_u16(), &scope)
        && response_inspectable(&headers)
        && response.content_length() != Some(0);
    let mut upstream_stream = response.bytes_stream();
    let (prefix, remainder) = if inspect_response {
        match timeout(
            state.upstream_timeout,
            read_prefix(&mut upstream_stream, state.limits.response_inspection_bytes),
        )
        .await
        {
            Ok(Ok((prefix, remainder))) => {
                if let Some(rule) = rules.response_body(status.as_u16(), &prefix, &scope)
                    && let Some(response) = Detection::Rule(rule).apply(&audit, state.mode, true)
                {
                    return response;
                }
                (prefix, remainder)
            }
            Ok(Err(_)) => {
                return error(
                    StatusCode::BAD_GATEWAY,
                    "upstream body could not be inspected",
                );
            }
            Err(_) => {
                return error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream body inspection timed out",
                );
            }
        }
    } else {
        (Bytes::new(), Bytes::new())
    };

    let response_stream = stream::iter(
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
    let mut out = Response::new(Body::from_stream(response_stream));
    *out.status_mut() = status;
    strip_hop_headers(&mut headers);
    headers.insert("x-waf-site", site_header(site));
    *out.headers_mut() = headers;
    out
}

fn inspection_failure(failure: body_inspect::Failure<Box<Response<Body>>>) -> Response<Body> {
    match failure {
        body_inspect::Failure::Blocked(response) => *response,
        body_inspect::Failure::Invalid => error(StatusCode::BAD_REQUEST, "malformed request body"),
    }
}

fn site_header(site: &SiteRuntime) -> HeaderValue {
    HeaderValue::from_str(&site.site.name).unwrap_or(HeaderValue::from_static("unknown"))
}

async fn read_prefix(
    stream: &mut (impl futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin),
    limit: usize,
) -> reqwest::Result<(Bytes, Bytes)> {
    let mut prefix = bytes::BytesMut::new();
    while prefix.len() < limit {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let mut chunk = chunk?;
        let take = chunk.len().min(limit - prefix.len());
        prefix.extend_from_slice(&chunk.split_to(take));
        if !chunk.is_empty() {
            return Ok((prefix.freeze(), chunk));
        }
    }
    Ok((prefix.freeze(), Bytes::new()))
}

fn body_limit(
    site: &Site,
    limits: &Limits,
    headers: &HeaderMap,
    path: &str,
    media: &str,
) -> (u64, bool) {
    let mut limit = site.max_body_bytes.unwrap_or(limits.max_body_bytes);
    if headers.contains_key("next-action") {
        limit = site.max_action_bytes.unwrap_or(limits.max_action_bytes);
    }
    let multipart = media.starts_with("multipart/");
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

fn request_inspectable(media: &str) -> bool {
    media.is_empty()
        || media.starts_with("text/")
        || media.contains("json")
        || media.contains("xml")
        || media == "application/x-www-form-urlencoded"
}

fn response_inspectable(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::CONTENT_ENCODING) {
        return false;
    }
    let media = media_type(headers);
    !matches!(
        media.as_str(),
        "text/event-stream"
            | "text/x-component"
            | "text/css"
            | "multipart/x-mixed-replace"
            | "application/x-ndjson"
            | "application/ndjson"
            | "application/json-seq"
    ) && !media.contains("javascript")
        && request_inspectable(&media)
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

fn rate_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => IpAddr::V6(ipnet::Ipv6Net::new(ip, 64).unwrap().network()),
    }
}

enum Detection<'a> {
    Rule(&'a Rule),
    NextJs(&'static str),
    Shield(ShieldViolation),
    Ip,
    Reputation,
    SharedIp,
    MissingUserAgent,
    Rate(Limit<'a>),
}

impl Detection<'_> {
    fn apply(self, audit: &Audit<'_>, mode: Mode, response: bool) -> Option<Response<Body>> {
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
            _ if response => "response body pattern matched".into(),
            _ => String::new(),
        };
        let ray = audit.record(category, rule, severity, action, &detail);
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
            Self::Rate(violation) => {
                let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    HeaderValue::from(violation.retry_after),
                );
                response
            }
            Self::Rule(_) if response => withheld_response(ray.as_deref()),
            Self::Rule(_) | Self::NextJs(_) => {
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

fn blocked(
    audit: &Audit<'_>,
    category: &str,
    rule: &str,
    response: Response<Body>,
) -> Response<Body> {
    with_ray(
        response,
        audit.record(category, rule, "medium", "blocked", ""),
    )
}

fn with_ray(mut response: Response<Body>, ray: Option<String>) -> Response<Body> {
    if let Some(ray) = ray.and_then(|ray| HeaderValue::from_str(&ray).ok()) {
        response.headers_mut().insert("x-waf-ray", ray);
    }
    response
}

fn withheld_response(ray: Option<&str>) -> Response<Body> {
    let mut out = (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(serde_json::json!({"error": "response withheld by waf", "ray": ray})),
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
