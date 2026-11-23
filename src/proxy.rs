use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header},
    response::Response,
};
use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use reqwest::{Client, Url};
use tokio::{sync::Semaphore, time::timeout};
use tracing::warn;

use crate::{
    config::{Config, Limits, Site, normalize_host},
    rate_limit::{RateDecision, RateLimiter},
    rules::{Rule, RuleSet},
};

struct SiteRuntime {
    site: Site,
    permits: Arc<Semaphore>,
}

pub struct AppState {
    sites: Vec<SiteRuntime>,
    trusted: Vec<IpNet>,
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
    block_empty_user_agent: bool,
    limits: Limits,
    inspection_timeout: Duration,
    upstream_timeout: Duration,
    client: Client,
    limiter: Arc<RateLimiter>,
    rules: Arc<RuleSet>,
}

impl AppState {
    pub fn new(
        cfg: &Config,
        sites: Vec<Site>,
        rules: Arc<RuleSet>,
        limiter: Arc<RateLimiter>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let upstream_timeout = Duration::from_secs(cfg.timeouts.upstream_seconds.max(1));
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(upstream_timeout)
            .pool_idle_timeout(Duration::from_secs(cfg.timeouts.idle_seconds))
            .build()?;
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
        Ok(Self {
            sites,
            trusted: cfg.trusted_proxies.clone(),
            allow: cfg.ip_filter.allow.clone(),
            block: cfg.ip_filter.block.clone(),
            block_empty_user_agent: cfg.ip_filter.block_empty_user_agent,
            limits: cfg.limits.clone(),
            inspection_timeout: Duration::from_secs(cfg.timeouts.request_body_seconds.max(1)),
            upstream_timeout,
            client,
            limiter,
            rules,
        })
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response<Body> {
    let Some(site) = state.site(&request) else {
        return error(StatusCode::MISDIRECTED_REQUEST, "unknown host");
    };
    if request.method() == Method::CONNECT || request.headers().contains_key(header::UPGRADE) {
        return error(StatusCode::NOT_IMPLEMENTED, "protocol upgrade unavailable");
    }
    if request.uri().to_string().len() > state.limits.max_url_length {
        return error(
            StatusCode::URI_TOO_LONG,
            "request URL exceeds configured limit",
        );
    }
    let header_size: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if header_size > state.limits.max_header_bytes {
        return error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed configured limit",
        );
    }
    let client_ip = client_ip(request.headers(), peer.ip(), &state.trusted);
    let forwarded_proto = if contains(&state.trusted, peer.ip().to_canonical())
        && request
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|proto| proto == "https")
    {
        HeaderValue::from_static("https")
    } else {
        HeaderValue::from_static("http")
    };
    let media = media_type(request.headers());
    let body_limit = body_limit(&site.site, &state.limits, &request, &media);
    let content_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    if content_length.is_some_and(|length| length > body_limit) {
        return body_too_large();
    }
    if content_length.is_none()
        && (request.headers().contains_key(header::TRANSFER_ENCODING)
            || request.body().size_hint().exact() != Some(0))
    {
        // axum/hyper knows whether the incoming body can contain data.
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body must declare content-length",
        );
    }

    let Ok(permit) = site.permits.clone().try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "site concurrency limit reached",
        );
    };
    let allowed_ip = contains(&state.allow, client_ip);
    if !allowed_ip {
        if contains(&state.block, client_ip) {
            return error(StatusCode::FORBIDDEN, "client IP blocked");
        }
        let ua = request
            .headers()
            .get(header::USER_AGENT)
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .unwrap_or_default();
        if ua.is_empty() && state.block_empty_user_agent {
            return error(StatusCode::FORBIDDEN, "user-agent required");
        }
        if let Some(rule) = state.rules.user_agent(&ua) {
            return blocked_rule(site, rule, false);
        }
        match state
            .limiter
            .decide(&site.site.name, rate_key(client_ip))
            .await
        {
            RateDecision::Allow => {}
            RateDecision::Limited { retry_after } => {
                let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                if let Some(seconds) = retry_after {
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
                }
                return response;
            }
            RateDecision::Unavailable => {
                return error(StatusCode::SERVICE_UNAVAILABLE, "rate limiter unavailable");
            }
        }
        if let Some(rule) = state.rules.request_head(request.uri(), request.headers()) {
            return blocked_rule(site, rule, false);
        }
    }

    let (mut parts, incoming_body) = request.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let Ok(target) = Url::parse(&format!("{}{path_and_query}", site.site.upstream)) else {
        return error(StatusCode::BAD_REQUEST, "invalid request target");
    };
    // Forward the same path/query that was evaluated by the rule engine.
    let raw_base = site.site.upstream.split_once("://").unwrap().1;
    let base_path = raw_base.find('/').map_or("", |idx| &raw_base[idx..]);
    if target.path() != format!("{base_path}{}", parts.uri.path())
        || target.query() != parts.uri.query()
    {
        return error(
            StatusCode::BAD_REQUEST,
            "request target requires normalization",
        );
    }

    let length = content_length.unwrap_or(0);
    let inspect_body = !allowed_ip
        && length > 0
        && state.rules.has_request_body_rules()
        && request_inspectable(&media);
    let upstream_body = if inspect_body {
        if parts
            .headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "encoded request body cannot be inspected",
            );
        }
        let limit = state.limits.request_inspection_bytes;
        if length > limit as u64 {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds inspection limit",
            );
        }
        let bytes = match timeout(state.inspection_timeout, to_bytes(incoming_body, limit)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "request body could not be read"),
            Err(_) => {
                return error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body inspection timed out",
                );
            }
        };
        if let Some(rule) = state.rules.request_body(&bytes, &media) {
            return blocked_rule(site, rule, false);
        }
        reqwest::Body::from(bytes)
    } else if length > 0 {
        // Incoming HTTP framing bounds a declared body before it is streamed.
        reqwest::Body::wrap_stream(incoming_body.into_data_stream())
    } else {
        reqwest::Body::from(Bytes::new())
    };

    let original_host = parts
        .uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        .or_else(|| parts.headers.get(header::HOST).cloned());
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

    let is_head = parts.method == Method::HEAD;
    let request = state
        .client
        .request(parts.method, target)
        .headers(parts.headers)
        .body(upstream_body);
    let response = match timeout(state.upstream_timeout, request.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            warn!(site = %site.site.name, error = %err.without_url(), "upstream request failed");
            return error(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
        Err(_) => return error(StatusCode::GATEWAY_TIMEOUT, "upstream timeout"),
    };

    let status = response.status();
    let mut headers = response.headers().clone();
    let inspect_response = !is_head
        && state.limits.response_inspection_bytes > 0
        && state.rules.has_response_rules(status.as_u16())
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
                if let Some(rule) = state.rules.response_body(status.as_u16(), &prefix) {
                    return blocked_rule(site, rule, true);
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
        let _permit = &permit;
        chunk
    });
    let mut out = Response::new(Body::from_stream(response_stream));
    *out.status_mut() = status;
    strip_hop_headers(&mut headers);
    headers.insert(
        "x-waf-site",
        HeaderValue::from_str(&site.site.name).unwrap_or(HeaderValue::from_static("unknown")),
    );
    *out.headers_mut() = headers;
    out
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

fn body_limit(site: &Site, limits: &Limits, request: &Request<Body>, media: &str) -> u64 {
    let mut limit = site.max_body_bytes.unwrap_or(limits.max_body_bytes);
    if request.headers().contains_key("next-action") {
        limit = site.max_action_bytes.unwrap_or(limits.max_action_bytes);
    }
    let multipart = media.starts_with("multipart/");
    let upload = site.max_upload_bytes.unwrap_or(limits.max_upload_bytes);
    if multipart && upload > 0 {
        limit = upload;
    }
    let markers = site.chunk_paths.as_deref().unwrap_or(&limits.chunk_paths);
    let chunk = site.max_chunk_bytes.unwrap_or(limits.max_chunk_bytes);
    if chunk > 0 && (multipart || media == "application/octet-stream") {
        let path = percent_encoding::percent_decode_str(request.uri().path()).decode_utf8_lossy();
        if markers
            .iter()
            .any(|marker| !marker.is_empty() && path.contains(marker))
        {
            limit = chunk;
        }
    }
    limit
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

fn contains(networks: &[IpNet], ip: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(&ip))
}

fn client_ip(headers: &HeaderMap, peer: IpAddr, trusted: &[IpNet]) -> IpAddr {
    let mut current = peer.to_canonical();
    let values = headers.get_all("x-forwarded-for");
    for header in values.iter().rev() {
        for value in header.as_bytes().rsplit(|byte| *byte == b',') {
            if !contains(trusted, current) {
                return current;
            }
            let Ok(next) = std::str::from_utf8(value.trim_ascii())
                .unwrap_or_default()
                .parse::<IpAddr>()
            else {
                return current;
            };
            current = next.to_canonical();
        }
    }
    current
}

fn rate_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => IpAddr::V6(ipnet::Ipv6Net::new(ip, 64).unwrap().network()),
    }
}

fn blocked_rule(site: &SiteRuntime, rule: &Rule, response: bool) -> Response<Body> {
    warn!(site = %site.site.name, rule = %rule.name, category = %rule.category, severity = %rule.severity, response, "WAF rule matched");
    if response {
        let mut out = Response::new(Body::from(r#"{"error":"response withheld by waf"}"#));
        *out.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        out.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        out.headers_mut()
            .insert("x-waf-response-blocked", HeaderValue::from_static("1"));
        return out;
    }
    error(StatusCode::FORBIDDEN, "request blocked by waf")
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
