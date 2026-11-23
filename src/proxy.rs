use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, HttpBody},
    extract::{ConnectInfo, State},
    http::{HeaderName, HeaderValue, Request, StatusCode, header},
    response::Response,
};
use futures_util::StreamExt;
use ipnet::IpNet;
use reqwest::Client;
use tracing::warn;

use crate::{
    config::{Config, Site, normalize_host},
    rate_limit::Limiter,
};

pub struct SiteRuntime {
    site: Site,
    upstream: String,
    permits: Arc<AtomicUsize>,
}
pub struct AppState {
    sites: Vec<SiteRuntime>,
    trusted: Vec<IpNet>,
    max_url: usize,
    max_header_bytes: usize,
    max_body: u64,
    max_concurrent: usize,
    upstream_timeout: Duration,
    client: Client,
    limiter: Limiter,
    rate_enabled: bool,
}
impl AppState {
    pub fn new(cfg: &Config, sites: Vec<Site>) -> Result<Self, Box<dyn std::error::Error>> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(cfg.timeouts.idle_seconds))
            .build()?;
        let runtimes = sites
            .into_iter()
            .map(|site| SiteRuntime {
                upstream: site.upstream.clone(),
                site,
                permits: Arc::new(AtomicUsize::new(0)),
            })
            .collect();
        Ok(Self {
            sites: runtimes,
            trusted: cfg.trusted_proxies.clone(),
            max_url: cfg.limits.max_url_length,
            max_header_bytes: cfg.limits.max_header_bytes,
            max_body: cfg.limits.max_body_bytes,
            max_concurrent: cfg.limits.max_concurrent_requests,
            upstream_timeout: Duration::from_secs(cfg.timeouts.upstream_seconds.max(1)),
            client,
            limiter: Limiter::new(
                cfg.rate_limit.requests_per_second,
                cfg.rate_limit.burst,
                Duration::from_secs(cfg.rate_limit.ban_seconds),
            ),
            rate_enabled: cfg.rate_limit.enabled,
        })
    }
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    request: Request<Body>,
) -> Response<Body> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<http::uri::Authority>().ok())
        .map(|a| normalize_host(a.host()))
        .unwrap_or_default();
    let Some(site) = state
        .sites
        .iter()
        .find(|s| s.site.hosts.iter().any(|h| h == &host) || s.site.hosts.is_empty())
    else {
        return error(StatusCode::MISDIRECTED_REQUEST, "unknown host");
    };
    let uri = request.uri().to_string();
    if uri.len() > state.max_url {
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
    if header_size > state.max_header_bytes {
        return error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed configured limit",
        );
    }
    let client_ip = client_ip(&request, peer.ip(), &state.trusted);
    if state.rate_enabled
        && !state
            .limiter
            .allow(&format!("{}:{client_ip}", site.site.name))
    {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    let body_limit = site.site.max_upload_bytes.unwrap_or(state.max_body);
    let content_length = body_size_header(request.headers());
    if content_length.is_some_and(|n| n > body_limit) {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds configured limit",
        );
    }
    if request.headers().contains_key(header::TRANSFER_ENCODING) && content_length.is_none()
        || request.body().size_hint().lower() > 0 && content_length.is_none()
    {
        return error(
            StatusCode::LENGTH_REQUIRED,
            "request body must declare content-length",
        );
    }
    let active = site.permits.fetch_add(1, Ordering::AcqRel);
    if active >= state.max_concurrent {
        site.permits.fetch_sub(1, Ordering::AcqRel);
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "site concurrency limit reached",
        );
    }
    let _permit = Permit(site.permits.clone());

    let (mut parts, body) = request.into_parts();
    for name in [
        "forwarded",
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-waf-client",
    ] {
        parts.headers.remove(name);
    }
    let forwarded_for = HeaderValue::from_str(&client_ip.to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("unknown"));
    parts.headers.insert("x-forwarded-for", forwarded_for);
    if let Some(host) = parts.headers.get(header::HOST).cloned() {
        parts.headers.insert("x-forwarded-host", host);
    }
    if let Some(scheme) = parts.uri.scheme_str() {
        if let Ok(v) = HeaderValue::from_str(scheme) {
            parts.headers.insert("x-forwarded-proto", v);
        }
    }
    let mut sent = 0_u64;
    let stream = body.into_data_stream().scan((), move |_, item| {
        sent = sent.saturating_add(item.as_ref().map_or(0, |chunk| chunk.len()) as u64);
        let result = if sent > body_limit {
            Err(std::io::Error::other(
                "request body exceeded configured limit",
            ))
        } else {
            item.map_err(|e| std::io::Error::other(e.to_string()))
        };
        futures_util::future::ready(Some(result))
    });
    let body = reqwest::Body::wrap_stream(stream);
    let target = format!(
        "{}{}{}",
        site.upstream,
        parts.uri.path(),
        parts
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default()
    );
    let method = parts.method.clone();
    let builder = state.client.request(method, &target).headers(parts.headers);
    let response =
        match tokio::time::timeout(state.upstream_timeout, builder.body(body).send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                warn!(site = %site.site.name, error = %err, "upstream request failed");
                return error(StatusCode::BAD_GATEWAY, "upstream unavailable");
            }
            Err(_) => return error(StatusCode::GATEWAY_TIMEOUT, "upstream timeout"),
        };
    let status = response.status();
    let headers = response.headers().clone();
    let stream = response
        .bytes_stream()
        .map(|item| item.map_err(std::io::Error::other));
    let mut out = Response::new(Body::from_stream(stream));
    *out.status_mut() = status;
    for (name, value) in headers {
        if let Some(name) = name {
            if !hop_header(&name) {
                out.headers_mut().append(name, value);
            }
        }
    }
    out.headers_mut().insert(
        "x-waf-site",
        HeaderValue::from_str(&site.site.name).unwrap_or(HeaderValue::from_static("unknown")),
    );
    out
}

fn body_size_header(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}
fn hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
fn client_ip(request: &Request<Body>, peer: IpAddr, trusted: &[IpNet]) -> IpAddr {
    if !trusted.iter().any(|network| network.contains(&peer)) {
        return peer;
    }
    let Some(chain) = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    else {
        return peer;
    };
    let mut current = peer;
    for value in chain.split(',').rev().map(str::trim) {
        if !trusted.iter().any(|network| network.contains(&current)) {
            break;
        }
        match value.parse::<IpAddr>() {
            Ok(next) => current = next,
            Err(_) => break,
        }
    }
    current
}
fn error(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{message}\n")));
    *response.status_mut() = status;
    response
}
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
