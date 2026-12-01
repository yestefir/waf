use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    ffi::OsString,
    future::Future,
    io,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::{StreamExt, stream};
use ring::{
    digest::{SHA256, digest},
    hmac,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, IgnoredAny, MapAccess, Visitor},
};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::module::{self, CallContext, Client, Hooks, Manifest, Peer};

const MAX_BODY: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_CONNECTIONS: usize = 2_048;
const READINESS_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "deserialize_null_zero")]
    listen: String,
    #[serde(deserialize_with = "deserialize_null_zero")]
    tls_cert: PathBuf,
    #[serde(deserialize_with = "deserialize_null_zero")]
    tls_key: PathBuf,
    #[serde(deserialize_with = "deserialize_null_zero")]
    allow_plaintext_network: bool,
    #[serde(deserialize_with = "deserialize_null_duration")]
    timeout: String,
    routes: Option<Vec<Option<Route>>>,
    #[serde(deserialize_with = "deserialize_null_zero")]
    provider: String,
    #[serde(deserialize_with = "deserialize_backends")]
    backends: BTreeMap<String, BackendConfig>,
}

fn deserialize_backends<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BackendConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<BTreeMap<String, Option<BackendConfig>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(|(name, config)| (name, config.unwrap_or_default()))
            .collect(),
    )
}

fn deserialize_null_zero<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_null_duration<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(|| "0s".into()))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BackendConfig {
    #[serde(deserialize_with = "deserialize_null_zero")]
    url: String,
    #[serde(deserialize_with = "deserialize_null_zero")]
    token_env: String,
}

#[derive(Clone)]
struct Backend {
    base: url::Url,
    token: String,
    client: reqwest::Client,
}

#[derive(Clone)]
struct HttpState {
    access_key: String,
    signing_key: Arc<hmac::Key>,
    replay_nonces: Arc<Mutex<BTreeMap<String, Instant>>>,
    timeout: Duration,
    routes: BTreeMap<String, Route>,
    providers: Providers,
    host: module::Host,
    default_provider: String,
    readiness: Arc<Mutex<Option<CachedReadiness>>>,
}

#[derive(Clone)]
struct CachedReadiness {
    checked_at: Instant,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl CachedReadiness {
    fn response(&self) -> Response {
        let mut response = Response::new(Body::from(self.body.clone()));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers.clone();
        response
    }
}

#[derive(Default)]
struct ProviderResponse {
    status: i64,
    header: Option<BTreeMap<String, Option<Vec<String>>>>,
    body: Vec<u8>,
}

impl<'de> Deserialize<'de> for ProviderResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProviderResponseVisitor;

        impl<'de> Visitor<'de> for ProviderResponseVisitor {
            type Value = ProviderResponse;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a REST provider response")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ProviderResponse::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut response = ProviderResponse::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "status") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        if raw.get().trim() != "null" {
                            response.status =
                                serde_json::from_str(raw.get()).map_err(de::Error::custom)?;
                        }
                    } else if module::go_json_field_eq(&key, "header") {
                        response.header = map.next_value()?;
                    } else if module::go_json_field_eq(&key, "body") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        response.body = if raw.get().trim() == "null" {
                            Vec::new()
                        } else {
                            let encoded: String =
                                serde_json::from_str(raw.get()).map_err(de::Error::custom)?;
                            module::go_bytes::decode(&encoded).map_err(de::Error::custom)?
                        };
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(response)
            }
        }

        deserializer.deserialize_any(ProviderResponseVisitor)
    }
}

async fn health() -> Response {
    go_json_response(StatusCode::OK, &json!({"status": "ok"}))
}

async fn response_policy(request: Request<Body>, next: Next) -> Response {
    let head_request = request.method() == axum::http::Method::HEAD;
    let content_length_buffer = match request.version() {
        axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11 => 2048,
        axum::http::Version::HTTP_2 => 4096,
        _ => usize::MAX,
    };
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("valid cache header"),
    );
    if !response.headers().contains_key(header::DATE) {
        let date = httpdate::fmt_http_date(SystemTime::now());
        response.headers_mut().insert(
            header::DATE,
            HeaderValue::from_str(&date).expect("valid HTTP date"),
        );
    }
    if head_request {
        let status = response.status();
        if status != StatusCode::NO_CONTENT
            && status != StatusCode::NOT_MODIFIED
            && !response.headers().contains_key(header::CONTENT_LENGTH)
            && let Some(length) = response
                .body()
                .size_hint()
                .exact()
                .filter(|length| *length > 0 && *length <= content_length_buffer as u64)
        {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, length.into());
        }
        *response.body_mut() = Body::empty();
    } else if response.status().as_u16() >= 200
        && response.status() != StatusCode::NO_CONTENT
        && response.status() != StatusCode::NOT_MODIFIED
        && !response.headers().contains_key(header::CONTENT_LENGTH)
        && response
            .body()
            .size_hint()
            .exact()
            .is_some_and(|length| length > content_length_buffer as u64)
    {
        let body = std::mem::replace(response.body_mut(), Body::empty());
        *response.body_mut() = Body::from_stream(body.into_data_stream());
    }
    response
}

async fn dispatch(State(state): State<HttpState>, request: Request<Body>) -> Response {
    use axum::body::to_bytes;
    let headers = request.headers().clone();
    let header_bytes = match request.version() {
        axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11 => {
            let version_len = if request.version() == axum::http::Version::HTTP_10 {
                "HTTP/1.0".len()
            } else {
                "HTTP/1.1".len()
            };
            let request_line = request.method().as_str().len()
                + 1
                + request.uri().to_string().len()
                + 1
                + version_len
                + 2;
            headers
                .iter()
                .fold(request_line + 2, |total, (name, value)| {
                    total.saturating_add(name.as_str().len() + 2 + value.as_bytes().len() + 2)
                })
        }
        _ => headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
            .sum(),
    };
    if header_bytes > MAX_HEADER_BYTES {
        return api_error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers too large",
        );
    }
    let uri = request.uri().clone();
    let path = match go_request_path(uri.path()) {
        Some(path) => path,
        None => return api_error(StatusCode::BAD_REQUEST, "invalid path"),
    };
    let mut method = request.method().as_str().to_owned();
    if method == "HEAD" {
        method = "GET".into();
    }
    let context = CallContext::with_timeout(state.timeout);
    if matches!(path.as_str(), "/healthz" | "/readyz") && method != "GET" {
        return api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let module_status = path == "/__waf/modules" && method == "GET";
    let route = state.routes.get(&format!("{} {path}", method)).cloned();
    if route.is_none() && !module_status && !matches!(path.as_str(), "/healthz" | "/readyz") {
        let mut methods: Vec<_> = state
            .routes
            .values()
            .filter(|route| route.path == path)
            .map(|route| route.method.as_str())
            .collect();
        if path == "/__waf/modules" {
            methods.push("GET");
        }
        methods.sort_unstable();
        methods.dedup();
        if !methods.is_empty() {
            let mut response = api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            if let Ok(value) = methods.join(", ").parse() {
                response.headers_mut().insert(header::ALLOW, value);
            }
            return response;
        }
        return api_error(StatusCode::NOT_FOUND, "not found");
    }
    let (request, principal) = match verify_hmac_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if path == "/healthz" {
        return health().await;
    }
    if path == "/readyz" {
        return ready(&state, &context).await;
    }
    if module_status {
        return match state.host.statuses_with_context(&context).await {
            Ok(statuses) => go_json_response(StatusCode::OK, &statuses),
            Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "module status unavailable"),
        };
    }
    let route = route.expect("route checked");
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 64 * 1024),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) | Err(_) => {
            return api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    };
    let key = format!("{} {path}", method);
    let client = match state.providers.read().ok().and_then(|registry| {
        registry
            .providers
            .get(&route.provider)
            .filter(|p| p.endpoints.contains(&key))
            .map(|p| p.client.clone())
    }) {
        Some(client) => client,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
    };
    let mut forwarded = serde_json::Map::new();
    for name in [header::CONTENT_TYPE, header::ACCEPT] {
        if let Some(value) = headers.get(&name) {
            let value = go_lossy_utf8(value.as_bytes());
            if !value.is_empty() {
                forwarded.insert(name.as_str().into(), json!([value]));
            }
        }
    }
    let mut provider_request = json!({
        "method": method,
        "uri": uri.to_string(),
        "header": forwarded,
        "principal": principal
    });
    if !body.is_empty() {
        provider_request["body"] = json!(BASE64.encode(body.as_ref()));
    }
    let result: ProviderResponse = match client
        .call_with_context::<_, ProviderResponse>(&context, "rest-api.handle", provider_request)
        .await
    {
        Ok(result) => result,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
    };
    if !(200..=599).contains(&result.status) || result.body.len() > MAX_BODY {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable");
    }
    let mut response = Response::builder()
        .status(StatusCode::from_u16(result.status as u16).unwrap())
        .header(header::CACHE_CONTROL, "no-store");
    for name in [header::CONTENT_TYPE, header::RETRY_AFTER] {
        let map_name = if name == header::CONTENT_TYPE {
            "Content-Type"
        } else {
            "Retry-After"
        };
        if result.status == i64::from(StatusCode::NOT_MODIFIED.as_u16())
            && name == header::CONTENT_TYPE
        {
            continue;
        }
        if let Some(Some(values)) = result
            .header
            .as_ref()
            .and_then(|headers| headers.get(map_name))
        {
            for value in values {
                response = response.header(&name, value);
            }
        }
    }
    response
        .body(Body::from(result.body))
        .unwrap_or_else(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
}

async fn ready(state: &HttpState, context: &CallContext) -> Response {
    let Ok(mut readiness) = state.readiness.try_lock() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness check in progress",
        );
    };
    if let Some(cached) = readiness
        .as_ref()
        .filter(|cached| cached.checked_at.elapsed() < READINESS_CACHE_TTL)
    {
        return cached.response();
    }
    let response = ready_uncached(state, context).await;
    let (parts, body) = response.into_parts();
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness response unavailable",
        );
    };
    let cached = CachedReadiness {
        checked_at: Instant::now(),
        status: parts.status,
        headers: parts.headers,
        body,
    };
    *readiness = Some(cached.clone());
    cached.response()
}

async fn verify_hmac_request(
    state: &HttpState,
    request: Request<Body>,
) -> Result<(Request<Body>, String), Response> {
    let headers = request.headers();
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1
        || ["x-waf-date", "x-waf-nonce", "x-waf-content-sha256"]
            .iter()
            .any(|name| headers.get_all(*name).iter().count() != 1)
        || headers.contains_key("x-waf-token")
    {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("WAF-HMAC-SHA256 Credential="))
        .and_then(|value| value.split_once(", Signature="));
    let Some((access_key, signature)) = authorization else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if access_key != state.access_key || !valid_hex(signature, 64) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let (access_key, signature) = (access_key.to_owned(), signature.to_owned());
    let date = headers
        .get("x-waf-date")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default();
    if date.abs_diff(now) > 300 {
        return Err(api_error(StatusCode::UNAUTHORIZED, "expired signature"));
    }
    let nonce = headers
        .get("x-waf-nonce")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 32))
        .map(str::to_owned)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let expected_hash = headers
        .get("x-waf-content-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 64))
        .map(str::to_owned)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 64 * 1024)).await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return Err(api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::REQUEST_TIMEOUT,
                "request body timeout",
            ));
        }
    };
    let body_hash = hex(digest(&SHA256, &body).as_ref());
    if !bool::from(body_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let target = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        parts.method.as_str(),
        target,
        date,
        nonce,
        body_hash
    );
    let signature_bytes = decode_hex(&signature)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if hmac::verify(&state.signing_key, canonical.as_bytes(), &signature_bytes).is_err() {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let mut nonces = state.replay_nonces.lock().await;
    nonces.retain(|_, created| created.elapsed() < Duration::from_secs(300));
    if nonces.contains_key(&nonce) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "replayed request"));
    }
    if nonces.len() >= 100_000 {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "replay protection unavailable",
        ));
    }
    nonces.insert(nonce, Instant::now());
    Ok((Request::from_parts(parts, Body::from(body)), access_key))
}

fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !valid_hex(value, value.len()) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?))
        .collect()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(result, "{byte:02x}");
    }
    result
}

async fn ready_uncached(state: &HttpState, context: &CallContext) -> Response {
    match state.host.statuses_with_context(context).await {
        Ok(_) => {}
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "modules unavailable"),
    };
    let providers: BTreeSet<_> = state.routes.values().map(|r| r.provider.clone()).collect();
    for (key, route) in &state.routes {
        let ready_key = format!("{} {}", route.method, route.path);
        let available = state
            .providers
            .read()
            .ok()
            .and_then(|p| {
                p.providers
                    .get(&route.provider)
                    .map(|p| p.endpoints.contains(&ready_key))
            })
            .unwrap_or(false);
        if !available {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        }
        let _ = key;
    }
    for id in providers {
        let client = state
            .providers
            .read()
            .ok()
            .and_then(|p| p.providers.get(&id).map(|p| p.client.clone()));
        let Some(client) = client else {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        };
        let management = id == state.default_provider;
        if management {
            let ready_endpoint = state
                .providers
                .read()
                .ok()
                .and_then(|providers| {
                    providers
                        .providers
                        .get(&id)
                        .map(|provider| provider.endpoints.contains("GET /readyz"))
                })
                .unwrap_or(false);
            if !ready_endpoint {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            let response = client
                .call_with_context::<_, ProviderResponse>(
                    context,
                    "rest-api.handle",
                    json!({"method":"GET","uri":"/readyz"}),
                )
                .await;
            let Ok(response) = response else {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            };
            if !(200..=599).contains(&response.status) || response.body.len() > MAX_BODY {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            if response.status != 200 {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            continue;
        }
        let ready = {
            client
                .call_with_context::<_, waf::module::ModuleStatus>(context, "runtime.status", ())
                .await
                .map(|status| status.ready)
                .unwrap_or(false)
        };
        if !ready {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        }
    }
    go_json_response(StatusCode::OK, &json!({"status":"ready", "ready":true}))
}

fn api_error(status: StatusCode, message: &str) -> Response {
    go_json_response(status, &json!({"error": message}))
}

fn go_json_response(status: StatusCode, value: &impl Serialize) -> Response {
    let body = module::go_json_to_vec(value)
        .map(|mut body| {
            body.push(b'\n');
            body
        })
        .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/json".parse().expect("valid JSON content type"),
    );
    response
}

fn go_lossy_utf8(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len());
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                value.push_str(valid);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                value.push_str(std::str::from_utf8(&remaining[..valid]).expect("valid prefix"));
                value.push('\u{fffd}');
                remaining = &remaining[valid + 1..];
            }
        }
    }
    value
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9090".into(),
            tls_cert: PathBuf::new(),
            tls_key: PathBuf::new(),
            allow_plaintext_network: false,
            timeout: "5s".into(),
            routes: None,
            provider: "management".into(),
            backends: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Route {
    #[serde(deserialize_with = "deserialize_null_zero")]
    method: String,
    #[serde(deserialize_with = "deserialize_null_zero")]
    path: String,
    #[serde(deserialize_with = "deserialize_null_zero")]
    provider: String,
    #[serde(deserialize_with = "deserialize_null_zero")]
    scope: String,
}

fn default_routes(provider: &str) -> Vec<Route> {
    let mut routes: Vec<Route> = [
        "stats",
        "auth/verify",
        "events",
        "history",
        "top-ips",
        "rules",
        "rules/status",
        "runtime/status",
        "bans",
        "challenge",
        "rate-limit",
        "defense",
        "migrations",
        "maintenance",
    ]
    .into_iter()
    .map(|path| Route {
        method: "GET".into(),
        path: format!("/v1/{path}"),
        provider: provider.into(),
        scope: "data.read".into(),
    })
    .collect();
    routes.extend(
        [
            ("POST", "/v1/bans", "bans.write"),
            ("DELETE", "/v1/bans", "bans.write"),
            ("GET", "/v1/challenge/sites", "data.read"),
            ("PUT", "/internal/challenge/sites", "challenge.write"),
            ("PUT", "/internal/maintenance", "maintenance.write"),
            ("POST", "/internal/identity/link", "identity.link"),
            ("GET", "/metrics", "data.read"),
        ]
        .into_iter()
        .map(|(method, path, scope)| Route {
            method: method.into(),
            path: path.into(),
            provider: provider.into(),
            scope: scope.into(),
        }),
    );
    routes
}

fn valid_route(route: &Route) -> bool {
    matches!(
        route.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) && route.path.starts_with('/')
        && !route.path.contains("//")
        && (route.path == "/" || !route.path.ends_with('/'))
        && !route.path.contains(['?', '#', '{', '}', ' ', '\\', '%'])
        && !["/healthz", "/readyz", "/__waf/modules"].contains(&route.path.as_str())
        && route
            .path
            .split('/')
            .all(|part| part != "." && part != "..")
        && waf::module::valid_id(&route.provider)
        && !route.scope.is_empty()
}

#[derive(Deserialize, Serialize, Clone)]
struct Endpoint {
    method: String,
    path: String,
}

#[derive(Deserialize)]
struct Registration {
    peer: Peer,
    endpoints: Vec<Endpoint>,
}

#[derive(Deserialize)]
struct BackendRequest {
    target: String,
    method: String,
    path: String,
    #[serde(default, with = "module::go_bytes")]
    body: Vec<u8>,
}

struct Provider {
    client: Client,
    endpoints: BTreeSet<String>,
}

#[derive(Default)]
struct ProviderRegistry {
    closed: bool,
    providers: BTreeMap<String, Provider>,
}

type Providers = Arc<RwLock<ProviderRegistry>>;
type Backends = Arc<RwLock<Option<BTreeMap<String, Backend>>>>;

fn valid_endpoint(endpoint: &Endpoint) -> bool {
    matches!(
        endpoint.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) && endpoint.path.starts_with('/')
        && !endpoint.path.contains("//")
        && (endpoint.path == "/" || !endpoint.path.ends_with('/'))
        && !endpoint.path.contains(['?', '#', '{', '}', ' ', '\\', '%'])
        && endpoint
            .path
            .split('/')
            .all(|part| part != "." && part != "..")
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("rest-api", "1.0.0");
    manifest.description = "Authenticated HTTP gateway for WAF modules".into();
    manifest.capabilities = vec![
        "rest-api.register".into(),
        "rest-api.call".into(),
        "http.rest".into(),
    ];
    manifest.requirements = Some(json!({
        "module": "rest-api", "name": "REST API gateway", "provides": manifest.capabilities,
        "dependencies": [],
        "consumers": ["management providers"],
    }));
    module::run_with_args(manifest, args, |host| {
        let mut config: Config = module::load_config(host.directory())?;
        if config.listen.is_empty() {
            config.listen = Config::default().listen;
        }
        if config.provider.is_empty() {
            config.provider = Config::default().provider;
        }
        let parsed_timeout = waf::modruntime::parse_duration(&config.timeout)
            .ok_or("invalid REST API timeout")?;
        let timeout = if parsed_timeout.is_zero() {
            Duration::from_secs(5)
        } else {
            parsed_timeout
        };
        if timeout < Duration::from_millis(1) || timeout > Duration::from_secs(60) {
            return Err("timeout must be between 1ms and 1m".into());
        }
        let address_host = listen_host(&config.listen).ok_or("invalid listen address")?;
        if config.tls_cert.as_os_str().is_empty() != config.tls_key.as_os_str().is_empty() {
            return Err("TLS cert and key must be configured together".into());
        }
        let loopback = address_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        let private_network = address_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(is_private_network_address);
        if !loopback
            && config.tls_cert.as_os_str().is_empty()
            && !(config.allow_plaintext_network && private_network)
        {
            return Err("non-loopback REST listeners require TLS (or allow_plaintext_network on a private network)".into());
        }
        if !module::valid_id(&config.provider) {
            return Err("invalid provider id".into());
        }
        let configured_routes = config
            .routes
            .take()
            .map(|routes| routes.into_iter().map(Option::unwrap_or_default).collect())
            .unwrap_or_else(|| default_routes(&config.provider));
        let mut backend_map = BTreeMap::new();
        for (name, backend) in &config.backends {
            let base = url::Url::parse(&backend.url)?;
            if base.host_str().is_none()
                || !base.username().is_empty()
                || base.password().is_some()
                || base.query().is_some_and(|query| !query.is_empty())
                || base.fragment().is_some_and(|fragment| !fragment.is_empty())
                || !(base.scheme() == "https"
                    || (base.scheme() == "http"
                        && base
                            .host_str()
                            .and_then(|h| h.parse::<std::net::IpAddr>().ok())
                            .is_some_and(|ip| ip.is_loopback())))
            {
                return Err(
                    format!("backend {name} requires HTTPS or numeric loopback HTTP").into(),
                );
            }
            let token = if backend.token_env.is_empty() {
                String::new()
            } else {
                env::var(&backend.token_env).unwrap_or_default()
            };
            if !backend.token_env.is_empty() && (token.len() < 32 || token.contains(['\r', '\n'])) {
                return Err(format!("backend {name} token is missing or invalid").into());
            }
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()?;
            backend_map.insert(
                name.clone(),
                Backend {
                    base,
                    token,
                    client,
                },
            );
        }
        let mut routes = BTreeMap::new();
        for route in configured_routes {
            if !valid_route(&route) {
                return Err(format!("invalid route {} {}", route.method, route.path).into());
            }
            let key = format!("{} {}", route.method, route.path);
            if routes.insert(key.clone(), route).is_some() {
                return Err(format!("duplicate route {key}").into());
            }
        }
        let http_task: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::default();
        let http_shutdown = CancellationToken::new();
        let providers: Providers = Arc::default();
        let registrations = providers.clone();
        let route_config = routes.clone();
        let default_provider = config.provider.clone();
        host.handle_with_context_presence("rest-api.register", move |context, value, payload_present| {
            let registrations = registrations.clone();
            let route_config = route_config.clone();
            let default_provider = default_provider.clone();
            async move {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let registration: Registration = serde_json::from_value(value)
                    .map_err(|_| Status::invalid_argument("invalid provider registration"))?;
                if registration.peer.manifest.validate().is_err()
                    || !waf::module::local_address(&registration.peer.address).is_some()
                    || registration.peer.token.len() < 32
                    || registration.endpoints.is_empty()
                    || registration.endpoints.len() > 128
                    || registration
                        .endpoints
                        .iter()
                        .any(|endpoint| !valid_endpoint(endpoint))
                {
                    return Err(Status::invalid_argument("invalid provider registration"));
                }
                let id = registration.peer.manifest.id.clone();
                let endpoints: BTreeSet<_> = registration
                    .endpoints
                    .into_iter()
                    .filter_map(|endpoint| {
                        let key = format!("{} {}", endpoint.method, endpoint.path);
                        if (endpoint.method == "GET"
                            && endpoint.path == "/readyz"
                            && id == default_provider)
                            || route_config
                                .get(&key)
                                .is_some_and(|route| route.provider == id)
                        {
                            Some(key)
                        } else {
                            None
                        }
                    })
                    .collect();
                if endpoints.is_empty() {
                    return Err(Status::invalid_argument(
                        "provider owns no configured endpoints",
                    ));
                }
                let client = Client::dial(&registration.peer)?;
                let status: waf::module::ModuleStatus = client
                    .call_with_context(&context, "runtime.status", ())
                    .await?;
                if status.manifest.id != id {
                    return Err(Status::failed_precondition(
                        "provider identity probe failed",
                    ));
                }
                let mut registry = registrations
                    .write()
                    .map_err(|_| Status::internal("provider registry unavailable"))?;
                if registry.closed {
                    client.close();
                    return Err(Status::failed_precondition("rest-api is stopped"));
                }
                if let Some(previous) = registry
                    .providers
                    .insert(id, Provider { client, endpoints })
                {
                    previous.client.close();
                }
                Ok(json!({}))
            }
        })?;
        let backend_map: Backends = Arc::new(RwLock::new(Some(backend_map)));
        let stop_backends = backend_map.clone();
        host.handle_with_context_presence("rest-api.call", move |context, value, payload_present| {
            let backend_map = backend_map.clone();
            async move {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request: BackendRequest = serde_json::from_value(value)
                    .map_err(|_| Status::invalid_argument("invalid provider request"))?;
                if request.body.len() > 64 * 1024
                    || !valid_backend_path(&request.path)
                    || !matches!(
                        request.method.as_str(),
                        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                    )
                {
                    return Err(Status::invalid_argument("invalid provider request"));
                }
                let backend = backend_map
                    .read()
                    .ok()
                    .and_then(|backends| backends.as_ref()?.get(&request.target).cloned())
                    .ok_or_else(|| Status::not_found("unknown backend target"))?;
                let suffix = url::Url::parse(&format!("http://local{}", request.path))
                    .map_err(|_| Status::invalid_argument("invalid backend path"))?;
                let base_path = percent_encoding::percent_decode_str(backend.base.path())
                    .decode_utf8()
                    .map_err(|_| Status::invalid_argument("invalid backend path"))?;
                let suffix_path = percent_encoding::percent_decode_str(suffix.path())
                    .decode_utf8()
                    .map_err(|_| Status::invalid_argument("invalid backend path"))?;
                let mut target = backend.base.clone();
                target.set_path(&format!(
                    "{}{}",
                    base_path.trim_end_matches('/'),
                    suffix_path
                ));
                target.set_query(suffix.query());
                let mut outbound = backend
                    .client
                    .request(
                        request
                            .method
                            .parse()
                            .map_err(|_| Status::invalid_argument("invalid backend method"))?,
                        target,
                    )
                    .header(header::CONTENT_TYPE, "application/json");
                if !backend.token.is_empty() {
                    outbound = outbound.bearer_auth(&backend.token);
                }
                let mut response = tokio::select! {
                    result = outbound.body(request.body).send() => {
                        result.map_err(|_| Status::unavailable("backend unavailable"))?
                    }
                    () = context.cancelled() => {
                        return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                            Status::deadline_exceeded("context deadline exceeded")
                        } else {
                            Status::cancelled("context canceled")
                        });
                    }
                };
                let status = response.status();
                let content_type = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .unwrap_or_default();
                if response.content_length().is_some_and(|size| size > MAX_BODY as u64) {
                    return Err(Status::resource_exhausted("backend response too large"));
                }
                let mut body = Vec::new();
                loop {
                    let chunk = tokio::select! {
                        result = response.chunk() => {
                            result.map_err(|_| Status::unavailable("backend unavailable"))?
                        }
                        () = context.cancelled() => {
                            return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                Status::deadline_exceeded("context deadline exceeded")
                            } else {
                                Status::cancelled("context canceled")
                            });
                        }
                    };
                    let Some(chunk) = chunk else {
                        break;
                    };
                    if body.len() + chunk.len() > MAX_BODY {
                        return Err(Status::resource_exhausted("backend response too large"));
                    }
                    body.extend_from_slice(&chunk);
                }
                let mut response =
                    json!({"status":status.as_u16(),"header":{"Content-Type":[content_type]}});
                if !body.is_empty() {
                    response["body"] = json!(BASE64.encode(body));
                }
                Ok(response)
            }
        })?;
        let starting = http_task.clone();
        let start_shutdown = http_shutdown.clone();
        let stop_shutdown = http_shutdown.clone();
        let stop_providers = providers.clone();
        let config_tls_cert = config.tls_cert.clone();
        let config_tls_key = config.tls_key.clone();
        let config_listen = config.listen.clone();
        let default_provider = config.provider.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let task = starting.clone();
                let routes = routes.clone();
                let providers = providers.clone();
                let config_tls_cert = config_tls_cert.clone();
                let config_tls_key = config_tls_key.clone();
                let config_listen = config_listen.clone();
                let default_provider = default_provider.clone();
                let shutdown = start_shutdown.clone();
                Box::pin(async move {
                    let access_key = env::var("WAF_ACCESS_KEY").unwrap_or_default();
                    let secret_key = env::var("WAF_SECRET_KEY").unwrap_or_default();
                    if !(16..=128).contains(&access_key.len())
                        || !access_key.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                        || !(32..=256).contains(&secret_key.len())
                        || secret_key.trim() != secret_key
                        || secret_key.bytes().any(|byte| byte.is_ascii_whitespace())
                    {
                        return Err(Status::failed_precondition("valid WAF_ACCESS_KEY and WAF_SECRET_KEY are required"));
                    }
                    let http_state = HttpState {
                        access_key,
                        signing_key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, secret_key.as_bytes())),
                        replay_nonces: Arc::new(Mutex::default()),
                        timeout,
                        routes,
                        providers,
                        host: host.clone(),
                        default_provider,
                        readiness: Arc::new(Mutex::default()),
                    };
                    let listener = TcpListener::bind(config_listen.as_str())
                        .await
                        .map_err(|_| Status::internal("REST API listen failed"))?;
                    let tls = if config_tls_cert.as_os_str().is_empty() {
                        None
                    } else {
                        crate::ingress::load_tls(&crate::config::Tls {
                            enabled: true,
                            cert_file: config_tls_cert,
                            key_file: config_tls_key,
                        })
                        .map_err(|_| Status::internal("REST API TLS configuration failed"))?
                    };
                    let app = Router::new()
                        .fallback(dispatch)
                        .layer(middleware::from_fn(response_policy))
                        .with_state(http_state);
                    let fail_host = host.clone();
                    *task.lock().await = Some(tokio::spawn(async move {
                        if let Err(error) = serve_http(listener, app, tls, shutdown).await {
                            fail_host.fail(error);
                        }
                    }));
                    Ok(())
                })
            })),
            stop_with_context: Some(Arc::new(move |_, context| {
                let task = http_task.clone();
                let shutdown = stop_shutdown.clone();
                let providers = stop_providers.clone();
                let backends = stop_backends.clone();
                Box::pin(async move {
                    shutdown.cancel();
                    let stop_result = if let Some(mut task) = task.lock().await.take() {
                        tokio::select! {
                            result = &mut task => {
                                result.map_err(|_| Status::internal("REST API server task failed"))
                            }
                            () = context.cancelled() => {
                                task.abort();
                                let _ = task.await;
                                Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                    Status::deadline_exceeded("context deadline exceeded")
                                } else {
                                    Status::cancelled("context canceled")
                                })
                            }
                        }
                    } else {
                        Ok(())
                    };
                    if let Ok(mut registry) = providers.write() {
                        registry.closed = true;
                        for provider in registry.providers.values() {
                            provider.client.close();
                        }
                        registry.providers.clear();
                    }
                    if let Ok(mut backends) = backends.write() {
                        backends.take();
                    }
                    stop_result
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

fn go_request_path(raw: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(raw).collect::<Vec<_>>();
    if go_escape_path(&decoded) != raw {
        return None;
    }
    let path = String::from_utf8(decoded).unwrap_or_else(|_| "\0invalid-utf8".into());
    if go_clean_path(&path) != path {
        return None;
    }
    Some(path)
}

fn go_escape_path(decoded: &[u8]) -> String {
    let mut escaped = String::with_capacity(decoded.len());
    for byte in decoded {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/[]".contains(byte) {
            escaped.push(*byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

fn go_clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            part => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

fn valid_backend_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['\\', '\r', '\n']) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(&format!("http://local{path}")) else {
        return false;
    };
    if parsed
        .fragment()
        .is_some_and(|fragment| !fragment.is_empty())
    {
        return false;
    }
    let raw_path = path.split(['?', '#']).next().unwrap_or_default();
    let decoded_path = percent_encoding::percent_decode_str(raw_path).collect::<Vec<_>>();
    go_escape_path(&decoded_path) == raw_path && !decoded_path.windows(2).any(|pair| pair == b"..")
}

fn listen_host(address: &str) -> Option<&str> {
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        return (suffix.starts_with(':') && !suffix[1..].contains(':')).then_some(host);
    }
    let (host, port) = address.rsplit_once(':')?;
    (!host.contains(':') && !port.contains(':')).then_some(host)
}

fn is_private_network_address(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => address.is_private(),
        std::net::IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or_else(|| address.is_unique_local(), |mapped| mapped.is_private()),
    }
}

async fn serve_http(
    listener: TcpListener,
    app: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if connections.len() >= MAX_HTTP_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                let app = app.clone();
                let tls = tls.clone();
                let connection_shutdown = shutdown.clone();
                connections.spawn(async move {
                    if let Some(tls) = tls {
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await
                        {
                            let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            serve_connection(stream, app, connection_shutdown, http2).await;
                        }
                    } else {
                        serve_connection(stream, app, connection_shutdown, false).await;
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn serve_connection<I>(io: I, app: Router, shutdown: CancellationToken, http2: bool)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        service::TowerToHyperService,
    };
    use tower::ServiceExt;
    let write_deadline = Arc::new(std::sync::Mutex::new(None));
    let request_write_deadline = write_deadline.clone();
    let service = tower::service_fn(move |request: Request<hyper::body::Incoming>| {
        if let Ok(mut deadline) = request_write_deadline.lock() {
            *deadline = Some(tokio::time::Instant::now() + Duration::from_secs(65));
        }
        let (parts, body) = request.map(Body::new).into_parts();
        let body = if http2 {
            request_body_with_deadline(body, Duration::from_secs(10))
        } else {
            body
        };
        app.clone().oneshot(Request::from_parts(parts, body))
    });
    let service = TowerToHyperService::new(service);
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(16 * 1024);
    let mut connection = Box::pin(builder.serve_connection_with_upgrades(
        TokioIo::new(TimeoutIo::new(
            io,
            Duration::from_secs(10),
            Duration::from_secs(30),
            !http2,
            write_deadline,
        )),
        service,
    ));
    tokio::select! {
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
        _ = &mut connection => {}
    }
}

fn request_body_with_deadline(body: Body, timeout: Duration) -> Body {
    let deadline = tokio::time::Instant::now() + timeout;
    let input = body
        .into_data_stream()
        .map(|item| item.map_err(std::io::Error::other));
    Body::from_stream(stream::unfold(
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
                        "REST API request body timeout",
                    ))),
                    true,
                ),
                item = input.next() => (item, false),
            };
            item.map(|item| (item, (input, deadline, stopped)))
        },
    ))
}

struct TimeoutIo<T> {
    inner: T,
    read_timeout: Duration,
    idle_timeout: Duration,
    absolute_read_timeout: bool,
    request_read_started: bool,
    write_deadline_state: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    applied_write_deadline: Option<tokio::time::Instant>,
    read_deadline: Pin<Box<tokio::time::Sleep>>,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<T> TimeoutIo<T> {
    fn new(
        inner: T,
        read_timeout: Duration,
        idle_timeout: Duration,
        absolute_read_timeout: bool,
        write_deadline_state: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    ) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            inner,
            read_timeout,
            idle_timeout,
            absolute_read_timeout,
            request_read_started: absolute_read_timeout,
            write_deadline_state,
            applied_write_deadline: None,
            read_deadline: Box::pin(tokio::time::sleep_until(
                now + if absolute_read_timeout {
                    read_timeout
                } else {
                    idle_timeout
                },
            )),
            write_deadline: None,
        }
    }

    fn refresh_write_deadline(&mut self) {
        let deadline = self
            .write_deadline_state
            .lock()
            .ok()
            .and_then(|deadline| *deadline);
        if deadline != self.applied_write_deadline {
            self.applied_write_deadline = deadline;
            self.write_deadline =
                deadline.map(|deadline| Box::pin(tokio::time::sleep_until(deadline)));
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TimeoutIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_deadline.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API read timeout",
            )));
        }
        if self.absolute_read_timeout && !self.request_read_started {
            self.request_read_started = true;
            let deadline = tokio::time::Instant::now() + self.read_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if !self.absolute_read_timeout
            && matches!(&result, Poll::Ready(Ok(())) if buffer.filled().len() > before)
        {
            let deadline = tokio::time::Instant::now() + self.idle_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TimeoutIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_flush(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            if self.absolute_read_timeout {
                self.request_read_started = false;
            }
            let deadline = tokio::time::Instant::now() + self.idle_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
