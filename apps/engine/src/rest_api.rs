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

mod auth;
use auth::*;
mod dispatch;
use dispatch::*;
mod config;
use config::*;
mod server;
use server::*;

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

#[derive(Default)]
struct ProviderResponse {
    status: i64,
    header: Option<BTreeMap<String, Option<Vec<String>>>>,
    body: Vec<u8>,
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
