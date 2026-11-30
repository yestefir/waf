use std::{
    collections::BTreeMap,
    error::Error,
    ffi::OsString,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, HttpBody, to_bytes},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::{
    modruntime::parse_duration,
    module::{
        self, Client, Hooks, Host, Manifest, ModuleStatus,
        http_wire::{Gate, Headers, encode_headers},
    },
};

use crate::{config::Config, crawler::rpc::CheckResult, ip_share, reputation};

const SERVICES: [(&str, &str); 5] = [
    ("client-ip", "^1.0.0"),
    ("request-limits", "^1.0.0"),
    ("rate-limit", "^1.0.0"),
    ("ip-filter", "^1.0.0"),
    ("rule-engine", "^1.1.0"),
];

#[derive(Deserialize)]
struct ModuleConfig {
    inspect_timeout: Option<String>,
    crawler_timeout: Option<String>,
    #[serde(default)]
    bots: BotPolicy,
    read_header_timeout: Option<String>,
    idle_timeout: Option<String>,
    response_header_timeout: Option<String>,
    upload_timeout: Option<String>,
    max_buffered_body_bytes: Option<i64>,
    response_scan_bytes: Option<i64>,
    admin_token_env: Option<String>,
    #[serde(flatten)]
    config: Config,
}

#[derive(Clone, Copy, Default)]
pub struct ProxyTimeoutOverrides {
    pub read_header: Option<Duration>,
    pub idle: Option<Duration>,
    pub response_header: Option<Duration>,
    pub upload: Option<Duration>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BotPolicy {
    block_fake_crawlers: Option<bool>,
    block_ai_crawlers: Option<bool>,
    allow_seo_ai_crawlers: bool,
}

#[derive(Default)]
pub struct BotVerdict {
    pub verified: bool,
    pub search_crawler: bool,
    pub denial: Option<BotDenial>,
}

pub struct BotDenial {
    pub category: &'static str,
    pub rule: &'static str,
    pub message: &'static str,
}

impl BotPolicy {
    fn judge(self, result: CheckResult<'_>, public_read: bool, path: &str) -> BotVerdict {
        let search_crawler = result.dns.verified && public_read;
        let mut verdict = BotVerdict {
            verified: search_crawler,
            search_crawler,
            denial: None,
        };
        if self.block_fake_crawlers.unwrap_or(true)
            && result.claims_crawler
            && !result.dns.verified
            && !result.dns.inconclusive
        {
            verdict.denial = Some(BotDenial {
                category: "fake_bot",
                rule: "fake-search-bot-spoof",
                message: "fake search crawler rejected",
            });
            return verdict;
        }
        if self.block_ai_crawlers.unwrap_or(true) {
            let impostor = result.ranges.known && result.ranges.fresh && !result.ranges.verified;
            let range_verified = result.ranges.verified && result.ranges.fresh;
            if result.is_ai_bot {
                if self.allow_seo_ai_crawlers
                    && result.is_seo_bot
                    && public_read
                    && !impostor
                    && (result.dns.verified || range_verified)
                {
                    verdict.verified |= range_verified;
                } else {
                    verdict.denial = Some(BotDenial {
                        category: "ai_bot",
                        rule: "ai-crawler-blocked",
                        message: "ai crawlers are not permitted",
                    });
                }
            } else if result.is_scraper && !matches!(path, "/health" | "/__waf/health") {
                verdict.denial = Some(BotDenial {
                    category: "ai_bot",
                    rule: "automated-scraper-blocked",
                    message: "automated scrapers are not permitted",
                });
            }
        }
        verdict.verified |=
            result.social_preview && result.ranges.verified && result.ranges.fresh && public_read;
        verdict
    }
}

impl ModuleConfig {
    fn normalize(
        &mut self,
        directory: &Path,
    ) -> Result<(Duration, ProxyTimeoutOverrides), Box<dyn Error>> {
        let mut timeouts = ProxyTimeoutOverrides::default();
        for (input, seconds, exact, zero_default) in [
            (
                &self.read_header_timeout,
                &mut self.config.timeouts.read_header_seconds,
                &mut timeouts.read_header,
                None,
            ),
            (
                &self.idle_timeout,
                &mut self.config.timeouts.idle_seconds,
                &mut timeouts.idle,
                None,
            ),
            (
                &self.response_header_timeout,
                &mut self.config.timeouts.upstream_seconds,
                &mut timeouts.response_header,
                Some(30),
            ),
            (
                &self.upload_timeout,
                &mut self.config.timeouts.upload_seconds,
                &mut timeouts.upload,
                Some(15 * 60),
            ),
        ] {
            if let Some(input) = input {
                let mut duration = parse_duration(input).ok_or("invalid proxy timeout")?;
                if duration.is_zero()
                    && let Some(seconds) = zero_default
                {
                    duration = Duration::from_secs(seconds);
                }
                *seconds = duration.as_secs() + u64::from(duration.subsec_nanos() != 0);
                *exact = Some(duration);
            }
        }
        if let Some(bytes) = self.max_buffered_body_bytes.filter(|bytes| *bytes != 0) {
            if !(1..=16 * 1024 * 1024).contains(&bytes) {
                return Err("max_buffered_body_bytes must be 1..16777216".into());
            }
            self.config.limits.request_inspection_bytes = usize::try_from(bytes)?;
        }
        if let Some(bytes) = self.response_scan_bytes.filter(|bytes| *bytes != 0) {
            self.config.limits.response_inspection_bytes = usize::try_from(bytes.max(0))?;
        }
        self.config.validate(&directory.join("config.yml"))?;
        let timeout = self.inspect_timeout.as_deref().map_or(
            Ok::<Duration, Box<dyn Error>>(Duration::from_secs(1)),
            |input| parse_duration(input).ok_or_else(|| "invalid inspect_timeout".into()),
        )?;
        Ok((timeout, timeouts))
    }
}

pub struct Serving {
    pub clients: Arc<Clients>,
    pub stop: CancellationToken,
    pub ready: Arc<std::sync::Mutex<Option<oneshot::Sender<Result<(), String>>>>>,
    pub host: Host,
    pub admin_token: Option<String>,
    pub timeouts: ProxyTimeoutOverrides,
    pub metrics_listen: Option<String>,
    pub status_timeout: Duration,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("proxy", "1.5.0");
    manifest.description = "Streaming HTTP/WebSocket proxy with modular request inspection".into();
    manifest.capabilities = vec!["http.proxy".into()];
    manifest.requires = SERVICES
        .into_iter()
        .map(|(id, version)| (id.into(), version.into()))
        .collect();
    manifest
        .optional
        .insert("maintenance".into(), "^1.2.0".into());
    manifest
        .optional
        .insert("challenge".into(), "^1.2.0".into());
    manifest.optional.insert("crawler".into(), "^1.1.0".into());
    manifest
        .optional
        .insert("reputation".into(), "^1.0.0".into());
    manifest.optional.insert("ip-share".into(), "^1.0.0".into());
    manifest.optional.insert("identity".into(), "^1.1.0".into());
    manifest.optional.insert("events".into(), "^1.0.0".into());
    manifest.optional.insert("postgres".into(), "^1.0.0".into());
    let mut dependencies: Vec<_> = SERVICES
        .into_iter()
        .map(|(module, version)| {
            json!({
                "module": module, "required": true, "version": version,
                "active_when_missing": false, "fallback_behavior": "abort",
            })
        })
        .collect();
    dependencies.push(json!({
        "module": "maintenance", "required": false, "version": "^1.2.0",
        "active_when_missing": true, "fallback_behavior": "bypass_maintenance",
        "capabilities_used": ["maintenance.check"],
    }));
    dependencies.push(json!({
        "module": "challenge", "required": false, "version": "^1.2.0",
        "active_when_missing": true, "fallback_behavior": "bypass_challenge",
        "capabilities_used": ["challenge.check", "challenge.observe"],
    }));
    dependencies.push(json!({
        "module": "crawler", "required": false, "version": "^1.1.0",
        "active_when_missing": true, "fallback_behavior": "no_bot_verification",
        "capabilities_used": ["crawler.verify"],
    }));
    dependencies.push(json!({
        "module": "reputation", "required": false, "version": "^1.0.0",
        "active_when_missing": true, "fallback_behavior": "omit_reputation",
        "capabilities_used": ["reputation.score", "reputation.strike"],
    }));
    dependencies.push(json!({
        "module": "ip-share", "required": false, "version": "^1.0.0",
        "active_when_missing": true, "fallback_behavior": "fail_open_for_shared_lists",
        "capabilities_used": ["ipshare.inspect"],
    }));
    for (module, version, capability, fallback) in [
        (
            "identity",
            "^1.1.0",
            "identity.assert",
            "omit_identity_assertion",
        ),
        ("events", "^1.0.0", "events.add", "local_event_store"),
        (
            "postgres",
            "^1.0.0",
            "postgres.events.add",
            "local_database",
        ),
    ] {
        dependencies.push(json!({
            "module":module,"required":false,"version":version,
            "active_when_missing":true,"fallback_behavior":fallback,
            "capabilities_used":[capability],
        }));
    }
    manifest.requirements = Some(json!({
        "module": "proxy", "name": "Traffic Proxy", "provides": manifest.capabilities,
        "dependencies": dependencies,
        "emits": ["request.blocked"], "consumers": [],
    }));
    module::run_with_args(manifest, args, |builder| {
        let mut config: ModuleConfig = module::load_config(builder.directory())?;
        let (timeout, timeouts) = config.normalize(builder.directory())?;
        let crawler_timeout = config
            .crawler_timeout
            .as_deref()
            .map_or(Ok(timeout.max(Duration::from_secs(2))), |value| {
                parse_duration(value).ok_or("invalid crawler_timeout")
            })?;
        let bots = config.bots;
        let admin_token = config
            .admin_token_env
            .as_deref()
            .and_then(|name| std::env::var(name).ok())
            .filter(|token| !token.is_empty());
        let metrics_listen = config.config.metrics_listen.clone();
        let config = Arc::new(Mutex::new(Some(config.config)));
        let task = Arc::new(Mutex::new(None::<tokio::task::JoinHandle<()>>));
        let start_task = task.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let (config, task, admin_token, metrics_listen) = (
                    config.clone(),
                    start_task.clone(),
                    admin_token.clone(),
                    metrics_listen.clone(),
                );
                Box::pin(async move {
                    let clients =
                        Arc::new(Clients::connect(&host, timeout, crawler_timeout, bots).await?);
                    let mut config = config
                        .lock()
                        .await
                        .take()
                        .ok_or_else(|| Status::failed_precondition("proxy already started"))?;
                    if config.identity.enabled && clients.identity.is_none() {
                        return Err(Status::failed_precondition(
                            "identity.enabled requires the identity module",
                        ));
                    }
                    for (name, enabled, present) in [
                        (
                            "maintenance",
                            config.maintenance.enabled(),
                            clients.maintenance.is_some(),
                        ),
                        (
                            "challenge",
                            config.challenge.enabled(),
                            clients.challenge.is_some(),
                        ),
                        (
                            "crawler",
                            config.crawler.enabled(),
                            clients.crawler.is_some(),
                        ),
                        (
                            "reputation",
                            config.reputation.enabled,
                            clients.reputation.is_some(),
                        ),
                        (
                            "ip-share",
                            config.ip_share.enabled(),
                            clients.ip_share.is_some(),
                        ),
                    ] {
                        if enabled && !present {
                            return Err(Status::failed_precondition(format!(
                                "{name} is enabled in proxy config but its module is missing"
                            )));
                        }
                    }
                    if clients.maintenance.is_some() && config.maintenance.enabled() {
                        return Err(Status::unknown(
                            "configure maintenance in the module or the proxy",
                        ));
                    }
                    if clients.challenge.is_some() && config.challenge.enabled() {
                        return Err(Status::unknown(
                            "configure challenge in the module or the proxy",
                        ));
                    }
                    config.limits.max_header_bytes = clients.max_header_bytes;
                    if clients.crawler.is_some() && config.crawler.enabled() {
                        return Err(Status::unknown(
                            "configure crawler in the module or the proxy",
                        ));
                    }
                    if clients.reputation.is_some() && config.reputation.enabled {
                        return Err(Status::unknown(
                            "configure reputation in the module or the proxy",
                        ));
                    }
                    if clients.ip_share.is_some() && config.ip_share.enabled() {
                        return Err(Status::unknown(
                            "configure IP share in the module or the proxy",
                        ));
                    }
                    let (ready, started) = oneshot::channel();
                    let ready = Arc::new(std::sync::Mutex::new(Some(ready)));
                    let startup = ready.clone();
                    let stop = host.context();
                    if stop.is_cancelled() {
                        return Err(Status::unavailable("proxy stopping"));
                    }
                    let serving = Serving {
                        clients,
                        stop,
                        ready,
                        host: host.clone(),
                        admin_token,
                        timeouts,
                        metrics_listen,
                        status_timeout: timeout,
                    };
                    *task.lock().await = Some(tokio::spawn(async move {
                        if let Err(error) = crate::serve(config, None, Some(serving)).await {
                            tracing::error!(%error, "proxy failed");
                            let startup_sender = startup
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(startup_sender) = startup_sender {
                                let _ = startup_sender.send(Err(error.to_string()));
                            } else {
                                host.fail(error);
                            }
                        }
                    }));
                    started
                        .await
                        .map_err(|_| Status::unknown("proxy failed to start"))?
                        .map_err(Status::unknown)
                })
            })),
            stop_with_context: Some(Arc::new(move |_, context| {
                let task = task.clone();
                Box::pin(async move {
                    if let Some(mut task) = task.lock().await.take() {
                        tokio::select! {
                            biased;
                            result = &mut task => {
                                result.map_err(|_| Status::internal("proxy task failed"))?;
                            }
                            () = context.cancelled() => {
                                task.abort();
                                let _ = task.await;
                                return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                    Status::deadline_exceeded("context deadline exceeded")
                                } else {
                                    Status::cancelled("context canceled")
                                });
                            }
                        }
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

pub struct Clients {
    host: Host,
    ip: Client,
    limits: Client,
    rate: Client,
    filter: Client,
    rules: Client,
    maintenance: Option<Client>,
    challenge: Option<Client>,
    crawler: Option<Client>,
    pub reputation: Option<Arc<reputation::rpc::Peer>>,
    ip_share_runtime: Option<Client>,
    pub ip_share: Option<Arc<ip_share::rpc::Peer>>,
    identity: Option<Client>,
    events: Option<Client>,
    postgres: Option<Client>,
    crawler_timeout: Duration,
    bots: BotPolicy,
    timeout: Duration,
    pub sample_bytes: usize,
    max_header_bytes: usize,
}

async fn timed_call<T: DeserializeOwned>(
    stage: &str,
    client: &Client,
    method: &str,
    input: impl Serialize,
    timeout: Duration,
) -> Result<T, Status> {
    let started = Instant::now();
    let result = client.call_with_timeout(method, input, timeout).await;
    crate::proxy_metrics::observe(stage, started.elapsed(), result.is_err());
    result
}

#[derive(Deserialize)]
struct RuleSettings {
    max_inspect_bytes: usize,
    #[serde(default)]
    max_request_body_match_bytes: Option<usize>,
    #[serde(default)]
    max_response_body_match_bytes: Option<usize>,
    #[serde(default)]
    rules_version: Option<u64>,
    #[serde(default)]
    has_response_header_rules: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct LimitSiteSettings {
    max_body_bytes: i64,
    max_action_bytes: i64,
    max_upload_bytes: i64,
    max_chunk_bytes: i64,
    #[serde(
        default,
        deserialize_with = "waf::module::deserialize_go_optional_string_vec"
    )]
    chunk_paths: Option<Vec<String>>,
    max_concurrent_requests: i64,
}

impl LimitSiteSettings {
    fn inherit(&mut self, defaults: &Self) {
        for (value, fallback) in [
            (&mut self.max_body_bytes, defaults.max_body_bytes),
            (&mut self.max_action_bytes, defaults.max_action_bytes),
            (&mut self.max_upload_bytes, defaults.max_upload_bytes),
            (&mut self.max_chunk_bytes, defaults.max_chunk_bytes),
            (
                &mut self.max_concurrent_requests,
                defaults.max_concurrent_requests,
            ),
        ] {
            if *value <= 0 {
                *value = fallback;
            }
        }
        if self.chunk_paths.as_ref().is_none_or(Vec::is_empty) {
            self.chunk_paths.clone_from(&defaults.chunk_paths);
        }
    }

    fn validate(&self) -> bool {
        self.max_body_bytes >= 1
            && self.max_action_bytes >= 1
            && self.max_upload_bytes >= 0
            && self.max_chunk_bytes >= 0
            && self.max_concurrent_requests >= 0
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LimitSettings {
    max_url_bytes: i64,
    max_header_bytes: i64,
    #[serde(flatten)]
    defaults: LimitSiteSettings,
    sites: Option<BTreeMap<String, LimitSiteSettings>>,
}

impl LimitSettings {
    fn validate(&mut self) -> Result<(), Status> {
        if self.max_url_bytes < 1 || !(1..=256 * 1024).contains(&self.max_header_bytes) {
            return Err(Status::unknown(
                "positive URL limit and header limit <=256 KiB required",
            ));
        }
        if !self.defaults.validate() {
            return Err(Status::unknown("invalid body or concurrency limits"));
        }
        if let Some(sites) = &mut self.sites {
            for (name, settings) in sites {
                if name.is_empty() {
                    return Err(Status::unknown("empty site name"));
                }
                settings.inherit(&self.defaults);
                if !settings.validate() {
                    return Err(Status::unknown(format!(
                        "site {name}: invalid body or concurrency limits"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Assertion {
    assertion: String,
}

#[derive(Deserialize)]
pub struct Resolved {
    pub ip: IpAddr,
    pub trusted_peer: bool,
}

#[derive(Deserialize)]
pub struct Decision {
    pub allowed: bool,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub retry_after: Option<u64>,
}

impl Decision {
    pub fn status(&self) -> StatusCode {
        self.status
            .and_then(|code| StatusCode::from_u16(code).ok())
            .filter(|status| status.is_client_error() || status.is_server_error())
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[derive(Deserialize)]
pub struct RequestPolicy {
    #[serde(flatten)]
    pub decision: Decision,
    pub max_body_bytes: u64,
    pub max_concurrent_requests: usize,
    pub upload: bool,
}

#[derive(Clone, Serialize)]
pub struct Inspection<'a> {
    site: &'a str,
    client_ip: IpAddr,
    method: String,
    uri: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    header: Headers,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nextjs_image_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules_version: Option<u64>,
}

impl<'a> Inspection<'a> {
    pub fn new(site: &'a str, ip: IpAddr, request: &Request<Body>, target: &Uri) -> Self {
        Self {
            site,
            client_ip: ip,
            method: request.method().as_str().into(),
            uri: target
                .path_and_query()
                .map_or("/", |uri| uri.as_str())
                .into(),
            header: encode_headers(request.headers(), |_| true),
            nextjs_image_hosts: Vec::new(),
            rules_version: None,
        }
    }

    pub fn set_rules_version(&mut self, version: Option<u64>) {
        self.rules_version = version;
    }

    pub fn set_nextjs_image_hosts(&mut self, hosts: &[String]) {
        self.nextjs_image_hosts = hosts.to_vec();
    }

    pub fn response(
        site: &'a str,
        ip: IpAddr,
        method: &str,
        uri: &Uri,
        version: Option<u64>,
    ) -> Inspection<'a> {
        Inspection {
            site,
            client_ip: ip,
            method: method.to_owned(),
            uri: uri
                .path_and_query()
                .map_or("/", |uri| uri.as_str())
                .to_owned(),
            header: Headers::default(),
            nextjs_image_hosts: Vec::new(),
            rules_version: version,
        }
    }
}

impl Clients {
    pub fn stop_token(&self) -> CancellationToken {
        self.host.context()
    }

    async fn connect(
        host: &Host,
        timeout: Duration,
        crawler_timeout: Duration,
        bots: BotPolicy,
    ) -> Result<Self, Status> {
        let ip = host.service("client-ip")?;
        let limits = host.service("request-limits")?;
        let rate = host.service("rate-limit")?;
        let filter = host.service("ip-filter")?;
        let rules = host.service("rule-engine")?;
        let maintenance = host.optional_service("maintenance")?;
        let challenge = host.optional_service("challenge")?;
        let crawler = host.optional_service("crawler")?;
        let reputation = host.optional_service("reputation")?;
        let ip_share = host.optional_service("ip-share")?;
        let identity = host.optional_service("identity")?;
        let events = host.optional_service("events")?;
        let postgres = host.optional_service("postgres")?;
        let required = [
            ("client-ip", &ip),
            ("request-limits", &limits),
            ("rate-limit", &rate),
            ("ip-filter", &filter),
            ("rule-engine", &rules),
        ];
        for (id, client) in required.into_iter().chain(
            [
                ("maintenance", maintenance.as_ref()),
                ("challenge", challenge.as_ref()),
                ("crawler", crawler.as_ref()),
                ("reputation", reputation.as_ref()),
                ("ip-share", ip_share.as_ref()),
                ("identity", identity.as_ref()),
                ("events", events.as_ref()),
                ("postgres", postgres.as_ref()),
            ]
            .into_iter()
            .filter_map(|(id, client)| client.map(|client| (id, client))),
        ) {
            let status: ModuleStatus = client
                .call_with_timeout("runtime.status", (), timeout)
                .await?;
            if !status.ready {
                return Err(Status::unknown(format!("{id} not ready")));
            }
        }
        if let Some(ip_share) = &ip_share {
            let stop = host.context();
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                let status: Value = ip_share
                    .call_with_timeout("ipshare.status", (), timeout)
                    .await?;
                if status["mode"].as_str() != Some("block") {
                    break;
                }
                if status["enabled"].as_bool() != Some(true) {
                    return Err(Status::failed_precondition(
                        "ip-share block mode requires the list service and API key",
                    ));
                }
                if status["healthy"].as_bool() == Some(true) {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(Status::unavailable(
                        "IP share block lists did not synchronize",
                    ));
                }
                tokio::select! {
                    biased;
                    () = stop.cancelled() => {
                        return Err(Status::unavailable("proxy stopping"));
                    }
                    () = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
        }
        let settings: RuleSettings = rules
            .call_with_timeout("rules.settings", (), timeout)
            .await?;
        if !(crate::body_inspect::MIN_STREAM_SAMPLE_BYTES..=256 * 1024)
            .contains(&settings.max_inspect_bytes)
        {
            return Err(Status::unknown("invalid rule inspection limit"));
        }
        let mut limit: LimitSettings = limits
            .call_with_timeout("request-limits.settings", (), timeout)
            .await?;
        limit.validate()?;
        Ok(Self {
            host: host.clone(),
            ip,
            limits,
            rate,
            filter,
            rules,
            maintenance,
            challenge,
            crawler,
            reputation: reputation
                .map(|client| Arc::new(reputation::rpc::Peer::new(client, timeout))),
            ip_share_runtime: ip_share.clone(),
            ip_share: ip_share.map(|client| Arc::new(ip_share::rpc::Peer::new(client, timeout))),
            identity,
            events,
            postgres,
            crawler_timeout,
            bots,
            timeout,
            sample_bytes: settings.max_inspect_bytes,
            max_header_bytes: limit.max_header_bytes as usize,
        })
    }

    pub async fn resolve(&self, request: &HeaderMap, peer: SocketAddr) -> Result<Resolved, Status> {
        let headers = encode_headers(request, |key| {
            matches!(key, "x-forwarded-for" | "cf-connecting-ip")
        });
        timed_call(
            "client-ip",
            &self.ip,
            "client-ip.resolve",
            json!({"remote_addr": peer, "header": headers}),
            self.timeout,
        )
        .await
    }

    pub async fn identity_assertion(&self, ip: IpAddr) -> Result<Option<String>, Status> {
        let Some(identity) = &self.identity else {
            return Ok(None);
        };
        let result: Assertion = identity
            .call_with_timeout("identity.assert", json!({"ip":ip}), self.timeout)
            .await?;
        if result.assertion.len() > 8192
            || !result.assertion.starts_with("v1.")
            || result.assertion.contains(['\r', '\n'])
        {
            return Err(Status::invalid_argument("invalid identity assertion"));
        }
        Ok(Some(result.assertion))
    }

    pub async fn record_request(&self) {
        if let Some(events) = &self.events
            && let Err(error) = events
                .call_with_timeout::<_, Value>("events.count-request", json!({}), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "event request count failed");
        }
        if let Some(postgres) = &self.postgres
            && let Err(error) = postgres
                .call_with_timeout::<_, Value>("postgres.requests.add", json!({}), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "PostgreSQL request count failed");
        }
    }

    pub async fn record_blocked(
        &self,
        event: Value,
        site: &str,
        ip: IpAddr,
        reason: &str,
        stage: &str,
        emit: bool,
    ) {
        if let Some(events) = &self.events
            && let Err(error) = events
                .call_with_timeout::<_, Value>("events.add", event.clone(), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "event write failed");
        }
        if let Some(postgres) = &self.postgres {
            match postgres
                .call_with_timeout::<_, Value>(
                    "postgres.events.add",
                    json!({"event":event}),
                    self.timeout,
                )
                .await
            {
                Ok(result) if result["queued"] == false => {
                    tracing::warn!("PostgreSQL event queue full; event dropped")
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(code = %error.code(), "PostgreSQL event write failed")
                }
            }
        }
        if emit
            && let Err(error) = self.host.emit(
                "request.blocked",
                json!({
                    "site":site,"ip":ip,"client_ip":ip,"reason":reason,"stage":stage
                }),
            )
        {
            tracing::warn!(code = %error.code(), "blocked event delivery failed");
        }
    }

    pub fn limit_input(
        site: &str,
        request: &Request<Body>,
        content_length: Option<u64>,
    ) -> Result<Value, Status> {
        let body = request.body().size_hint().exact() != Some(0);
        let length = match content_length {
            Some(value) => i64::try_from(value)
                .map_err(|_| Status::invalid_argument("invalid content length"))?,
            None if body => -1,
            None => 0,
        };
        let host = request
            .uri()
            .authority()
            .map(|value| value.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
            });
        let header_bytes = 8
            + host.map_or(0, str::len)
            + request
                .headers()
                .iter()
                .filter(|(name, _)| **name != header::HOST)
                .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
                .sum::<usize>();
        Ok(json!({
            "site": site, "method": request.method().as_str(),
            "uri": request.uri().path_and_query().map_or("/", |uri| uri.as_str()),
            "path": percent_decode_str(request.uri().path()).decode_utf8_lossy(),
            "content_type": request.headers().get(header::CONTENT_TYPE).map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()).unwrap_or_default(),
            "next_action": request.headers().get("next-action").is_some_and(|value| !String::from_utf8_lossy(value.as_bytes()).trim().is_empty()),
            "length": length, "has_body": body, "header_bytes": header_bytes,
        }))
    }

    pub async fn limits(&self, input: Value) -> Result<RequestPolicy, Status> {
        timed_call(
            "request-limits",
            &self.limits,
            "request-limits.check",
            input,
            self.timeout,
        )
        .await
    }

    pub async fn rate(&self, inspect: &Inspection<'_>) -> Result<Decision, Status> {
        timed_call(
            "rate-limit",
            &self.rate,
            "request.inspect",
            json!({
                "site": inspect.site,
                "client_ip": inspect.client_ip,
                "method": inspect.method,
                "uri": inspect.uri,
                "header": inspect.header,
            }),
            self.timeout,
        )
        .await
    }

    pub async fn filter(&self, inspect: &Inspection<'_>) -> Result<Decision, Status> {
        timed_call(
            "ip-filter",
            &self.filter,
            "ipfilter.inspect",
            inspect,
            self.timeout,
        )
        .await
    }

    pub async fn inspect(
        &self,
        inspect: &Inspection<'_>,
        sample: &[u8],
        content_type: Option<&str>,
    ) -> Result<Decision, Status> {
        let mut inspect = inspect.clone();
        if let Some(value) = content_type {
            inspect
                .header
                .insert("Content-Type".into(), vec![value.into()]);
        }
        #[derive(Serialize)]
        struct Sample<'a> {
            #[serde(flatten)]
            inspect: Inspection<'a>,
            body: String,
        }
        timed_call(
            "rule-engine",
            &self.rules,
            "rules.inspect",
            Sample {
                inspect,
                body: STANDARD.encode(sample),
            },
            self.timeout,
        )
        .await
    }

    pub async fn inspect_websocket(
        &self,
        site: &str,
        client_ip: IpAddr,
        method: &str,
        uri: &Uri,
        sample: &[u8],
        response: bool,
    ) -> Result<Decision, Status> {
        if sample.len() > self.sample_bytes {
            return Err(Status::out_of_range(
                "WebSocket message exceeds the rule inspection limit",
            ));
        }
        let inspect = Inspection {
            site,
            client_ip,
            method: method.into(),
            uri: uri.to_string(),
            header: Headers::default(),
            nextjs_image_hosts: Vec::new(),
            rules_version: None,
        };
        let mut input =
            serde_json::to_value(&inspect).map_err(|_| Status::internal("invalid rule payload"))?;
        input
            .as_object_mut()
            .expect("inspection object")
            .remove("header");
        input["body"] = Value::String(STANDARD.encode(sample));
        let rpc = if response {
            input["status"] = json!(StatusCode::OK.as_u16());
            input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
            "rules.inspect-response"
        } else {
            "rules.inspect-body"
        };
        timed_call("rule-engine", &self.rules, rpc, &input, self.timeout).await
    }

    pub async fn windows(
        &self,
        inspect: &Inspection<'_>,
        phase: SamplePhase<'_>,
        mut bytes: &[u8],
    ) -> Result<Decision, Status> {
        let (window_size, overlap) = match phase {
            SamplePhase::Body => (
                self.sample_bytes,
                crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(self.sample_bytes / 2),
            ),
            SamplePhase::Response(_, _, _) => {
                let window = self.sample_bytes.max(4097);
                (
                    window,
                    crate::rules::MAX_BASE64_RULE_OVERLAP_BYTES.min(window.saturating_sub(1)),
                )
            }
        };
        let mut input =
            serde_json::to_value(inspect).map_err(|_| Status::internal("invalid rule payload"))?;
        let method = match phase {
            SamplePhase::Body => {
                input
                    .as_object_mut()
                    .expect("inspection object")
                    .remove("header");
                "rules.inspect-body"
            }
            SamplePhase::Response(status, uri, media) => {
                input
                    .as_object_mut()
                    .expect("inspection object")
                    .remove("header");
                input["header"] = json!({"Content-Type": [media]});
                input["status"] = json!(status.as_u16());
                input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
                "rules.inspect-response"
            }
        };
        let mut continuation = false;
        loop {
            let end = window_size.min(bytes.len());
            input["body"] = Value::String(STANDARD.encode(&bytes[..end]));
            input["window_continuation"] = json!(continuation);
            let decision: Decision =
                timed_call("rule-engine", &self.rules, method, &input, self.timeout).await?;
            if !decision.allowed || end == bytes.len() {
                return Ok(decision);
            }
            bytes = &bytes[end - overlap..];
            continuation = true;
        }
    }

    pub async fn rule_scan_settings(
        &self,
    ) -> Result<(Option<usize>, Option<usize>, Option<u64>, bool), Status> {
        let settings: RuleSettings = timed_call(
            "rule-engine",
            &self.rules,
            "rules.settings",
            (),
            self.timeout,
        )
        .await?;
        Ok((
            settings.max_request_body_match_bytes,
            settings.max_response_body_match_bytes,
            settings.rules_version,
            settings.has_response_header_rules,
        ))
    }

    pub async fn inspect_response_headers(
        &self,
        site: &str,
        client_ip: IpAddr,
        method: &str,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        rules_version: Option<u64>,
    ) -> Result<Decision, Status> {
        let inspection = Inspection::response(site, client_ip, method, uri, rules_version);
        let mut input = serde_json::to_value(inspection)
            .map_err(|_| Status::internal("invalid rule payload"))?;
        input["header"] = serde_json::to_value(encode_headers(headers, |_| true))
            .map_err(|_| Status::internal("invalid response headers"))?;
        input["status"] = json!(status.as_u16());
        input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
        input["body"] = json!("");
        timed_call(
            "rule-engine",
            &self.rules,
            "rules.inspect-response-headers",
            &input,
            self.timeout,
        )
        .await
    }

    pub async fn ready(&self, mode: crate::config::Mode) -> bool {
        if let Some(reputation) = &self.reputation
            && !reputation.ready().await
        {
            return false;
        }
        if self.reputation.is_some()
            && let Some(postgres) = &self.postgres
        {
            let status = postgres
                .call_with_timeout::<_, Value>("postgres.status", (), self.timeout)
                .await;
            if !status.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        if let Some(ip_share) = &self.ip_share_runtime {
            let result = ip_share
                .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status.ready) {
                return false;
            }
            if mode == crate::config::Mode::Block {
                let status = ip_share
                    .call_with_timeout::<_, Value>("ipshare.status", (), self.timeout)
                    .await;
                if !status.is_ok_and(|status| {
                    status["healthy"]
                        .as_bool()
                        .unwrap_or_else(|| status["enabled"].as_bool() == Some(false))
                }) {
                    return false;
                }
            }
        }
        if let Some(identity) = &self.identity {
            let result = identity
                .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status.ready) {
                return false;
            }
            let dependencies = identity
                .call_with_timeout::<_, Value>("identity.status", (), self.timeout)
                .await;
            if !dependencies.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        if let Some(challenge) = &self.challenge {
            let result = challenge
                .call_with_timeout::<_, Value>("challenge.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        for client in [
            &self.ip,
            &self.limits,
            &self.rate,
            &self.filter,
            &self.rules,
        ]
        .into_iter()
        .chain(self.challenge.as_ref())
        .chain(self.crawler.as_ref())
        {
            let result = client
                .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status.ready) {
                return false;
            }
        }
        if let Some(client) = &self.maintenance {
            return client
                .call_with_timeout::<_, crate::maintenance::State>(
                    "maintenance.state",
                    (),
                    self.timeout,
                )
                .await
                .is_ok();
        }
        true
    }

    pub async fn maintenance(
        &self,
        request: &Inspection<'_>,
    ) -> Result<Option<Response<Body>>, Status> {
        let Some(client) = &self.maintenance else {
            return Ok(None);
        };
        let result: Gate = timed_call(
            "maintenance",
            client,
            "maintenance.check",
            json!({
                "method": request.method,
                "uri": request.uri,
                "header": request.header.get("Cookie").map(|cookie| json!({"Cookie": cookie})),
            }),
            self.timeout,
        )
        .await?;
        if result.allowed {
            return Ok(None);
        }
        let page = result
            .page
            .filter(|page| page.status == 503)
            .ok_or_else(|| Status::failed_precondition("maintenance page must return 503"))?;
        page.into_response().map(Some)
    }

    pub fn maintenance_enabled(&self) -> bool {
        self.maintenance.is_some()
    }

    pub fn challenge_enabled(&self) -> bool {
        self.challenge.is_some()
    }

    pub fn crawler_enabled(&self) -> bool {
        self.crawler.is_some()
    }

    pub async fn crawler(
        &self,
        ip: IpAddr,
        ua: &str,
        public_read: bool,
        path: &str,
    ) -> Result<BotVerdict, Status> {
        let Some(client) = &self.crawler else {
            return Ok(BotVerdict::default());
        };
        let result: CheckResult<'static> = timed_call(
            "crawler",
            client,
            "crawler.verify",
            json!({"ip": ip, "user_agent": ua}),
            self.crawler_timeout,
        )
        .await?;
        Ok(self.bots.judge(result, public_read, path))
    }

    pub async fn observe_challenge(
        &self,
        site: &str,
        ip: IpAddr,
        kind: &str,
    ) -> Result<(), Status> {
        if let Some(client) = &self.challenge {
            client
                .call_with_timeout::<_, Value>(
                    "challenge.observe",
                    json!({
                        "site": site, "client_ip": ip, "type": kind,
                    }),
                    self.timeout,
                )
                .await?;
        }
        Ok(())
    }

    pub async fn challenge(
        &self,
        inspect: &Inspection<'_>,
        request: &mut Request<Body>,
        forwarded_proto: &HeaderValue,
        verified: bool,
    ) -> Result<Option<Response<Body>>, Status> {
        use crate::challenge::VERIFY_PATH;
        let Some(client) = &self.challenge else {
            return Ok(None);
        };
        let verification = request.uri().path() == VERIFY_PATH;
        let mut content = String::new();
        if verification {
            if request.method() != Method::POST {
                return Ok(Some(
                    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response(),
                ));
            }
            if request
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Ok(Some(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()));
            }
            if request.body().size_hint().lower() > 4096 {
                return Ok(Some(StatusCode::PAYLOAD_TOO_LARGE.into_response()));
            }
            let body = std::mem::replace(request.body_mut(), Body::empty());
            content = match tokio::time::timeout(self.timeout, to_bytes(body, 4096)).await {
                Ok(Ok(body)) => match String::from_utf8(body.to_vec()) {
                    Ok(text) => text,
                    Err(_) => return Ok(Some(StatusCode::BAD_REQUEST.into_response())),
                },
                Ok(Err(_)) => return Ok(Some(StatusCode::PAYLOAD_TOO_LARGE.into_response())),
                Err(_) => return Ok(Some(StatusCode::REQUEST_TIMEOUT.into_response())),
            };
        }
        let mut headers = inspect.header.clone();
        headers.remove("X-Forwarded-Proto");
        if forwarded_proto == "https" {
            headers.insert("X-Forwarded-Proto".into(), vec!["https".into()]);
        }
        let host = request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|host| host.to_str().ok())
            })
            .unwrap_or_default();
        let result: Gate = timed_call(
            "challenge",
            client,
            "challenge.check",
            json!({
                "site": inspect.site,
                "ip": inspect.client_ip,
                "host": host,
                "method": inspect.method,
                "uri": if verification { VERIFY_PATH } else { &inspect.uri },
                "header": headers,
                "body": content,
                "verified": verified,
            }),
            self.timeout,
        )
        .await?;
        if result.allowed {
            return Ok(verification.then(|| StatusCode::NOT_FOUND.into_response()));
        }
        let page = result
            .page
            .ok_or_else(|| Status::failed_precondition("missing challenge page"))?;
        page.into_response().map(Some)
    }
}

#[derive(Clone, Copy)]
pub enum SamplePhase<'a> {
    Body,
    Response(StatusCode, &'a Uri, &'a str),
}

pub struct Admission(Arc<AtomicUsize>);

impl Admission {
    pub fn acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (limit == 0 || count < limit).then_some(())?;
                count.checked_add(1)
            })
            .ok()?;
        Some(Self(active.clone()))
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub async fn status_response(
    host: Host,
    token: Option<String>,
    headers: HeaderMap,
    timeout: Duration,
) -> Response<Body> {
    use subtle::ConstantTimeEq;
    let Some(token) = token else {
        return proxy_not_found();
    };
    let expect = format!("Bearer {token}");
    if !headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expect.as_bytes())))
    {
        return proxy_json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "unauthorized"}),
        );
    }
    match tokio::time::timeout(timeout, host.statuses()).await {
        Ok(Ok(states)) => proxy_json_response(StatusCode::OK, states),
        Ok(Err(_)) | Err(_) => proxy_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "module status unavailable"}),
        ),
    }
}

fn proxy_json_response(status: StatusCode, value: impl Serialize) -> Response<Body> {
    use axum::response::IntoResponse;
    let body = serde_json::to_string(&value)
        .unwrap_or_default()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut response = (status, format!("{body}\n")).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn proxy_not_found() -> Response<Body> {
    use axum::response::IntoResponse;
    let mut response = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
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
