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

use crate::{config::Config, crawler::rpc::CheckResult, reputation};

mod settings;
mod startup;
pub use startup::run;
mod inspection;
mod stages;
pub use stages::status_response;
mod calls;
use calls::*;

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
    identity: Option<Client>,
    events: Option<Client>,
    postgres: Option<Client>,
    crawler_timeout: Duration,
    bots: BotPolicy,
    timeout: Duration,
    pub sample_bytes: usize,
    max_header_bytes: usize,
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct LimitSettings {
    max_url_bytes: i64,
    max_header_bytes: i64,
    #[serde(flatten)]
    defaults: LimitSiteSettings,
    sites: Option<BTreeMap<String, LimitSiteSettings>>,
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
    rule_packs: Vec<waf::rule_packs::Pack>,
    nextjs_max_action_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules_version: Option<u64>,
}

impl Clients {}

#[derive(Clone, Copy)]
pub enum SamplePhase<'a> {
    Body,
    Response(StatusCode, &'a Uri, &'a str),
}

pub struct Admission(Arc<AtomicUsize>);
