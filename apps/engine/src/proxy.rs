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
use tokio_util::task::TaskTracker;
use tracing::warn;
use waf::{identity, rule_packs};

use crate::{
    body_inspect, challenge,
    client_ip::{Resolver, contains},
    config::{Config, Limits, Mode, Site, normalize_host},
    crawler,
    events::{Audit, Store},
    ingress::Peer,
    inspection_memory::InspectionMemory,
    maintenance,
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

mod health;
mod policy;
mod state;
pub use health::{health, modules_status, ready};
mod handler;
pub use handler::handle;
mod modules;
use modules::*;
mod headers;
use headers::*;
mod limits;
use limits::*;
mod response_stream;
use response_stream::*;
mod replies;
use replies::*;

struct SiteRuntime {
    site: Site,
    packs: rule_packs::Detection,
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
    crawler: Option<Arc<crawler::Verifier>>,
    identity: Option<Arc<identity::Service>>,
    visitor_history: Option<Arc<visitors::History>>,
    maintenance: Option<Arc<maintenance::Maintenance>>,
    challenge: Option<Arc<challenge::Challenge>>,
    modules: Option<Arc<Clients>>,
}

impl AppState {}

#[derive(Clone, Copy)]
enum ResponseRecordKind {
    Sse,
    Ndjson,
    JsonSeq,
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

enum Detection<'a> {
    Rule(&'a Rule),
    NextJs(&'static str),
    Shield(ShieldViolation),
    Ip,
    Reputation,
    MissingUserAgent,
    UnsupportedMethod,
    RequestTargetOverride,
    ArchiveExtractionRisk,
    UnsafeXml,
    Rate(Limit<'a>),
}

#[cfg(test)]
mod forwarding_tests;

#[cfg(test)]
mod authority_tests;
