use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use arc_swap::ArcSwap;
use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header, uri::Authority};
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use ring::digest::{Context, SHA256};
use serde::{
    Deserialize, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::json;
use time::{OffsetDateTime, serde::rfc3339};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::Status;
use waf::{
    body_inspect,
    module::{self, Hooks, Manifest},
    nextjs,
    rules::{
        Exclusion, GO_REGEX_NEST_LIMIT, GO_REGEX_SIZE_LIMIT, Rule, RuleSet, Scope, go_regex_error,
        go_regex_pattern, read_files,
    },
};

#[path = "waf-rule-engine/uri.rs"]
mod uri;
use uri::*;
#[path = "waf-rule-engine/engine.rs"]
mod engine;
#[path = "waf-rule-engine/wire.rs"]
mod wire;

const HISTORY_LIMIT: usize = 5;
type RuleError = Box<dyn Error + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    rules_dir: Option<PathBuf>,
    #[serde(default)]
    max_inspect_bytes: Option<i64>,
    #[serde(default)]
    categories: Option<HashMap<String, bool>>,
    #[serde(default)]
    exclusions: Option<Vec<Exclusion>>,
    #[serde(default)]
    skip_paths: Option<Vec<String>>,
}

struct Snapshot {
    rules: RuleSet,
    categories: HashMap<String, bool>,
    digest: String,
    loaded_at: OffsetDateTime,
    version: u64,
}

#[derive(Default)]
struct Reloads {
    history: VecDeque<Arc<Snapshot>>,
    attempts: u64,
    failures: u64,
}

struct RuleEngine {
    directory: PathBuf,
    max_inspect_bytes: usize,
    inspection_memory: Arc<Semaphore>,
    exclusions: Vec<Exclusion>,
    skip_paths: Vec<Regex>,
    snapshot: ArcSwap<Snapshot>,
    reloads: Mutex<Reloads>,
}

#[derive(Default)]
struct Inspection {
    client_ip: String,
    method: String,
    uri: String,
    header: Option<HashMap<String, Option<Vec<Option<String>>>>>,
    body: Option<String>,
    window_continuation: bool,
    status: i64,
    rules_version: Option<u64>,
    nextjs_image_hosts: Vec<String>,
    rule_packs: Vec<waf::rule_packs::Pack>,
    nextjs_max_action_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
enum Phase {
    Request,
    Body,
    Response,
    ResponseHeaders,
}

#[derive(Serialize)]
struct Decision {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
struct RuleStatus {
    directory: PathBuf,
    version: u64,
    #[serde(with = "rfc3339")]
    loaded_at: OffsetDateTime,
    request_rules: usize,
    response_rules: usize,
    digest: String,
    source_digest: String,
    source_changed: bool,
    categories: HashMap<String, bool>,
    reload_attempts: u64,
    reload_successes: u64,
    reload_failures: u64,
    rollback_available: bool,
    history_depth: usize,
    history_persistent: bool,
    persistent_version: u64,
}

const INSPECTIONS: [(&str, Phase); 4] = [
    ("rules.inspect", Phase::Request),
    ("rules.inspect-body", Phase::Body),
    ("rules.inspect-response", Phase::Response),
    ("rules.inspect-response-headers", Phase::ResponseHeaders),
];

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("rule-engine", "1.2.0");
    manifest.capabilities = INSPECTIONS
        .iter()
        .map(|(method, _)| *method)
        .chain([
            "rules.settings",
            "rules.status",
            "rules.categories",
            "rules.runtime",
            "rules.reload",
        ])
        .map(str::to_owned)
        .collect();
    manifest.requirements = Some(json!({
        "module": "rule-engine",
        "name": "Security Rule Engine",
        "description": "L7 inspection engine evaluating request and response rules",
        "provides": ["rules.inspect", "rules.inspect-body", "rules.inspect-response", "rules.inspect-response-headers", "rules.settings", "rules.status", "rules.categories", "rules.runtime", "rules.reload"],
        "dependencies": [],
        "emits": ["request.blocked", "security.event"],
        "consumers": ["proxy"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config = module::load_config(host.directory())?;
        let engine = Arc::new(
            RuleEngine::new(config, host.directory())
                .map_err(|error| -> Box<dyn Error> { error })?,
        );
        for (method, phase) in INSPECTIONS {
            let engine = engine.clone();
            host.handle_raw_with_presence(method, move |input, payload_present| {
                let engine = engine.clone();
                let permit = if payload_present {
                    engine.reserve_inspection(input.get().len())
                } else {
                    Err(Status::unknown("unexpected end of JSON input"))
                };
                let input = permit.as_ref().ok().map(|_| input.get().to_owned());
                async move {
                    let _permit = permit?;
                    let input = input.expect("inspection permit acquired");
                    engine.inspect(phase, &input).await
                }
            })?;
        }
        let settings = engine.clone();
        host.handle("rules.settings", move |_| {
            let engine = settings.clone();
            async move {
                let snapshot = engine.snapshot.load();
                Ok(json!({
                    "max_inspect_bytes": engine.max_inspect_bytes,
                    "max_request_body_match_bytes": snapshot.rules.max_request_body_match_bytes(),
                    "max_response_body_match_bytes": snapshot.rules.max_response_body_match_bytes(),
                    "has_response_header_rules": snapshot.rules.has_response_header_targets(),
                    "rules_version": snapshot.version,
                }))
            }
        })?;
        let status = engine.clone();
        host.handle("rules.status", move |_| {
            let status = status.clone();
            blocking(move || Ok(status.status_with(&status.reloads.lock().expect("rule reload"))))
        })?;
        let categories = engine.clone();
        host.handle("rules.categories", move |_| {
            let categories = categories.snapshot.load().categories.clone();
            async move { Ok(categories) }
        })?;
        let runtime = engine.clone();
        host.handle("rules.runtime", move |_| {
            let runtime = runtime.snapshot.load().categories.clone();
            async move { Ok(json!({"mode": "block", "applied_version": 0, "categories": runtime})) }
        })?;
        host.handle("rules.reload", move |_| {
            let engine = engine.clone();
            blocking(move || engine.reload())
        })?;
        Ok(Hooks::default())
    }))
    .await
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T, Status> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| Status::internal("rule engine task failed"))?
}
