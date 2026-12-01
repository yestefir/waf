use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderName, Method, Request, Uri},
    response::Response,
};
use percent_encoding::percent_decode_str;
use ring::hkdf;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::module::{
    self, CallContext, Client, Hooks, Manifest, ModuleStatus,
    http_wire::{Gate, Headers, Page, decode_headers},
};

use super::grants::Grants;
use super::{
    Challenge, Config, Observation, Scope, Storage, VERIFY_PATH, hex, now_ms, valid_site_id,
};

mod wire;
use wire::*;
mod service;

const TIMEOUT: Duration = Duration::from_secs(5);
const OPERATIONS: [&str; 9] = [
    "challenge.check",
    "challenge.observe",
    "challenge.status",
    "challenge.sites",
    "challenge.site.set",
    "challenge.page",
    "challenge.verify",
    "challenge.clearance",
    "challenge.vouch",
];

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    #[serde(deserialize_with = "super::default_on_null")]
    pages_dir: String,
    #[serde(deserialize_with = "super::default_on_null")]
    secret: String,
    #[serde(deserialize_with = "super::default_on_null")]
    difficulty: i64,
    #[serde(deserialize_with = "super::default_on_null")]
    ttl_seconds: i64,
    #[serde(deserialize_with = "super::default_on_null")]
    adaptive: bool,
    #[serde(deserialize_with = "super::default_on_null")]
    trust_seconds: i64,
    #[serde(deserialize_with = "super::default_on_null")]
    max_replay_entries: i64,
    allow_local_replay_storage: bool,
    always_challenge: Option<bool>,
    exempt_paths: Option<crate::path_policy::AllowedPaths>,
    #[serde(deserialize_with = "super::default_on_null")]
    sites: std::collections::BTreeMap<String, Option<super::sites::SitePolicy>>,
}

struct Service {
    challenge: Arc<Challenge>,
    gear: Option<Client>,
    redis: Option<Client>,
    grants: Grants,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Call {
    #[serde(deserialize_with = "super::default_on_null")]
    site: String,
    method: Option<String>,
    uri: Option<String>,
    #[serde(deserialize_with = "super::default_on_null")]
    ip: String,
    #[serde(deserialize_with = "super::default_on_null")]
    host: String,
    header: Option<Headers>,
    #[serde(deserialize_with = "super::default_on_null")]
    body: String,
    #[serde(deserialize_with = "super::default_on_null")]
    verified: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Event {
    #[serde(deserialize_with = "super::default_on_null")]
    site: String,
    #[serde(deserialize_with = "super::default_on_null")]
    client_ip: String,
    #[serde(rename = "type")]
    #[serde(deserialize_with = "super::default_on_null")]
    kind: String,
}

#[derive(Default)]
struct GearReply {
    required: Option<bool>,
    difficulty: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Sites {
    sites: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Change {
    #[serde(deserialize_with = "super::default_on_null")]
    site: String,
    enabled: Option<bool>,
}

#[derive(Default)]
struct RawFields(Vec<(String, Box<RawValue>)>);

#[derive(Clone, Copy)]
enum JsonFieldType {
    String,
    Boolean,
    Integer,
    Strings,
    Headers,
}

async fn peer_call<T: Serialize, R: DeserializeOwned>(
    client: &Client,
    context: &CallContext,
    method: &str,
    payload: T,
) -> Result<R, Status> {
    if context.deadline().is_some() {
        client
            .call_with_caller_context(context, method, payload)
            .await
    } else {
        client
            .call_with_context_timeout(context, method, payload, TIMEOUT)
            .await
    }
}

async fn startup_call<R: DeserializeOwned>(
    client: &Client,
    cancel: &CancellationToken,
    method: &str,
) -> Result<R, Status> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Status::cancelled("context canceled")),
        result = client.call_with_timeout(method, (), TIMEOUT) => result,
    }
}

async fn check_redis(redis: &Client, cancel: &CancellationToken) -> Result<(), Status> {
    #[derive(Deserialize)]
    struct Reply {
        ready: bool,
    }
    let reply: Reply = startup_call(redis, cancel, "redis.status").await?;
    if !reply.ready {
        return Err(Status::unknown("Redis service not ready"));
    }
    Ok(())
}

async fn check_redis_for(redis: &Client, context: &CallContext) -> Result<(), Status> {
    #[derive(Deserialize)]
    struct Reply {
        ready: bool,
    }
    let reply: Reply = peer_call(redis, context, "redis.status", ()).await?;
    if !reply.ready {
        return Err(Status::unknown("Redis service not ready"));
    }
    Ok(())
}

struct RequestTarget {
    uri: Uri,
    path: String,
}

fn storage_error(error: Status) -> Status {
    let code = match error.code() {
        tonic::Code::Ok => "OK",
        tonic::Code::Cancelled => "Canceled",
        tonic::Code::Unknown => "Unknown",
        tonic::Code::InvalidArgument => "InvalidArgument",
        tonic::Code::DeadlineExceeded => "DeadlineExceeded",
        tonic::Code::NotFound => "NotFound",
        tonic::Code::AlreadyExists => "AlreadyExists",
        tonic::Code::PermissionDenied => "PermissionDenied",
        tonic::Code::ResourceExhausted => "ResourceExhausted",
        tonic::Code::FailedPrecondition => "FailedPrecondition",
        tonic::Code::Aborted => "Aborted",
        tonic::Code::OutOfRange => "OutOfRange",
        tonic::Code::Unauthenticated => "Unauthenticated",
        tonic::Code::Internal => "Internal",
        tonic::Code::Unavailable => "Unavailable",
        tonic::Code::DataLoss => "DataLoss",
        tonic::Code::Unimplemented => "Unimplemented",
    };
    Status::with_details(
        error.code(),
        format!(
            "shared challenge storage unavailable: rpc error: code = {code} desc = {}",
            error.message()
        ),
        bytes::Bytes::copy_from_slice(error.details()),
    )
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("challenge", "1.4.0");
    manifest.description =
        "Scoped browser proof, proxy gate and externally supplied challenge page".into();
    manifest.capabilities = OPERATIONS.map(str::to_owned).into();
    manifest
        .optional
        .insert("challenge-agear".into(), "^1.2.0".into());
    manifest.optional.insert("redis".into(), "^1.0.0".into());
    manifest.requirements = Some(json!({
        "module": "challenge",
        "name": "Browser Challenge",
        "description": "Site-scoped browser proof-of-work and interactive challenges with clearance verification",
        "provides": [
            "challenge.check", "challenge.status", "challenge.vouch", "challenge.sites",
            "challenge.site.set", "challenge.observe", "challenge.page", "challenge.verify",
            "challenge.clearance"
        ],
        "dependencies": [
            {"module": "challenge-agear", "required": false, "version": "^1.2.0",
             "active_when_missing": true, "fallback_behavior": "static_difficulty",
             "capabilities_used": ["challenge.gear", "challenge.observe"],
             "description": "Optional adaptive gear. When missing, difficulty is fixed from config.yml without visitor reputation exemption."},
            {"module": "redis", "required": false, "version": "^1.0.0",
             "active_when_missing": true, "fallback_behavior": "single_process_opt_in",
             "capabilities_used": ["redis.get", "redis.set", "redis.compare-set", "redis.status"],
             "description": "Shared nonce/trust storage. Required unless single-process local replay storage is explicitly enabled; storage errors stop decisions."},
        ], "consumers": ["proxy"],
    }));
    module::run_with_args(manifest, args, |host| {
        let settings: Settings = module::load_config(host.directory())?;
        let secret = settings.secret()?;
        if !(1..=20).contains(&settings.difficulty)
            || !(1..=2_591_940).contains(&settings.ttl_seconds)
            || !(1..=2_591_940).contains(&settings.trust_seconds)
        {
            return Err("invalid challenge difficulty or TTL".into());
        }
        if settings.max_replay_entries < 0 || settings.max_replay_entries > 1_000_000 {
            return Err("max_replay_entries must be 1..1000000 (0 uses default)".into());
        }
        let mut config = settings.into_config();
        if config.max_replay_entries == 0 {
            config.max_replay_entries = Config::default().max_replay_entries;
        }
        config.resolve(host.directory());
        let service = Arc::new(OnceLock::<Service>::new());
        for method in OPERATIONS {
            let service = service.clone();
            host.handle_raw_with_context_presence(method, move |context, raw, payload_present| {
                let service = service.clone();
                async move {
                    service
                        .get()
                        .ok_or_else(|| Status::unavailable("challenge unavailable"))?
                        .dispatch(&context, method, raw, payload_present)
                        .await
                }
            })?;
        }
        let config = Arc::new(config);
        let secret = Arc::new(secret);
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let (service, config, secret) = (service.clone(), config.clone(), secret.clone());
                Box::pin(async move {
                    let cancel = host.context();
                    let redis = host.optional_service("redis")?;
                    if let Some(redis) = &redis {
                        check_redis(redis, &cancel).await?;
                    }
                    let gear = host.optional_service("challenge-agear")?;
                    if let Some(gear) = &gear {
                        let status: ModuleStatus =
                            startup_call(gear, &cancel, "runtime.status").await?;
                        if !status.ready {
                            return Err(Status::unknown("challenge-agear not ready"));
                        }
                    } else if !config.always_challenge {
                        return Err(Status::unknown(
                            "adaptive-only challenge requires challenge-agear",
                        ));
                    } else if config.sites.values().any(|site| {
                        site.enabled != Some(false) && site.always_challenge == Some(false)
                    }) {
                        return Err(Status::unknown(
                            "adaptive-only site challenge requires challenge-agear",
                        ));
                    }
                    let challenge =
                        Challenge::build(&config, &[], &secret, redis.clone().map(Storage::Module))
                            .map_err(|error| Status::failed_precondition(error.to_string()))?;
                    service
                        .set(Service {
                            challenge,
                            gear,
                            redis,
                            grants: Grants::default(),
                        })
                        .map_err(|_| Status::failed_precondition("challenge already started"))
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
