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

impl Settings {
    fn into_config(self) -> Config {
        let mut config = Config {
            pages_dir: Some(self.pages_dir.into()),
            difficulty: u32::try_from(self.difficulty).unwrap_or(0),
            ttl_seconds: self.ttl_seconds,
            trust_seconds: self.trust_seconds,
            max_replay_entries: usize::try_from(self.max_replay_entries).unwrap_or(0),
            allow_local_replay_storage: self.allow_local_replay_storage,
            always_challenge: self.always_challenge.unwrap_or(true),
            exempt_paths: self.exempt_paths,
            sites: self
                .sites
                .into_iter()
                .map(|(site, policy)| (site, policy.unwrap_or_default()))
                .collect(),
            ..Config::default()
        };
        config.adaptive.enabled = self.adaptive;
        if self.adaptive {
            config.risk.clean_difficulty_cap.get_or_insert(10);
        }
        config
    }

    fn secret(&self) -> Result<String, Box<dyn Error>> {
        for name in ["WAF_CHALLENGE_SECRET", "WAF_JS_CHALLENGE_SECRET"] {
            if let Ok(secret) = std::env::var(name)
                && !secret.is_empty()
            {
                if secret.trim().is_empty() {
                    return Err(
                        "challenge secret is required (config or WAF_CHALLENGE_SECRET)".into(),
                    );
                }
                return Ok(secret);
            }
        }
        if !self.secret.trim().is_empty() {
            return Ok(self.secret.clone());
        }
        if let Ok(secret) = std::env::var("WAF_SECRET")
            && !secret.is_empty()
        {
            let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
            let prk = salt.extract(secret.as_bytes());
            let mut bytes = [0; 32];
            prk.expand(&[b"waf-challenge-secret/v1"], hkdf::HKDF_SHA256)
                .and_then(|key| key.fill(&mut bytes))
                .map_err(|_| "cannot derive challenge secret")?;
            return Ok(hex(&bytes));
        }
        Err("challenge secret is required (config or WAF_CHALLENGE_SECRET)".into())
    }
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

impl<'de> Deserialize<'de> for GearReply {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GearReplyVisitor;

        impl<'de> Visitor<'de> for GearReplyVisitor {
            type Value = GearReply;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge gear response object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut reply = GearReply::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key.eq_ignore_ascii_case("required") {
                        if let Some(value) = map.next_value::<Option<bool>>()? {
                            reply.required = Some(value);
                        }
                    } else if key.eq_ignore_ascii_case("difficulty") {
                        if let Some(value) = map.next_value::<Option<i64>>()? {
                            reply.difficulty = Some(value);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(reply)
            }
        }

        deserializer.deserialize_map(GearReplyVisitor)
    }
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

impl<'de> Deserialize<'de> for RawFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = RawFields;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value()?));
                }
                Ok(RawFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

fn decode_raw<T: DeserializeOwned>(
    raw: &RawValue,
    fields: &[(&str, JsonFieldType)],
    null_preserves: &[&str],
) -> Result<T, Status> {
    if raw.get().trim() == "null" {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid challenge request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid challenge request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, raw_value) in raw_fields.0 {
        let matched = fields
            .iter()
            .find(|(field, _)| module::go_json_field_eq(&key, field))
            .copied();
        let canonical = matched.map_or(key.as_str(), |(field, _)| field);
        if null_preserves.contains(&canonical) && raw_value.get().trim() == "null" {
            continue;
        }
        let value = if raw_value.get().trim() != "null" {
            match matched.map(|(_, field_type)| field_type) {
                Some(JsonFieldType::Strings) => {
                    let strings = serde_json::from_str::<Vec<Option<String>>>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    Value::Array(
                        strings
                            .into_iter()
                            .map(|value| Value::String(value.unwrap_or_default()))
                            .collect(),
                    )
                }
                Some(JsonFieldType::Headers) => {
                    let headers = serde_json::from_str::<
                        std::collections::BTreeMap<String, Option<Vec<Option<String>>>>,
                    >(raw_value.get())
                    .map_err(|_| Status::unknown("invalid challenge request"))?;
                    let headers: Headers = headers
                        .into_iter()
                        .map(|(name, values)| {
                            (
                                name,
                                values
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(Option::unwrap_or_default)
                                    .collect(),
                            )
                        })
                        .collect();
                    serde_json::to_value(headers)
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::String) => {
                    serde_json::from_str::<String>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::Boolean) => {
                    serde_json::from_str::<bool>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::Integer) => {
                    serde_json::from_str::<i64>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                None => serde_json::from_str(raw_value.get())
                    .map_err(|_| Status::unknown("invalid challenge request"))?,
            }
        } else {
            Value::Null
        };
        if canonical == "header" && value.is_object() {
            if let Some(Value::Object(existing)) = normalized.get_mut(canonical) {
                let incoming = value.as_object().expect("header value is an object");
                existing.extend(incoming.clone());
            } else {
                normalized.insert(canonical.to_owned(), value);
            }
        } else {
            normalized.insert(canonical.to_owned(), value);
        }
    }
    serde_json::from_value(Value::Object(normalized))
        .map_err(|_| Status::unknown("invalid challenge request"))
}

fn decode_go_headers(input: Headers) -> Result<HeaderMap, Status> {
    let headers = input
        .into_iter()
        .filter(|(name, _)| is_go_canonical_header_name(name))
        .collect();
    decode_headers(headers)
}

fn is_go_canonical_header_name(name: &str) -> bool {
    let Ok(parsed) = HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    let mut canonical = Vec::with_capacity(name.len());
    let mut uppercase = true;
    for byte in parsed.as_str().bytes() {
        if byte == b'-' {
            canonical.push(byte);
            uppercase = true;
        } else if uppercase {
            canonical.push(byte.to_ascii_uppercase());
            uppercase = false;
        } else {
            canonical.push(byte);
        }
    }
    name.as_bytes() == canonical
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

fn request_target(raw: &str) -> Result<RequestTarget, Status> {
    let invalid = || Status::unknown("invalid challenge URI");
    let path = |raw_path: &str| {
        percent_decode_str(raw_path)
            .decode_utf8_lossy()
            .into_owned()
    };
    let build_path = |path_and_query: &str| {
        Uri::builder()
            .path_and_query(path_and_query)
            .build()
            .map_err(|_| invalid())
    };

    if raw == "*" {
        return Ok(RequestTarget {
            uri: build_path(raw)?,
            path: raw.into(),
        });
    }
    if raw.starts_with('/') {
        let raw_path = raw.split_once('?').map_or(raw, |(path, _)| path);
        return Ok(RequestTarget {
            uri: build_path(raw)?,
            path: path(raw_path),
        });
    }

    let Some(colon) = raw.find(':') else {
        return Err(invalid());
    };
    let scheme = &raw[..colon];
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return Err(invalid());
    }
    let rest = &raw[colon + 1..];
    if rest.starts_with("//") {
        let rest_without_query = rest.split_once('?').map_or(rest, |(value, _)| value);
        let authority_path = &rest_without_query[2..];
        let raw_path = authority_path
            .find('/')
            .map_or("", |slash| &authority_path[slash..]);
        let uri = if authority_path.is_empty() || authority_path.starts_with('/') {
            let suffix = raw_path_and_query(raw_path, rest.split_once('?').map(|(_, q)| q));
            build_path(&suffix)?
        } else {
            raw.parse::<Uri>().map_err(|_| invalid())?
        };
        return Ok(RequestTarget {
            uri,
            path: path(raw_path),
        });
    }

    let (raw_path, query) = rest
        .split_once('?')
        .map_or((rest, None), |(path, query)| (path, Some(query)));
    let target_path = if raw_path.starts_with('/') {
        raw_path
    } else {
        ""
    };
    let suffix = raw_path_and_query(target_path, query);
    Ok(RequestTarget {
        uri: build_path(&suffix)?,
        path: path(target_path),
    })
}

fn raw_path_and_query(path: &str, query: Option<&str>) -> String {
    let mut value = path.to_owned();
    if let Some(query) = query {
        value.push('?');
        value.push_str(query);
    }
    value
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

impl Service {
    async fn observe(
        &self,
        context: &CallContext,
        site: &str,
        _ip: IpAddr,
        client_ip: &str,
        kind: &str,
    ) -> Result<(), Status> {
        if site.is_empty() {
            return Err(Status::unknown("challenge site required"));
        }
        let observation = match kind {
            "clean" => Observation::Clean,
            "blocked" => Observation::Blocked,
            "challenged" => Observation::Challenged,
            _ => return Err(Status::unknown("invalid challenge observation")),
        };
        let mut storage_failed = false;
        if matches!(observation, Observation::Blocked) {
            let now = now_ms();
            self.challenge.record_risk(client_ip, now);
            if super::grants::mark_shared_risk_with_context(
                &self.challenge,
                client_ip,
                now,
                self.challenge.risk_retention(),
                Some(context),
            )
            .await
            .is_err()
            {
                self.challenge.record_storage_error();
                storage_failed = true;
            }
        }
        if let Some(adaptive) = &self.challenge.adaptive {
            adaptive.observe_raw(site, client_ip, observation);
        }
        let mut gear_error = None;
        if let Some(gear) = &self.gear {
            if let Err(error) = peer_call::<_, Value>(
                gear,
                context,
                "challenge.observe",
                json!({
                    "site": site, "client_ip": client_ip, "type": kind,
                }),
            )
            .await
            {
                gear_error = Some(error);
            }
        }
        if storage_failed {
            return Err(Status::unknown("shared challenge storage unavailable"));
        }
        gear_error.map_or(Ok(()), Err)?;
        Ok(())
    }

    async fn decision(
        &self,
        context: &CallContext,
        site: &str,
        client_ip: &str,
        gateway: bool,
    ) -> Result<super::Decision, Status> {
        let mut decision = self.challenge.decision(site);
        if gateway && let Some(gear) = &self.gear {
            let always = self.challenge.always_for(site);
            decision = super::Decision::fixed(always, self.challenge.difficulty);
            let reply: GearReply = peer_call(
                gear,
                context,
                "challenge.gear",
                json!({
                    "site": site, "client_ip": client_ip, "always_challenge": always,
                }),
            )
            .await?;
            let required = reply.required.unwrap_or(always);
            let difficulty = reply.difficulty.unwrap_or(0);
            if !(0..=20).contains(&difficulty) {
                return Err(Status::unknown("invalid gear difficulty"));
            }
            decision.required = required;
            if always {
                decision.floor = difficulty as u32;
            } else if difficulty > 0 {
                decision.risk_base = difficulty as u32;
            }
        } else if gateway
            && !self.challenge.always_for(site)
            && !self.challenge.sites.contains_key(site)
        {
            return Err(Status::unknown("adaptive-only site not configured"));
        }
        Ok(decision)
    }

    async fn dispatch(
        &self,
        context: &CallContext,
        operation: &str,
        raw: Box<RawValue>,
        payload_present: bool,
    ) -> Result<Value, Status> {
        match operation {
            "challenge.status" => {
                let mut status = self.challenge.stats();
                status["ready"] = json!(self.challenge.ready(Some(context)).await);
                return Ok(status);
            }
            "challenge.sites" => {
                let requested = decode_raw::<Option<Sites>>(
                    raw.as_ref(),
                    &[("sites", JsonFieldType::Strings)],
                    &[],
                )?
                .and_then(|requested| requested.sites)
                .unwrap_or_default();
                if requested.len() > 256 {
                    return Err(Status::unknown("too many sites requested"));
                }
                let sites = self
                    .challenge
                    .site_states_with_context(&requested, Some(context))
                    .await?;
                return Ok(json!({"sites": sites}));
            }
            "challenge.site.set" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let change = decode_raw::<Option<Change>>(
                    raw.as_ref(),
                    &[
                        ("site", JsonFieldType::String),
                        ("enabled", JsonFieldType::Boolean),
                    ],
                    &["site"],
                )?
                .unwrap_or_default();
                if !valid_site_id(&change.site) {
                    return Err(Status::unknown("invalid site id"));
                }
                if change.enabled == Some(true)
                    && self.gear.is_none()
                    && !self.challenge.always_for(&change.site)
                {
                    return Err(Status::unknown(
                        "adaptive-only site challenge requires challenge-agear",
                    ));
                }
                let updated = if self.gear.is_some() {
                    self.challenge
                        .update_site_with_context(&change.site, change.enabled, Some(context))
                        .await
                        .map(Some)
                } else {
                    self.challenge
                        .set_site_with_context(&change.site, change.enabled, Some(context))
                        .await
                };
                if updated?.is_none() {
                    return Err(Status::unknown("challenge site update refused"));
                }
                let sites = self
                    .challenge
                    .site_states_with_context(std::slice::from_ref(&change.site), Some(context))
                    .await?;
                return Ok(json!({"sites": sites}));
            }
            "challenge.observe" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let event = decode_raw::<Option<Event>>(
                    raw.as_ref(),
                    &[
                        ("site", JsonFieldType::String),
                        ("client_ip", JsonFieldType::String),
                        ("type", JsonFieldType::String),
                    ],
                    &["site", "client_ip", "type"],
                )?
                .unwrap_or_default();
                let ip = event
                    .client_ip
                    .parse::<IpAddr>()
                    .map_err(|_| Status::unknown("site and valid client_ip required"))?;
                if event.site.is_empty() {
                    return Err(Status::unknown("site and valid client_ip required"));
                }
                self.observe(
                    context,
                    &event.site,
                    ip.to_canonical(),
                    &event.client_ip,
                    &event.kind,
                )
                .await?;
                return Ok(json!({}));
            }
            "challenge.vouch" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request = decode_raw::<Option<super::grants::Vouch>>(
                    raw.as_ref(),
                    &[
                        ("old_ip", JsonFieldType::String),
                        ("new_ip", JsonFieldType::String),
                        ("ttl_seconds", JsonFieldType::Integer),
                    ],
                    &["old_ip", "new_ip", "ttl_seconds"],
                )?
                .unwrap_or_default();
                let vouched = self
                    .grants
                    .issue_with_context(&self.challenge, request, Some(context))
                    .await?;
                return Ok(json!({"vouched": vouched}));
            }
            _ => {}
        }
        if operation == "challenge.check"
            && let Some(redis) = &self.redis
        {
            if let Err(error) = check_redis_for(redis, context).await {
                self.challenge.record_storage_error();
                return Err(
                    if error.code() == tonic::Code::Unknown
                        && error.message() == "Redis service not ready"
                    {
                        Status::unknown(
                            "shared challenge storage unavailable: Redis service not ready",
                        )
                    } else {
                        storage_error(error)
                    },
                );
            }
        }
        if !payload_present {
            return Err(Status::unknown("unexpected end of JSON input"));
        }
        let input = decode_raw::<Option<Call>>(
            raw.as_ref(),
            &[
                ("site", JsonFieldType::String),
                ("method", JsonFieldType::String),
                ("uri", JsonFieldType::String),
                ("ip", JsonFieldType::String),
                ("host", JsonFieldType::String),
                ("header", JsonFieldType::Headers),
                ("body", JsonFieldType::String),
                ("verified", JsonFieldType::Boolean),
            ],
            &["site", "method", "uri", "ip", "host", "body", "verified"],
        )?
        .unwrap_or_default();
        let gateway = operation == "challenge.check";
        let ip = input.ip.parse::<IpAddr>().map_err(|_| {
            Status::unknown(if gateway {
                "site and valid resolved IP required"
            } else {
                "invalid client IP"
            })
        })?;
        if gateway && input.site.is_empty() {
            return Err(Status::unknown("site and valid resolved IP required"));
        }
        let ip = ip.to_canonical();
        let (method, target) = if gateway {
            let target = request_target(input.uri.as_deref().unwrap_or_default())?;
            if input.method.as_deref().unwrap_or_default().is_empty() {
                return Err(Status::unknown("method required"));
            }
            let method = input
                .method
                .as_deref()
                .and_then(|method| method.parse::<Method>().ok())
                .ok_or_else(|| Status::unknown("invalid challenge method"))?;
            (method, target)
        } else if operation == "challenge.verify" {
            (
                Method::POST,
                RequestTarget {
                    uri: Uri::from_static(VERIFY_PATH),
                    path: VERIFY_PATH.into(),
                },
            )
        } else {
            (
                Method::GET,
                RequestTarget {
                    uri: Uri::from_static("/"),
                    path: "/".into(),
                },
            )
        };
        let verified = input.verified && matches!(method, Method::GET | Method::HEAD);
        let verification = target.path == VERIFY_PATH;
        if operation == "challenge.verify" && input.body.len() > 64 * 1024 {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if matches!(operation, "challenge.page" | "challenge.clearance")
            && input.body.len() > 64 * 1024
        {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if gateway
            && !self
                .challenge
                .enabled_for_with_context(&input.site, Some(context))
                .await
        {
            return Ok(json!({"allowed": true}));
        }
        let decision = self
            .decision(context, &input.site, &input.ip, gateway)
            .await?;
        if gateway
            && !verification
            && (verified
                || self.challenge.exempt(&input.site, &target.path, false)
                || !decision.required)
        {
            return Ok(json!({"allowed": true}));
        }
        if gateway && verification && input.body.len() > 4096 {
            return Err(Status::unknown("verification body exceeds 4096 bytes"));
        }
        let headers = decode_go_headers(input.header.unwrap_or_default())?;
        let scheme = if headers.get("x-forwarded-proto").is_some_and(|value| {
            waf::module::go_json_field_eq(&String::from_utf8_lossy(value.as_bytes()), "https")
        }) {
            "https"
        } else {
            "http"
        };
        let scope = Scope::new(&input.site, scheme, &input.host, &headers, ip, &input.ip);
        let response = if verification {
            let mut request = Request::new(Body::from(input.body));
            *request.method_mut() = method;
            *request.uri_mut() = target.uri;
            *request.headers_mut() = headers;
            let response = self
                .challenge
                .verify_with_context(&scope, request, None, &decision, Some(context))
                .await;
            if gateway {
                let blocked = response
                    .headers()
                    .get("x-waf-challenge-failure")
                    .is_some_and(|reason| {
                        matches!(
                            reason.to_str(),
                            Ok("automation" | "interaction" | "solution")
                        )
                    });
                self.observe(
                    context,
                    &input.site,
                    ip,
                    &input.ip,
                    if blocked { "blocked" } else { "challenged" },
                )
                .await?;
            }
            response
        } else {
            let assessment = self
                .challenge
                .assess_with_context(ip, &input.ip, None, &decision, Some(context))
                .await
                .map_err(|_| Status::unknown("shared challenge storage unavailable"))?;
            // Automation gets the page but never a clearance or an exemption.
            let cleared = !super::automated_client(&headers)
                && (self.challenge.can_pass(&scope, &headers, &assessment)
                    || (gateway && self.challenge.known(ip, &decision, None, &assessment).await)
                    || (operation != "challenge.page"
                        && self.challenge.adaptive.is_some()
                        && assessment.level != super::risk::Level::Malicious
                        && self
                            .grants
                            .active_with_context(
                                &self.challenge,
                                &input.ip,
                                &assessment.signal,
                                Some(context),
                            )
                            .await?));
            if operation == "challenge.clearance" || (gateway && cleared) {
                return Ok(json!({"allowed": cleared}));
            }
            if gateway {
                self.observe(context, &input.site, ip, &input.ip, "challenged")
                    .await?;
            }
            self.challenge
                .page(&scope, &crate::events::ray_id(), &assessment)
        };
        if response
            .headers()
            .get("x-waf-challenge-failure")
            .is_some_and(|reason| reason.as_bytes().eq_ignore_ascii_case(b"storage"))
        {
            return Err(Status::unknown("shared challenge storage unavailable"));
        }
        page_result(gateway, response).await
    }
}

async fn page_result(gateway: bool, response: Response<Body>) -> Result<Value, Status> {
    let page = Page::capture(response).await?;
    if gateway {
        Ok(json!(Gate {
            allowed: false,
            page: Some(page)
        }))
    } else {
        Ok(json!(page))
    }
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
