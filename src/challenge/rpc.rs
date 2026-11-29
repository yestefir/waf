use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Method, Request, Uri},
    response::Response,
};
use ring::hkdf;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tonic::Status;
use waf::module::{
    self, Client, Hooks, Manifest, ModuleStatus,
    http_wire::{Gate, Headers, Page, decode_headers},
};

use super::grants::Grants;
use super::{
    Challenge, Config, Observation, Scope, Storage, VERIFY_PATH, hex, now_ms, share_risk,
    valid_site_id,
};

const TIMEOUT: Duration = Duration::from_millis(500);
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
    always_challenge: Option<bool>,
    exempt_paths: Option<crate::path_policy::AllowedPaths>,
    #[serde(deserialize_with = "super::default_on_null")]
    sites: std::collections::BTreeMap<String, Option<super::sites::SitePolicy>>,
}

impl Settings {
    fn into_config(self) -> Config {
        let mut config = Config {
            pages_dir: self.pages_dir.into(),
            difficulty: u32::try_from(self.difficulty).unwrap_or(0),
            ttl_seconds: self.ttl_seconds,
            trust_seconds: self.trust_seconds,
            max_replay_entries: usize::try_from(self.max_replay_entries).unwrap_or(0),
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

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, Status> {
    serde_json::from_value(value).map_err(|_| Status::unknown("invalid challenge request"))
}

async fn check_redis(redis: &Client) -> Result<(), Status> {
    #[derive(Deserialize)]
    struct Reply {
        ready: bool,
    }
    let reply: Reply = redis.call_with_timeout("redis.status", (), TIMEOUT).await?;
    if !reply.ready {
        return Err(Status::unknown("challenge Redis storage is not ready"));
    }
    Ok(())
}

impl Service {
    async fn observe(&self, site: &str, ip: IpAddr, kind: &str) -> Result<(), Status> {
        if site.is_empty() {
            return Err(Status::unknown("challenge site required"));
        }
        let observation = match kind {
            "clean" => Observation::Clean,
            "blocked" => Observation::Blocked,
            "challenged" => Observation::Challenged,
            _ => return Err(Status::unknown("invalid challenge observation")),
        };
        if matches!(observation, Observation::Blocked) {
            let now = now_ms();
            self.challenge.record_risk(ip, now);
            if let Some(store) = &self.challenge.redis {
                if share_risk(
                    store,
                    &self.challenge.risk_key(ip),
                    now,
                    self.challenge.risk_retention(),
                )
                .await
                .is_err()
                {
                    self.challenge.record_storage_error();
                    return Err(Status::unavailable("challenge risk state unavailable"));
                }
                if super::grants::mark_shared_risk(
                    &self.challenge,
                    ip,
                    now,
                    self.challenge.risk_retention(),
                )
                .await
                .is_err()
                {
                    self.challenge.record_storage_error();
                    return Err(Status::unavailable("challenge trust state unavailable"));
                }
            }
        }
        if let Some(adaptive) = &self.challenge.adaptive {
            adaptive.observe(site, ip, observation);
        }
        if let Some(gear) = &self.gear {
            gear.call_with_timeout::<_, Value>(
                "challenge.observe",
                json!({
                    "site": site, "client_ip": ip, "type": kind,
                }),
                TIMEOUT,
            )
            .await?;
        }
        Ok(())
    }

    async fn decision(
        &self,
        site: &str,
        ip: IpAddr,
        gateway: bool,
    ) -> Result<super::Decision, Status> {
        let mut decision = self.challenge.decision(site);
        if gateway && let Some(gear) = &self.gear {
            let always = self.challenge.always_for(site);
            decision = super::Decision::fixed(always, self.challenge.difficulty);
            let reply: Value = gear
                .call_with_timeout(
                    "challenge.gear",
                    json!({
                        "site": site, "client_ip": ip, "always_challenge": always,
                    }),
                    TIMEOUT,
                )
                .await?;
            let fields = reply
                .as_object()
                .ok_or_else(|| Status::internal("invalid module response"))?;
            let required = fields
                .get("required")
                .or_else(|| fields.get("Required"))
                .filter(|value| !value.is_null())
                .map(|value| {
                    value
                        .as_bool()
                        .ok_or_else(|| Status::internal("invalid module response"))
                })
                .transpose()?
                .unwrap_or(always);
            let difficulty = fields
                .get("difficulty")
                .or_else(|| fields.get("Difficulty"))
                .filter(|value| !value.is_null())
                .map(|value| {
                    value
                        .as_i64()
                        .ok_or_else(|| Status::internal("invalid module response"))
                })
                .transpose()?
                .unwrap_or(0);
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

    async fn dispatch(&self, operation: &str, value: Value) -> Result<Value, Status> {
        match operation {
            "challenge.status" => return Ok(self.challenge.stats()),
            "challenge.sites" => {
                let mut requested = decode::<Option<Sites>>(value)?
                    .and_then(|requested| requested.sites)
                    .unwrap_or_default();
                if requested.len() > 256 {
                    return Err(Status::unknown("too many sites requested"));
                }
                let sites = self
                    .challenge
                    .site_states(&requested)
                    .await
                    .ok_or_else(|| Status::unavailable("challenge site state unavailable"))?;
                return Ok(json!({"sites": sites}));
            }
            "challenge.site.set" => {
                let change = decode::<Option<Change>>(value)?.unwrap_or_default();
                if !valid_site_id(&change.site) {
                    return Err(Status::unknown("invalid site id"));
                }
                let updated = if self.gear.is_some() {
                    self.challenge
                        .update_site(&change.site, change.enabled)
                        .await
                } else {
                    self.challenge.set_site(&change.site, change.enabled).await
                };
                let state =
                    updated.ok_or_else(|| Status::unknown("challenge site update refused"))?;
                return Ok(json!({"sites": {(change.site): state}}));
            }
            "challenge.observe" => {
                let event = decode::<Option<Event>>(value)?.unwrap_or_default();
                let ip = event
                    .client_ip
                    .parse::<IpAddr>()
                    .map_err(|_| Status::unknown("site and valid client_ip required"))?;
                if event.site.is_empty() {
                    return Err(Status::unknown("site and valid client_ip required"));
                }
                self.observe(&event.site, ip.to_canonical(), &event.kind)
                    .await?;
                return Ok(json!({}));
            }
            "challenge.vouch" => {
                let request = decode::<Option<super::grants::Vouch>>(value)?.unwrap_or_default();
                let vouched = self.grants.issue(&self.challenge, request).await?;
                return Ok(json!({"vouched": vouched}));
            }
            _ => {}
        }
        if operation == "challenge.check"
            && let Some(redis) = &self.redis
            && let Err(error) = check_redis(redis).await
        {
            self.challenge.record_storage_error();
            return Err(error);
        }
        let input = decode::<Option<Call>>(value)?.unwrap_or_default();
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
        let (method, uri) = if gateway {
            let uri: Uri = input
                .uri
                .as_deref()
                .and_then(|uri| uri.parse().ok())
                .ok_or_else(|| Status::unknown("invalid challenge URI"))?;
            let method = input
                .method
                .as_deref()
                .and_then(|method| method.parse::<Method>().ok())
                .ok_or_else(|| Status::unknown("invalid challenge method"))?;
            (method, uri)
        } else if operation == "challenge.verify" {
            (Method::POST, Uri::from_static(VERIFY_PATH))
        } else {
            (Method::GET, Uri::from_static("/"))
        };
        let verified = input.verified && matches!(method, Method::GET | Method::HEAD);
        let verification = uri.path() == VERIFY_PATH;
        if operation == "challenge.verify" && input.body.len() > 64 * 1024 {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if gateway && verification && input.body.len() > 4096 {
            return Err(Status::unknown("verification body exceeds 4096 bytes"));
        }
        if matches!(operation, "challenge.page" | "challenge.clearance")
            && input.body.len() > 64 * 1024
        {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if gateway && !self.challenge.enabled_for(&input.site).await {
            return Ok(json!({"allowed": true}));
        }
        let decision = self.decision(&input.site, ip, gateway).await?;
        if gateway
            && !verification
            && (verified
                || self.challenge.exempt(&input.site, uri.path(), false)
                || !decision.required)
        {
            return Ok(json!({"allowed": true}));
        }
        let headers = decode_headers(input.header.unwrap_or_default())?;
        let scheme = if headers
            .get("x-forwarded-proto")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"https"))
        {
            "https"
        } else {
            "http"
        };
        let scope = Scope::new(&input.site, scheme, &input.host, &headers, ip);
        let response = if verification {
            let mut request = Request::new(Body::from(input.body));
            *request.method_mut() = method;
            *request.uri_mut() = uri;
            *request.headers_mut() = headers;
            let response = self
                .challenge
                .verify(&scope, request, None, &decision)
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
                    &input.site,
                    ip,
                    if blocked { "blocked" } else { "challenged" },
                )
                .await?;
            }
            response
        } else {
            let assessment = self
                .challenge
                .assess(ip, None, &decision)
                .await
                .map_err(|_| Status::unavailable("challenge state unavailable"))?;
            let cleared = self.challenge.can_pass(&scope, &headers, &assessment)
                || (gateway && self.challenge.known(ip, &decision, None, &assessment).await)
                || (operation != "challenge.page"
                    && self.challenge.adaptive.is_some()
                    && assessment.level != super::risk::Level::Malicious
                    && self
                        .grants
                        .active(&self.challenge, ip, &assessment.signal)
                        .await?);
            if operation == "challenge.clearance" || (gateway && cleared) {
                return Ok(json!({"allowed": cleared}));
            }
            if gateway {
                self.observe(&input.site, ip, "challenged").await?;
            }
            self.challenge
                .page(&scope, &crate::events::ray_id(), &assessment)
        };
        if response
            .headers()
            .get("x-waf-challenge-failure")
            .is_some_and(|reason| reason.as_bytes().eq_ignore_ascii_case(b"storage"))
        {
            return Err(Status::unavailable("shared challenge storage unavailable"));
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
    manifest.description = "Scoped browser proof and proxy challenge gate".into();
    manifest.capabilities = OPERATIONS.map(str::to_owned).into();
    for id in ["challenge-agear", "redis"] {
        manifest.optional.insert(id.into(), "^1.0.0".into());
    }
    manifest.requirements = Some(json!({
        "module": "challenge", "name": "Browser Challenge", "provides": manifest.capabilities,
        "dependencies": [
            {"module": "challenge-agear", "required": false, "version": "^1.0.0",
             "active_when_missing": true, "fallback_behavior": "configured_difficulty",
             "capabilities_used": ["challenge.gear", "challenge.observe"]},
            {"module": "redis", "required": false, "version": "^1.0.0",
             "active_when_missing": true, "fallback_behavior": "local_state",
             "capabilities_used": ["redis.get", "redis.compare-set", "redis.status"]},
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
            host.handle(method, move |value| {
                let service = service.clone();
                async move {
                    service
                        .get()
                        .ok_or_else(|| Status::unavailable("challenge unavailable"))?
                        .dispatch(method, value)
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
                    let redis = host.optional_service("redis")?;
                    if let Some(redis) = &redis {
                        check_redis(redis).await?;
                    }
                    let gear = host.optional_service("challenge-agear")?;
                    if let Some(gear) = &gear {
                        let status: ModuleStatus = gear
                            .call_with_timeout("runtime.status", (), TIMEOUT)
                            .await?;
                        if !status.ready {
                            return Err(Status::unavailable(
                                "adaptive challenge module is not ready",
                            ));
                        }
                    } else if !config.adaptive.enabled
                        && (!config.always_challenge
                            || config.sites.values().any(|site| {
                                site.enabled != Some(false) && site.always_challenge == Some(false)
                            }))
                    {
                        return Err(Status::failed_precondition(
                            "adaptive-only challenge requires adaptive policy or challenge-agear",
                        ));
                    }
                    let challenge = Challenge::build(
                        &config,
                        &[],
                        &secret,
                        None,
                        redis.clone().map(Storage::Module),
                    )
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
